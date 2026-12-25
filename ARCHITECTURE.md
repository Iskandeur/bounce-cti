# Bounce-CTI — Architecture

## High-level diagram

```
Browser (React + Cytoscape)
  │  WebSocket (live events)
  │  REST API (session-cookie auth)
  ▼
FastAPI backend (uvicorn, default :8001)
  │  asyncio.create_task
  ▼
agent_runner.py  ──spawn──►  claude -p (headless)
                                 │  two-phase loop:
                                 │   1. main investigation
                                 │   2. follow-up to fill mandatory tools
                                 │      and force a final report node
                    ┌────────────┴────────────┐
                    ▼                         ▼
            MCP: graph server          MCP: cti server
            (graph_mcp.py)             (cti_mcp.py)
            add_node, add_edge,        ~40 async tools across:
            tag_node, get_graph,       DNS / RDAP, crt.sh, VirusTotal,
            get_node, get_report,      URLScan, Onyphe, Shodan, OTX,
            defuse                     ThreatFox, Wayback, ip-api,
                    │                  Mnemonic pDNS, abuse.ch
                    ▼                  (URLhaus + MalwareBazaar)
              SQLite (data/bounce.db)
              investigations / nodes / edges / events / cache /
              users / sessions / shares
```

## Components

### `backend/main.py`
FastAPI app. All `/api/*` and `/ws/*` are gated by a session cookie except
`/api/auth/login`, `/api/auth/logout`, and the public share viewer.

**Auth & admin**

- `POST /api/auth/login` — exchange a PIN for a session cookie (rate-limited per IP)
- `POST /api/auth/logout`
- `GET  /api/auth/me`
- `GET  /api/admin/users`
- `POST /api/admin/users` — create a user (returns generated PIN)
- `PATCH /api/admin/users/{id}` — update label / allowed-models
- `DELETE /api/admin/users/{id}`
- `POST /api/admin/impersonate/{id}` — admin-only; swaps the session to the target user
- `GET  /api/models` — models the caller is allowed to spawn, plus the list
  of extended-thinking `efforts` (`low`/`medium`/`high`/`xhigh`/`max`)

**Investigations**

> All spawn endpoints (`start`, `batch`, `rerun`, `add_seed`, `enrich`,
> `prompt`, `from_pdf`, `from_sample`) accept an optional `model` and an
> optional `effort` (extended-thinking level). The chosen `effort` is persisted
> on the investigation row and reused by `resume` / subsequent phases.

- `POST   /api/investigations` — start (auto-detects seed type from value if `seed_type=auto`; supported types: `domain`, `ip`, `hash`, `url`, `jarm`, `asn`, `command_line`, `executable_name` — the last being a bare filename of a malicious binary such as `dropper.exe`, pivoted via MalwareBazaar's `get_filename` — and `email` / `wallet_address` / `username` for actor-level seeds: an email triggers Whoxy reverse-WHOIS + EmailRep + Pulsedive + OpenCTI; a wallet (ETH `0x…`, BTC bech32 / legacy, XMR — auto-detected by address format) cross-references ThreatFox + Pulsedive + OpenCTI; a forum / Telegram handle is graphed as an opaque identifier and probed against ThreatFox / Pulsedive / OpenCTI / URLScan). Optional `vertical` field (default `cti`; normalised via `backend/verticals.py`, unknown → `cti`) stored on the investigation. Optional `capture` field (default `false`, **admin only**: 403 for anyone else, before anything starts) records every source response the investigation reads into `data/fixtures/capture/<id>/` (EVAL_PROTOCOL §4.C); the response echoes it as `fixture_capture`. Optional `context_pool` field (default `false`, **admin only**: 403 for anyone else, 409 when the kill switch `BOUNCE_CTX_ENABLED=0` is set, both before anything starts) mounts the context pool (`mcp__ctx__*`, `backend/context_pool.py`) for this investigation whatever the vertical's policy, so an eval run can measure CTI with it; the response says what the agent will mount as `context_pool` and `context_pool_web` (false when `BOUNCE_CTX_WEB=0` leaves only `recall_prior_knowledge`).
- `POST   /api/investigations/batch` — start many at once; `combined=true` chains them on one graph. Accepts the same optional `vertical` field (applied to every investigation in the batch)
- `GET    /api/investigations` — list (caller-owned only)
- `GET    /api/verticals` — selectable verticals for the new-investigation form (`[{name, label, seed_types}]`, from `backend/verticals.py`). Drives the frontend vertical selector + per-vertical seed-type hints so the UI stays in sync with the registry
- `GET    /api/investigations/{id}/graph`
- `GET    /api/investigations/{id}/transcript` — agent's reasoning + tool-call
  transcript ordered by event time. Used by the UI to rebuild the timeline
  after page reload (live WebSocket events only cover the current session).
  Entries are tagged `reasoning` / `tool` / `tool_result` / `phase` so the
  client can render the audit trail with full agent text and per-tool inputs.
- `GET    /api/investigations/{id}/progress` — where the current run stands
  (`backend/run_progress.py`): `run` (`kind`: `investigation` / `add_seed` /
  `pivot` / `custom_prompt`, `started_at`, `ended_at`, `end_status`,
  `stopped_by_user`), `phase` (the one in flight, null between phases and once
  the run is over), `phases` (finished ones, in order), `drain` (`round`,
  `max_rounds`), `source_calls` (whole investigation, the pivot-drain loop's
  own counter), `source_calls_run`, `ceiling` (`BOUNCE_TOTAL_CTI_BUDGET`, null
  for a run with no drain loop), `status`, `running`, `vertical`, `now`.
  Read-only and small; the UI polls it every 10 s while the run is live.
- `GET    /api/investigations/{id}/nodes/{node_id}/cross_investigations` —
  list every prior investigation owned by the caller where the same
  `(type, value)` IOC already appeared. Powers the Node-tab "Also seen in
  N prior investigations" panel; the same data is exposed to the agent as
  the `cross_investigation_lookup` MCP tool so it can record
  `seen_in_prior_investigation` evidence on repeat infrastructure during
  the autonomous run.
- `GET    /api/investigations/{id}/actions/blocklist?fmt=...` — render the
  network IOCs as a drop-list. `fmt`: `plain` (default), `hosts`,
  `unbound`, `rpz`, `palo_edl`, `cisco_acl`, `csv`. Defused nodes
  (CDN/parking/sinkhole/Tor/...) excluded unless `include_defused=1`.
  The tag list is `action_exports._DEFUSED_TAGS`; it holds every tag
  `defuse_lists.defuse_check` can emit, which
  `tests/test_action_exports_defused.py` checks from that function's source.
- `GET    /api/investigations/{id}/actions/detection?fmt=...` — starter
  detection rule. `fmt`: `sigma` (default), `snort`, `yara`. Hashes
  flagged `nsrl_known` and defused indicators are excluded.
- `GET    /api/investigations/{id}/actions/takedown` — list of
  takedown-ready abuse-email bundles, one per malicious host/IP with a
  known `abuse_email` in its metadata. Each item carries To/Subject/Body
  + mailto link so the Actions UI can offer one-click open in the
  analyst's mail client; bounce-cti never sends anything itself.
- `GET    /api/investigations/{id}/osint_dossier` — render an OSINT identity
  dossier (Markdown): subject, footprint summary, discovered accounts /
  handles / emails / phones / wallets, connections, key findings, provenance.
  Identity-centric counterpart to the CTI exports (`backend/osint_export.py`).
- `GET    /api/investigations/{id}/kyb_dossier` — render a KYB / Due-Diligence
  dossier (Markdown): sanctions-exposure headline, subject identity, corporate
  hierarchy, officers / PSC, provenance, with the estimated-ownership +
  candidate-match disclaimers (`backend/dd_export.py`).
- `POST   /api/investigations/{id}/stop` — stop the run: the agent process of the
  phase in flight is killed and no later phase starts (nor the next seed of a
  batch / PDF / sample chain). Status `done`, with a `status_change` event
  carrying `stopped_by_user: true`, written in the request for any investigation
  that was `running`; the run then logs one `agent_exit` (`stopped_by_user`,
  `stopped_during`). Returns `{ok, killed}` (`killed` is false when the stop
  landed between two phases). Graph and events are kept; resume and rerun work
  afterwards.
- `DELETE /api/investigations/{id}` — stops the agent, deletes the investigation and its fixture capture, if any
- `PATCH  /api/investigations/{id}` — rename (`{title}`); empty/omitted title clears it, falling back to the seed value in the UI
- `POST   /api/investigations/{id}/rerun` — clears the graph and runs again; an existing fixture capture of the investigation is deleted with it (a fixture set holds one run)
- `POST   /api/investigations/{id}/resume` — pick up an investigation halted by a Claude-subscription quota error (425 while still in cooldown)
- `GET    /api/quota` — Claude-subscription quota state for the host account (`{exhausted, exhausted_until, message, last_seen}`); the frontend polls it to render a global banner + per-investigation Resume button
- `POST   /api/investigations/{src}/merge_into/{dst}` — merge `src` into `dst`
  (both owned by caller; nodes deduped on `(type, value)`, edges on `(src, dst, relation)`,
  metadata/tags/sources_seen unioned; `delete_source=true` to consume the source)
- `POST   /api/investigations/{id}/add_seed` — add a peer-seed to an existing investigation
- `POST   /api/investigations/{id}/enrich` — run a pivot from an existing node
- `POST   /api/investigations/{id}/prompt` — custom prompt on top of the current graph
- `GET    /api/investigations/{id}/pdf` — render PDF report
- `GET    /api/investigations/{id}/stix` — render STIX 2.1 bundle
- `GET    /api/investigations/{id}/csv`  — render STIX-flavoured CSV of observables
  (OpenCTI workbench-ready: `stix_type`, `entity_type`, `value`, hash columns,
  `labels`, `confidence`, `sources`, `description`, `first_seen`, `last_seen`)
- `GET    /api/investigations/{id}/leads` — context-pool leads + corroboration
  telemetry (`corroboration_rate`, per-claim-type breakdown, ctx budget usage)
- `GET    /api/investigations/{id}/nodes/{node_id}/evidence` — the cached source answers
  about the node's value (`{node_id, value, evidence: [{cache_key, data, cached_at}]}`,
  oldest first). An answer is returned when its cache key holds the value as a whole
  token (`backend/evidence_match.py`); a value under 3 characters returns an empty list
- `POST   /api/investigations/{id}/nodes/{node_id}/tag` — toggle a tag (e.g. `pinned`)
- `POST   /api/investigations/{id}/nodes/{node_id}/note` — set/clear analyst note

**PDF import (bootstrap from a CTI report)**

- `POST /api/investigations/from_pdf` — extract IOCs from PDF, seed a new investigation
- `POST /api/investigations/{id}/from_pdf` — append IOCs from a PDF as add-seeds
- `POST /api/investigations/from_sample` — multipart: either `file` (executable
  / dropper / archive / script — hashed locally, sha256 becomes the seed
  IOC) or `text` (a malicious command line / script — IOCs extracted as
  seeds, raw text graphed as a `command_line` context node + fed to the
  agent as `report_context`). Exactly one of the two must be supplied.
- `GET /api/admin/lessons_learned?limit=N` — admin-only feed of agent
  retrospectives backed by `data/lessons_learned.jsonl`
- `GET /api/admin/eval/fresh_iocs?days=N` — admin only — ThreatFox's last
  `N` days (1-7, default 2) of indicators as candidate prospective seeds
  (EVAL_PROTOCOL §4.E), each with `excluded_by`: the §4.E rules it breaks
  (`backend/eval_judge.py`). Uses the server's `ABUSECH_AUTH_KEY` (503 without
  it), fetched live, never from the cache; 502 when ThreatFox fails
- `POST /api/admin/eval/pivot` — admin only — the mechanical arm `pivot-1`
  (EVAL_PROTOCOL §4.E rule 1) for one seed `{"type", "value"}`: the mandatory
  tools of its type (`seeds.mandatory_tools`) run on the seed alone, NO model
  (`backend/pivot_arm.py`); every IP, domain, URL and hash in their answers
  becomes a node, filtered by the exports' own neutralisation (`defuse_check`
  tags, then `action_exports._iter_actionable`). Answers a `graph.json`
  (`nodes`, `edges`, `metadata.tools`: one status per tool, a failed tool is
  shown, never an empty answer); 422 for a type with no mandatory tools
- `POST /api/admin/eval/judge` — admin only — judge v2 (`otx+abusech/2`) on
  `{"claims": [{"type", "value"}]}`, at most 20 a request: OTX with the
  server's key, ThreatFox, URLhaus, MalwareBazaar, exact match, live, with
  each listing's id, creation date and author. `{judge, lookups}` keyed
  `type|value`; 503 without `ABUSECH_AUTH_KEY`, 422 over 20 claims. With
  `"entries": ["threatfox:<id>", …]` (at most 20, 422 beyond) the answer adds
  `entries`: each seed's own ThreatFox entry read by its id (`present` with its
  value, type, `first_seen` and whether the wildcard and the `exact_match`
  search return it; `not_present` on `no_result`; any other answer an error)

**Sharing**

- `POST   /api/investigations/{id}/shares` — create signed share link
  (sections: any subset of `graph`/`report`/`timeline`/`evidence`/`chats`,
  optional expiry, optional label)
- `GET    /api/investigations/{id}/shares`
- `GET    /api/shares` — list shares created by the caller
- `DELETE /api/shares/{token}`
- `POST   /api/shares/{token}/revoke`
- `GET    /api/share/{token}` — **public** (no auth) — filtered investigation payload
  (`backend/share_filter.py` applies the sections to the graph, the timeline and the import)
- `POST   /api/share/{token}/import` — clone the share, or merge it into one of the caller's investigations
- `GET    /api/investigations/{id}/demo_snapshot?label=…&forbid=…` — owner only —
  the investigation frozen as a static demo snapshot (`backend/demo_snapshot.py`),
  checked against the server's own secrets and the `forbid` words: 422 with the
  problems (a secret is named, never printed), 503 if the server's `.env` exists
  but can't be read, else `{snapshot, warnings, checked_secrets}`

**Live events**

- `WS /ws/{id}` — the graph snapshot on connect, then every event the
  investigation has logged so far (replayed from the first), then new ones as
  they are written (`node_added`, `node_updated`, `edge_added`, `node_tagged`,
  `agent_*`, `phase_*`, `status_change`, `server_shutdown` on graceful restart)

### `backend/agent_runner.py`
Spawns `claude -p` (Claude Code headless) with:
- A detailed step-by-step CTI system prompt (see `SYSTEM_PROMPT*` constants —
  there are seed-type-specific variants, and the prompt switches based on
  whether the seed is parked / sinkholed)
- Per-investigation `mcp.json` (rendered from the `mcp.json` template, with
  `${BOUNCE_PYTHON}` / `${BOUNCE_INV_ID}` / `${PYTHONPATH}` substituted)
- `--allowedTools` restricted to MCP tools only (graph + the vertical's source
  pool, plus `mcp__ctx__*` + the lead tools when the context pool is mounted —
  `build_allowed_tools_for`). The native `WebSearch` / `WebFetch` stay
  **disallowed even then**: open-web access goes exclusively through the wrapped
  `mcp__ctx__` versions, which are cached, budgeted, SSRF-guarded and can only
  mint `lead` nodes.
- `--disallowedTools` blocking `Bash,Edit,Write,MultiEdit,Read,Glob,Grep,NotebookEdit,WebSearch,WebFetch,Task,TodoWrite`
- `--permission-mode bypassPermissions`
- Configurable `--model`: every alias maps to an exact model id in
  `agent_runner._MODEL_ALIASES`. The bare tier aliases are the current model
  of their tier, pinned to the newest one the production CLI runs (`sonnet` →
  `claude-sonnet-5-6`, `opus` → `claude-opus-5-6`, `haiku` → `claude-haiku-5-5`,
  `fable` → `claude-fable-5-2`; checked on CLI 2.1.358, 2026-12-25); the
  versioned aliases never move — `opus-5.6` / `sonnet-5.6` / `fable-5.2`, then
  the older `sonnet-5` / `opus-5` / `fable-5` (→ `claude-sonnet-5` /
  `claude-opus-5` / `claude-fable-5`) and `opus-4.8` / `opus-4.7`
  (→ `claude-opus-4-8` / `claude-opus-4-7`). A model the host CLI refuses
  ends the run after one phase as `error: model` (`_detect_model_unsupported`)
- Configurable extended-thinking effort: the per-investigation `effort` level
  (`low` / `medium` / `high` / `xhigh` / `max`, or unset = model default) is
  stored on the `investigations` row and applied to every phase spawn via the
  `CLAUDE_CODE_EFFORT_LEVEL` env var (equivalent to the CLI `--effort` flag),
  set in `agent_runner._build_env`
- `--max-turns` cap

After the main run, additional phases run automatically:

- **Phase 1.5 — `phase_hypothesis_write`** (added 2026-05): if the main phase
  did not write a `working_hypothesis` report node, runs a tiny dedicated
  prompt that forces the agent to commit to a hypothesis category (apt_targeted,
  commodity_malware, traffer_or_tds, …) before phase 2. Mechanical enforcement
  of the hypothesis-first arc described in `SYSTEM_PROMPT`.
- **Phase 2 — `phase_followup`**: inspects which mandatory tools the agent
  skipped (e.g. `rdap_ip`, `reverse_dns`, `virustotal_communicating_files`),
  appends graph-state-aware adaptive Phase 3 targets from
  `_adaptive_followup_targets`, surfaces the chosen working_hypothesis to
  anchor pivot decisions, and runs the agent again.
- **Phase 2b — `phase_corroborate_leads`** (added 2026-07, context pool): runs
  only when the context pool is mounted for the vertical AND leads are still
  unverified. Feeds the agent each pending lead's `verifiable_by` / `falsifier`
  and requires one `corroborate_lead` call per lead. Deliberately placed
  **before** the report is written, so the report describes leads by their
  verdict rather than asserting them — and so `corroboration_rate` becomes a
  real per-run measurement. Capped at `BOUNCE_CORROBORATE_MAX_TURNS` (default 30).
- **Phase 3 — `phase_report_write`**: if no `investigation_summary` report
  node exists, runs a single-purpose phase to write one (with mechanically-
  extracted discriminating-marker candidates pre-injected as MUST INCLUDE
  VERBATIM lines).
- **Phase 4 — `phase_pivot_drain_<N>`**: autonomous pivot-drain loop (see
  CLAUDE.md "Multi-phase agent loop"). Up to `BOUNCE_PIVOT_DRAIN_ROUNDS`
  rounds, each capped at `BOUNCE_PIVOT_DRAIN_MAX_TURNS`, with a
  convergence stop when a round adds < `BOUNCE_PIVOT_DRAIN_CONVERGENCE`
  net-new nodes. A global ceiling `BOUNCE_TOTAL_CTI_BUDGET` (default 82)
  caps cumulative `mcp__cti__*` calls across all phases — the loop counts
  raw CTI calls (`_count_cti_calls`) before each round, stops when <8 calls
  of headroom remain, and clamps the round's turn budget to the remainder.
  Skipped (event `phase_pivot_drain_skipped`, reason `concluded_benign`) for a
  CTI seed the run concluded legitimate: every `working_hypothesis` says
  `legitimate`, the `investigation_summary` threat_assessment reads as benign
  and no seed node carries a malicious tag (`_concluded_benign`). osint/dd are
  not gated; `BOUNCE_PIVOT_DRAIN_ON_BENIGN=1` turns the gate off. A gate error
  fails open (the drain runs) and logs `phase_pivot_drain_gate_error`.
  `eval/drain_gate_replay.py --db <bounce.db>` replays the gate on every past
  drain, read-only, and lists what it would skip and what it misses.
- **Phase 5 — `phase_lessons_learned`**: short retrospective. The agent
  reads the graph + `gaps_report()` + `queue_status()` and writes a
  single hidden `lessons_learned` report node listing blockers, missing
  capabilities, suggestions, noteworthy patterns, and a one-paragraph
  self-critique. The runner then appends that entry to
  `data/lessons_learned.jsonl` (the project-wide ledger surfaced through
  `GET /api/admin/lessons_learned`).

The runner also exposes:
- `run_pivot(...)` — pivot from an existing node (used by `/enrich`)
- `run_add_seed(...)` — chain a peer seed onto the same graph
- `run_custom_prompt(...)` — analyst-authored prompt with optional selected nodes
- `stop_investigation(inv_id)` — ends the run: counts the stop (`_stop_count`)
  and SIGTERMs the spawned process group. A run is several phases, each its own
  process, and a killed phase returns like a failed one (rc=-15, no `result`
  event), so every run entry point records the count it started with
  (`_begin_run`) and checks it after each phase (`_halt_on_user_stop`, next to
  the quota and ops halts); `_run_claude_phase` spawns nothing for a run whose
  count has moved. It is a count because a killed phase takes up to a watchdog
  poll (10 s) to return: a rerun started meanwhile must leave the stop visible to
  the old run and must itself run on. `stop_count(inv_id)` lets `main.py` end
  its chains of runs (`_chain_stopped`).

stdout/stderr are pumped into the SQLite `events` table; the WebSocket handler
polls events and streams them to the browser.

**Path conversion**: On Windows (`os.name == 'nt'`), Python paths and project
paths are converted from `C:\…` to `/mnt/c/…` so WSL `claude` can invoke them
via Windows interop. A separate `mcp-launcher-{module}.log` is written under
`data/` for each MCP server start to debug timeouts.

### `backend/run_progress.py`
Where a run stands, for `GET /api/investigations/{id}/progress`. Computed from
the `events` table and the investigation row, so every client reads the same
answer and it survives a reload.

- **This run** is everything logged since the last `agent_starting`. A rerun
  deletes the earlier events; a resume, an added seed, a manual pivot and a
  custom prompt keep them and log their own `agent_starting`, so each is a run
  of its own (its `kind` comes from that event's `phase` field).
- **Phases** come from `phase_<name>_starting` / `phase_<name>_exit`. The other
  `phase_*` kinds are bookkeeping; `phase_pivot_drain_starting` is the drain
  loop's header (it carries `max_rounds` and `total_cti_budget`, which win over
  the environment the route reads later). A phase name the module has never
  seen goes through untouched; the client gives it readable words.
- **A run ends** at `agent_exit` or at a `status_change` to anything but
  `running` (quota halt, ops error, service restart, stop). A phase starting
  after that reopens it: `POST /stop` kills the phase in flight and
  `run_investigation` then goes on with its next phase.
- **Source calls** are counted as `agent_runner._count_cti_calls` counts them
  (`tool_use` blocks of the vertical's source pool, over the whole
  investigation); a test holds the two equal. `ceiling` is
  `BOUNCE_TOTAL_CTI_BUDGET`, which the pivot-drain loop alone compares to that
  count: the earlier phases are not capped by it and the count can end above
  it. A run with no drain loop reports `ceiling: null`. Context-pool calls
  (`mcp__ctx__*`) have their own budget and are left out.
- Cost: the control events of the current run plus the `agent_assistant` rows;
  the large tool results (`agent_user` rows) are never read.

`compute` and `count_source_calls` are pure; locked by
`backend/tests/test_run_progress.py`.

### `backend/seeds.py`
Seed registry — the single source of truth for per-seed-type behaviour. Replaces
the five `if seed_type == …` ladders that used to live in `agent_runner.py`
(now fully eliminated). Exposes:
- `mandatory_tools(seed_type, seed_value)` — the ordered `(tool_name,
  call_example)` pairs the agent must call before reporting;
- `investigation_prompt(seed_type, seed_value)` — the main-phase user prompt
  (`domain`/`hash`/unknown fall through to the generic domain-style branch);
- `add_seed_block(seed_type, seed_value)` / `pivot_block(seed_type, seed_value)`
  — the per-type body of the `run_add_seed` / `run_pivot` prompts (shared
  preamble/suffix stay in agent_runner); `""` for unknown types;
- `followup_extra_steps(seed_type)` — the per-type follow-up steps for the
  `run_investigation` follow-up phase;
- `KNOWN_SEED_TYPES`.

This is the foundation for the multi-vertical (cti/osint/dd) refactor: adding a
seed type becomes a one-place change. Golden-locked by
`backend/tests/test_seeds.py` (+ `golden_investigation_prompts.json`,
`golden_seed_blocks.json`).

### `backend/verticals.py`
The multi-vertical (CTI / OSINT / DD) abstraction. A `Vertical` dataclass
captures the per-vertical knobs — `name`, `label`, `agent_name` (for the
system-prompt builder), `seed_types` (accepted seeds, referencing the seed
registry), `source_pool` (which MCP pool to mount), and `prompt_block` (the
vertical-specific system-prompt addendum, empty for CTI). `VERTICALS` registers
the active verticals: `cti` (byte-for-byte the existing behaviour) and `osint`
(Phase 2, slice 1 — an OSINT *lens*: reuses the CTI source pool/namespace for v1,
differs only by `agent_name=Bounce-OSINT` + an OSINT `prompt_block` that reframes
the goal from threat-infra attribution to identity/entity footprint correlation;
a dedicated `mcp__osint__*` source pool is a later slice). `get_vertical()` /
`normalise()` resolve a name and fall back to `cti` for unknown/empty input, so
bad input never breaks the platform. `POST /api/investigations` accepts an
optional `vertical` field (default `cti`), normalised here and stored on
`investigations.vertical`.

`SOURCE_POOL_MODULES` / `source_pool_module()` map a vertical's `source_pool`
id to the MCP server module that exposes that pool's source tools. The pool id
doubles as the MCP server *key*, so it sets the tool namespace
(`mcp__<pool>__*`). For CTI: `cti` → `cti_mcp` (the historical `mcp__cti__*`
namespace). `agent_runner._write_mcp_config` reads the investigation's vertical
and mounts the resolved pool — so the generated `mcp-{id}.json` is per-vertical
(CTI byte-for-byte unchanged; OSINT v1 reuses the `cti` pool). DD gets registered
as its pool and prompt block land (Phase 3). Tested by
`backend/tests/test_verticals.py`.

The `{core}+{vertical}` system-prompt builder lives in
`agent_runner.build_system_prompt(template, vertical)`: it composes a phase
system prompt from the shared `{core}` template (written in the CTI voice,
`SYSTEM_PROMPT` / `_FOLLOWUP_SYSTEM_PROMPT` / …) by swapping the `agent_name`
throughout and appending the vertical's `prompt_block`. It is applied once,
centrally, inside `_run_claude_phase` (so all phases — main, hypothesis,
followup, report, pivot-drain, lessons, pivot, add-seed, custom — inherit it)
and is a byte-for-byte identity for CTI (`agent_name='Bounce-CTI'`,
`prompt_block=''`; roadmap invariant 4.4). Tested by
`backend/tests/test_prompt_builder.py`.

### `backend/graph_store.py`
SQLite-backed store. Tables:

| Table            | Columns (essentials)                                                                                                          |
|------------------|-------------------------------------------------------------------------------------------------------------------------------|
| `investigations` | `id`, `seed_type`, `seed_value`, `created_at`, `status`, `user_id`, `model`, `effort` (extended-thinking level, or NULL = model default), `quota_reset_at` (epoch when a Claude-subscription cooldown lifts), `title` (optional analyst-supplied rename; falls back to `seed_value` in the UI), `vertical` (`cti`\|`osint`\|`dd`, default `cti` — which product vertical the investigation belongs to), `fixture_capture` (0/1, default 0: record this investigation's source responses, EVAL_PROTOCOL §4.C), `context_pool` (0/1, default 0: an admin forced the context pool on for this investigation; 0 = the `BOUNCE_CTX_ENABLED` policy decides) |
| `nodes`          | `id`, `investigation_id`, `type`, `value`, `metadata` (JSON), `tags` (JSON), `confidence`, `source`, `created_at`, UNIQUE(inv,type,value) |
| `edges`          | `id`, `investigation_id`, `src`, `dst`, `relation`, `evidence`, `source`, `confidence`, `created_at`, UNIQUE(inv,src,dst,relation) |
| `events`         | `id` AUTOINCREMENT, `investigation_id`, `kind`, `payload` (JSON), `created_at` — full agent stream + state changes            |
| `cache`          | `key`, `value` (JSON), `created_at` — HTTP response cache (TTL per source). Auth parameters (`key`, `apikey`, `token`…) never enter a key (`http_client.cache_params`); rows written before that are deleted at backend startup by `purge_secret_cache_keys` (pure SQL with `secure_delete`, then a one-off `VACUUM` when rows were removed so no copy survives in the file; logs the count only) |
| `users`          | `id`, `pin_hmac` (UNIQUE), `created_at`, `is_admin`, `allowed_models` (JSON or NULL), `label`                                 |
| `sessions`       | `token` (PK), `user_id`, `expires_at`                                                                                         |
| `shares`         | `token` (PK), `investigation_id`, `created_by`, `created_at`, `sections` (JSON), `expires_at`, `revoked`, `label`             |
| `pivot_tasks`    | `id`, `investigation_id`, `node_type`, `node_value`, `pivot_op`, `priority`, `status` (pending\|running\|done\|skipped\|failed\|deferred), `skip_reason` (defused\|no_api_key\|noise_filter\|queue_ceiling), `result_summary`, `attempts`, `enqueued_at`, `started_at`, `completed_at`, UNIQUE(inv,node_type,node_value,pivot_op). Direct CTI tool calls are auto-reconciled to `done` against the event log (`reconcile_pivots_from_events`); a global `BOUNCE_PIVOT_QUEUE_MAX` ceiling parks new enqueues as `deferred`. |
| `quota_state`    | single-row table (`id=1`): `exhausted_until` (epoch), `message`, `last_seen` — Claude-subscription cooldown shared across the host account |

Node IDs are SHA1 hashes of `(investigation_id, type, value)` (lower-cased) —
so upserts are idempotent. An upsert merges `metadata`, `tags` and
`metadata.sources_seen`; `source`, `confidence` and `created_at` are written
once, by the first report. The `node_updated` event carries those stored
values, so a live client and a reload show the same source and confidence.

`canonical_node_type(type, value, metadata)` disambiguates the TLS-fingerprint
node types agents tend to conflate: `jarm` (62-hex active server fingerprint)
vs `ja3` (32-hex client MD5) vs `ja3s` (32-hex server MD5). It resolves from
`metadata.type` ("JA3 client fingerprint" → `ja3`, "JA3S server fingerprint" →
`ja3s`) then value shape, and is applied inside `add_node` (and mirrored in
`add_edge`/`tag_node` via `_canonical_edge_endpoint_type`, which prefers the
type of an already-stored fingerprint node with that value) so edges and tags
land on the corrected node id instead of a phantom `jarm` one. JARM is never
inferred merely because a value is a TLS fingerprint.

`init_db()` runs idempotent migrations: it `_ensure_column`s `user_id`/`model`/
`effort`/`quota_reset_at`/`title`/`vertical`/`fixture_capture`/`context_pool` on `investigations` and
`is_admin`/`allowed_models`/`label` on `users` for upgrades from earlier
schemas. `vertical` defaults to `'cti'`, so legacy rows and any caller that
doesn't pass one keep the original CTI behaviour (`graph_store.get_vertical()`
also falls back to `'cti'`).

### `backend/evidence_match.py`
Decides which cached source answers are about a node's value, for the evidence
route above. Pure: `like_pattern(value)` gives the coarse SQL prefilter (the
longest run of the value that percent-encoding leaves alone, with `%`, `_` and
the escape character escaped), `key_mentions(key, value)` the exact check that
`graph_store.get_evidence_for_value` runs on each candidate key before it loads
the answer. Rules, all locked by `tests/test_evidence_match.py`:

- The value must be a whole token of the key: a letter or digit on either side
  means a longer token (`11.2.3.45` vs `1.2.3.4`, a longer hash vs its prefix),
  and `.`, `-`, `_`, `@` join when a letter or digit follows them
  (`sub.example.com`, `example.com.evil.net`, `my-example.com`,
  `user@example.com` are other indicators than `example.com`). The wildcard
  queries `%.example.com` / `*.example.com` and a trailing dot are about
  `example.com`.
- In an IPv6-shaped value `:` joins too when a hex digit follows it.
- A URL value must end where the key's URL ends (one trailing `/` tolerated):
  a deeper path or a query string is another URL. A domain does match a
  question about a URL on that exact host.
- The head of the key (verb or source name) and, for `http_client`'s default
  keys, the API's own host are never a mention: a node `rdap.org` is not
  evidenced by every RDAP lookup.
- Case-insensitive for every type (the sources lowercase what they put in their
  own keys); key and value are percent-decoded before the comparison; the value
  is compared as plain text, so `%`, `_` and regex metacharacters match
  themselves.
- A value under `MIN_VALUE_LEN` (3) characters matches nothing, so the route
  cannot return the whole cache. Bookkeeping keys (`fixtures.is_source_key`)
  stay excluded.

### `backend/auth.py`
- HMAC-SHA256 of the PIN with a per-deploy secret stored in `data/secret.key`
  (auto-generated on first run, mode `0600`)
- 6-digit PIN, 30-day session cookie. The admin may have a long code instead
  (12-128 characters, at least one letter)
- Two limits on failed `POST /api/auth/login`, in memory: 5 per 15 min per client
  (exact IPv4, /64 of an IPv6), and `BOUNCE_LOGIN_MAX_FAILURES_PER_HOUR`
  (default 50) for the server. A success clears neither; open sessions are never
  concerned; the server-wide limit does not refuse a long code
- `bootstrap_admin()` runs at FastAPI `startup`: if `ADMIN_PIN` env var is set
  to a 6-digit PIN or a long code, that code becomes the admin's (idempotent).
  When it changed, the admin account keeps its id and its investigations, the
  old code stops working and the admin's sessions end; any other admin account
  is demoted and left without a usable code. If `ADMIN_PIN` is unset or
  malformed, or already the PIN of an ordinary account, nothing changes (the
  log says why, never the code).

### `backend/mcp_servers/graph_mcp.py`
MCP server exposing graph write/read tools + the autonomy engine to the agent:

**Graph CRUD**
- `add_node(type, value, metadata, confidence, source, tags)` — also
  auto-enqueues all applicable pivots for this node into `pivot_tasks`
  (defuse-aware, noise-filter-aware, fan-out capped at 8 high + 4 low priority
  per node, queue-ceiling deferral). Auto-tags documented known-bad tool
  defaults (`pivot_mapping.KNOWN_BAD_MARKERS`) and promotes a known
  actor-handle tag (`ACTOR_HANDLES`) to a first-class `threat_actor` node +
  `attributed_to` edge, and likewise a known phishing-kit tag (`KIT_HANDLES`)
  to a `phishing_kit` node + `uses_kit` edge (provenance preserved).
  **Context-pool tier boundary**: when `source` is `parametric_memory` or
  `web:*` (or `type == "lead"`), the node is collapsed to a `lead`, its
  confidence clamped to ≤ 0.35, and the `unverified` tag forced — the original
  requested type is kept in `metadata.proposed_type` for the promotion path.
  Actor/kit tag promotion is suppressed for leads so a guess cannot be laundered
  into a first-class attribution.
- `add_edge(src_type, src_value, dst_type, dst_value, relation, evidence, source, confidence)`
  — auto-creates a `phantom_autostub`-tagged stub for any missing endpoint so
  edges never dangle (the analyst can spot the unresolved reference)
- `tag_node(type, value, tag)`
- `corroborate_lead(lead_value, verdict, evidence_tool, evidence_value, note,
  promote_as_type, promote_as_value)` — the ONLY path from context-pool material
  to a finding. `verdict` ∈ `corroborated` | `refuted` | `unverifiable`;
  corroboration requires a **primary** source tool as evidence (a `mcp__ctx__*`
  or `mcp__graph__*` tool is rejected). On `corroborated` + `promote_as_*` the
  real typed node is minted with the *primary tool* as its provenance and linked
  back with a `corroborated_by` edge. Closes the lead's `verify_lead` pivot.
- `lead_status()` — counts, corroboration rate, and the leads still awaiting a
  verdict.
- `get_graph(compact: bool = False, stats_only: bool = False)` — full, compact
  (slim metadata), or stats-only (shape + tag counts, no node/edge lists)
- `get_node(type, value)` — fetch one node's full metadata
- `get_report()` — fetch the current `report` node payload (if any)
- `defuse(kind, value, registrant?, registrar?)` — CDN / parking / sinkhole /
  blackhole / dyndns check. Returns `{tags, reasons, sinkhole_kind, should_stop_pivot}`.
  `sinkhole_kind` is one of `blackhole` (null-routed reserved IPs — 0.0.0.0,
  127/8, 240/4, TEST-NET), `monitoring` (vendor / academic sinkhole IPs and NS
  patterns: Shadowserver, Spamhaus, abuse.ch, Microsoft DCU, …), or `le_seized`
  (RDAP registrant / registrar string matches a law-enforcement / vendor
  takedown handler such as `@fbi.gov`, `@microsoft.com`, `ROLR`). LE-seized
  domains return `should_stop_pivot=false` on purpose so the agent keeps
  mining historical residue. Lists live in `backend/defuse_lists.py`.

**Autonomy engine** (drains `pivot_tasks`, drives convergence)
- `next_pivot()` — pop highest-priority pending task, atomically marks `running`;
  attaches `source_state` (key-pool/quota state for the pivot's source) so the
  agent can skip a tool it has no working key for
- `mark_pivot_done(task_id, summary, status)` — close a task
- `queue_status()` — counts: pending/running/done/skipped/failed/deferred + by-op
  (reconciles directly-invoked CTI calls into `done` first)
- `coverage_matrix(only_with_gaps: bool = False)` — per-node pivot coverage
- `requeue_missing()` — close coverage gaps idempotently; also promotes
  queue-ceiling-`deferred` tasks back to `pending`
- `gaps_report()` — group skipped/failed pivots by reason (no_api_key, defused,
  noise_filter, queue_ceiling, ...)
- `quota_status()` — per-source key pool snapshot + `dead_sources` (sources
  flagged systemically non-functional this run via `source_health`, e.g.
  OpenCTI `AUTH_REQUIRED`; auto-skipped at enqueue with
  `skip_reason='source_dead:<status>'`)

`BOUNCE_INV_ID` env var selects which investigation the agent is writing to.

### `backend/mcp_servers/cti_mcp.py`
MCP server exposing ~50 async CTI source tools:

- DNS / pDNS: `dns_resolve`, `reverse_dns`, `mnemonic_pdns`,
  `onyphe_resolver_forward`, `onyphe_resolver_reverse`
- RDAP / WHOIS: `rdap_domain`, `rdap_ip`, `whois_domain`, `whois_ip`
  (classic RFC 3912 TCP/43 client; complements RDAP for fields some
  registries don't yet publish over RDAP — registrar abuse mailbox,
  full registrant org on thin TLDs, OrgAbuseEmail for IP/ASN ranges)
- Certificates: `crtsh_subdomains`, `crtsh_serial`, `crtsh_query`, `onyphe_ctl`,
  `certspotter_issuances`, `certspotter_serial`
- VirusTotal: `virustotal_domain`, `virustotal_ip`, `virustotal_file`,
  `virustotal_resolutions_domain`, `virustotal_resolutions_ip`,
  `virustotal_subdomains`, `virustotal_communicating_files`
- URLScan: `urlscan_search`, `urlscan_result`
- Onyphe Griffin (datascan / threatlist / pastries / geoloc / domain / ip)
- Shodan (free-first — see "Shodan credit policy" below): `shodan_host` (0 credits),
  `shodan_host_count` (0 credits, count + facets), `shodan_api_info` (0 credits),
  `shodan_search` (**1 query credit per 100 results — disabled by default**)
- Shodan InternetDB: `internetdb_ip` — ports/CPEs/CVEs/hostnames, **no key, no credits**
- OTX: `otx_domain`, `otx_ip`, `otx_file`
- ThreatFox: `threatfox_search`
- abuse.ch: `urlhaus_host`, `malwarebazaar_hash`, `malwarebazaar_signature`, `malwarebazaar_filename` (filename-only pivot — returns sample hashes ever reported under that name, used as the primary pivot for `executable_name` seeds), `malwarebazaar_imphash` (PE imphash → sibling-sample cluster, one-call loader-family expansion)
- ip-api: `ip_api_lookup`, `ip_api_batch_lookup`, `ip_api_edns`
- Wayback: `wayback`
- **Phase 3 (added 2026-05-03)**:
  - `abuseipdb_check` — IP reputation (1000 req/day free)
  - `netlas_search` / `netlas_jarm` / `netlas_favicon` — scanner DB (50 req/day)
  - `whoxy_reverse` — reverse WHOIS by email/name/keyword (1500 lifetime)
  - `zoomeye_search` / `zoomeye_jarm` / `zoomeye_favicon` — scanner DB (10k/mo)
  - `criminalip_ip` / `criminalip_domain` — IP/domain intel (~50/day)
  - `openphish_check` — community phishing feed corroboration (no auth)
- **Community knowledge graph (added 2026-05-20)**:
  - `opencti_lookup_indicator` — exact-match IOC enrichment via OpenCTI's
    GraphQL API. Returns score, curated labels (often malware-family names
    like "socgholish", "mintsloader"), and walks `stixCoreRelationships` to
    surface attribution: linked Malware, IntrusionSet, ThreatActor, Campaign,
    AttackPattern (MITRE ATT&CK). Sparse coverage — best-effort enrichment.
  - `opencti_search_actor` — fuzzy intrusion-set / threat-actor lookup with
    aliases + description (for cross-referencing surfaced actor names).
  - `opencti_search_report` — fuzzy report lookup with external_references
    (for chasing the source analysis when a report title appears in the
    indicator response).
- **Phase 2 fingerprint extractor**:
  - `dom_fingerprints(url|urlscan_uuid)` — favicon mmh3 hash (Shodan-compat),
    title SHA1, marketing tracking IDs (GA, GA4, GTM, FB Pixel, Yandex,
    Hotjar, Adobe DTM, MS Clarity, TikTok), form action URLs, inline-script
    SHA1s, crypto wallet addresses (BTC bech32, ETH, XMR)

### `backend/sources/`
One file per source. All async, all cached via `graph_store.cache_get/cache_set`.

Existing: `crtsh`, `rdap`, `dns_tools`, `virustotal`, `urlscan`, `onyphe`,
`shodan`, `otx`, `threatfox`, `wayback`, `ip_api`, `mnemonic`, `abusech`
(URLhaus + MalwareBazaar), and `http_client` (shared HTTPX client + retry; `fetch_page` reads a third-party
page as a stream, bounded in decoded bytes and in total time).

Phase 2 (DOM fingerprinting): `fingerprints` — extracts favicon mmh3 hash
(Shodan-compat), title SHA1, marketing tracking IDs, form actions, inline
scripts, crypto wallet addresses from a page's HTML or a urlscan UUID.

Phase 3 (added 2026-05-03): `abuseipdb`, `certspotter`, `netlas`, `whoxy`,
`zoomeye`, `criminalip`, `openphish`. Each goes through `key_pool.acquire()`
for rotation/cooldown and degrades gracefully when no key is configured.

Community knowledge graph (added 2026-05-20): `opencti` — single GraphQL
endpoint at `$OPENCTI_URL/graphql` (defaults to `https://demo.opencti.io`)
with bearer-token auth via `key_pool.acquire("opencti")`. Three tools wired
into `cti_mcp` (`opencti_lookup_indicator`, `opencti_search_actor`,
`opencti_search_report`). Auto-enqueued as a priority-3 enrichment for
`domain` / `ip` / `hash` / `url` nodes; falls back to `skip_reason='no_api_key'`
when no token is configured. GraphQL `errors[].extensions.code = AUTH_REQUIRED`
triggers a 10-minute cooldown to stop hot-loop retries on bad tokens.

Phase 4 (added 2026-05-21): broad source-coverage expansion.
- `dnsdumpster` — passive subdomain enum (free 50/day, key required)
- `hackertarget` — reverse-IP, host search, geoip (free anonymous, key
  recommended); fallback for VT/Shodan reverse and ip_api
- `leakix` — exposed services + data-leak events on a host (key optional)
- `pulsedive` — risk-scored IOC enrichment with threat-cluster pivots
  (free 500/month)
- `phishtank` — phishing URL verdict, independent of OpenPhish (no auth)
- `circl_lu` — CIRCL Luxembourg hashlookup (NSRL known-good defuse) + CVE
  vulnerability-lookup (both no-auth)
- `alienvault_rep` — AlienVault IP reputation feed, mirrored locally
  every 6h (no auth)
- `censys` — Censys Platform v3 (Bearer PAT) with auto-fallback to legacy
  Search v2 when the key looks like `id:secret`
- `emailrep` — registrant-email reputation grading (10/day anonymous,
  250/month with key)
- `project_honeypot` — http:BL DNS-based blacklist (IPv4 only, key
  required, sync via `socket.gethostbyname`)
- `tor_exits` — live Tor exit-relay set (no auth, 30 min cache);
  `defuse_lists.is_tor_exit()` queries the in-process set so `add_node`
  auto-tags Tor exits with `tor_exit` and skips infrastructure pivots
- `dnstwist` — local CLI (`pip install dnstwist`) for typosquat /
  IDN-homoglyph / bitsquat permutation discovery; strictly passive
- `takeover` — subdomain-takeover heuristic (curated cloud-provider
  fingerprint list, HTTP GET on the host's own root page)

OSINT (Phase 2):
- `username_enum` — free, no-key Sherlock-style username sweep
  (`username_enumerate` tool). Probes a curated manifest of ~49 public
  platforms (dev/social/forum/blog/gaming/creator) for a public profile at
  `/{username}`, using an `e_code`/`e_string`/`m_string` detection model
  (status-only for clean 404 sites; body markers for soft-404 sites). Pure
  `_classify()` core is unit-tested; probing uses `http_client.get_text`
  (raw status/body, transient errors not cached). Anti-bot platforms
  (Instagram/TikTok/X/LinkedIn/Facebook) are surfaced as `deferred` behind an
  **Apify scraping seam** (`_APIFY_PLATFORMS` / `_apify_enabled()`, gated on
  `APIFY_API_TOKEN`) — paid, not enabled; the documented extension point for
  the paid OSINT source tier. Lives in the shared cti pool so both the OSINT
  `username` seed and CTI actor-handle pivots use it; `pivot_mapping` enqueues
  it for `username` nodes. Manifest adapted COPY-DATA (with attribution) from
  blackbird + Sherlock (MIT) — see `THIRD_PARTY_LICENSES`.
- `gravatar` — free, no-key email→public-profile lookup (`gravatar_email`
  tool). Maps `MD5(lowercased email)` to whatever the owner made public:
  display name, preferred username, linked social accounts, personal URLs.
  Strong email→identity pivot (also enriches a registrant email in CTI). Pure
  `_parse_profile()` core is unit-tested; `pivot_mapping` enqueues it for
  `email` nodes. Shared into the cti pool.
- `github_profile` — free, no-key GitHub user enrichment (`github_profile`
  tool, `api.github.com/users/{login}`, 60 req/h unauth; honours an optional
  `GITHUB_TOKEN`). Returns real name, company, location, bio, blog URL,
  self-declared Twitter/X handle, account age — an identity-correlation pivot
  after a username sweep shows a GitHub presence. Pure `_parse()` core is
  unit-tested; `pivot_mapping` enqueues it for `username` nodes. Shared into
  the cti pool.
- `phone_enrich` — offline phone-number enrichment (`phone_lookup` tool) via
  Google's libphonenumber (the `phonenumbers` package, Apache-2.0) — **no
  network, no key**. Returns validity, country / region, carrier, line type
  (mobile / fixed-line / VoIP / toll-free / …), timezones, and canonical
  E.164 / international formats. Powers the new OSINT **`phone` seed type** and
  qualifies a phone IOC (real mobile vs VoIP burner) before pivoting. Pure
  `_parse()` core is unit-tested; `pivot_mapping` enqueues it for `phone`
  nodes. Shared into the cti pool.
- `wallet_enrich` — cryptocurrency wallet on-chain enrichment (`wallet_enrich`
  tool). BTC (bech32 / legacy) via blockstream.info Esplora API (**free, no
  key**); ETH (`0x…`) via Etherscan v2 (needs `ETHERSCAN_API_KEY` via
  `key_pool`, degrades to chain-only without it); XMR / unknown returned
  non-traceable. Surfaces balance, total received/sent, tx count, recent
  activity window, and a counterparty sample — distinguishes a live high-volume
  ransom/scam wallet from a dormant/burner one and opens counterparty pivots.
  Pure `_parse_btc()` / `_parse_eth()` cores are unit-tested; `pivot_mapping`
  enqueues it for `wallet_address` nodes. Shared into the cti pool. The crypto
  approach is a concept port from flowsint (Apache-2.0) — see
  `THIRD_PARTY_LICENSES`.

- `website_enrich` — webpage content extraction (`website_extract` tool) —
  **free, no key**. Fetches a URL and extracts (stdlib regex, no BeautifulSoup)
  the title, a text excerpt, outbound links (internal vs external), external
  domains, emails, and links to known social platforms (GitHub / Twitter-X /
  Telegram / LinkedIn / Instagram / YouTube / TikTok / Facebook) with the
  handle parsed out. The "footprint a site / profile page" OSINT pivot — turns
  one URL into connected identities and infrastructure. Pure `_extract()` core
  is unit-tested; `pivot_mapping` enqueues it for `url` nodes. Shared into the
  cti pool. Concept ported from flowsint (Apache-2.0) — see
  `THIRD_PARTY_LICENSES`.

A `github_commit_emails` tool harvests author emails from a GitHub user's
public push events (the strongest dev-handle→identity pivot).

These add 29 MCP tools, taking the total to ~86. The `circl_hash_lookup`,
`tor_exit_check`, `dnstwist_permutations`, `leakix_host`, and
`pulsedive_indicator` wrappers attach `_pivot_hints` (see `backend/hints.py`)
that steer the agent into NSRL defusion, tor-exit defusion, typosquat
add-nodes, leak triage, and threat-cluster expansion respectively.

### `backend/mcp_servers/dd_mcp.py`
MCP server for the **Due-Diligence (KYB) source pool** (`mcp__dd__*`), mounted
for investigations whose vertical is `dd` (separate from the CTI pool — disjoint
domain + the product's monetisation boundary). Tools:

- `gleif_lookup` — resolve a company by **name or LEI** via GLEIF (`backend/
  sources/gleif.py`; free, no key, **CC0**): legal name, jurisdiction, status,
  legal form, registered address, plus Level-2 "who owns whom" relationships
  (direct/ultimate parent, direct children). Powers the `company` seed.
  ⚠️ Level-2 is **estimated corporate ownership, NOT authoritative beneficial
  ownership (UBO/RBE)** — the DD prompt enforces that labelling, and forbids
  adverse-media / criminal-offence inference (GDPR art. 10 / French art. 46).
- `sanctions_screen` — screen a company/person **name** against the
  consolidated sanctions lists cleared for commercial use (`backend/sources/
  sanctions.py`; free, no key): **OFAC** SDN (US public domain), **EU FSF**
  (Decision 2011/833/EU), **UK UKSL** (OGL v3.0). The lists are large, so they
  are fetched with a dedicated raw client and the *parsed* entries are memoised
  in-process (TTL); per-list parsers are header-tolerant and the matcher is a
  conservative normalised comparison (exact / token-subset / Jaccard, no fuzzy
  dep yet). Returns scored candidate hits + `sanctioned: bool`. ⚠️ Hits are
  **candidates for human review**, never an automated determination. (UN SC and
  World Bank are excluded — their terms forbid commercial redistribution.) A
  `sanctions_screen_batch` variant screens every company+person name in one
  call (lists fetched once) to avoid per-node fan-out.
- `companies_house_lookup` — UK Companies House (`backend/sources/
  companies_house.py`; free key, HTTP Basic; **OGL v3.0**). Resolve a company by
  name or number → profile + **officers** (directors/secretaries) + **PSC**
  (persons with significant control). Officers/PSC become `person` nodes the
  agent sanctions-screens (company → directors → sanctions). DOB is exposed as
  month/year only (GDPR). Degrades gracefully (`available: False`) without
  `COMPANIES_HOUSE_API_KEY`. PSC is registry-declared control — still labelled
  ESTIMATED ownership, not authoritative UBO.
- `edgar_lookup` — SEC EDGAR (`backend/sources/edgar.py`; free, no key, US
  government public domain — a descriptive `User-Agent` is required). Resolve a
  **US-listed** company by name / ticker / CIK → official name, CIK, tickers +
  exchanges, SIC industry, state of incorporation, business address, former
  names (aliases), recent filing types. Complements GLEIF / Companies House for
  US issuers; returns `found: False` for private/non-US entities. (Officer /
  insider extraction from Forms 3/4/5 is a later slice.)
- `recherche_entreprises_lookup` — French registry (`backend/sources/
  recherche_entreprises.py`; the gov "Recherche d'entreprises" API; free, no
  key, **Licence Ouverte 2.0**; aggregates INSEE Sirene + INPI RNE). Resolve a
  FR company by name or SIREN → identity (SIREN, legal name, status, legal form,
  activity, creation date, address) + **dirigeants** (officers). Natural-person
  dirigeants → `person` nodes (sanctions-screened); corporate dirigeants →
  `company` nodes. Closes the KYB loop for France like Companies House does for
  the UK. Officer data is GDPR-regulated (factual use only); ownership stays
  ESTIMATED.

### `backend/key_pool.py`
In-process API key pool with round-robin rotation, cooldown on 429
(`mark_rate_limited(src, key, cooldown_seconds)`) and full-day cooldown on
quota exhaustion (`mark_quota_exhausted(src, key)`). Reads keys from env in
two formats per source: `<PREFIX>_API_KEYS=k1,k2,k3` (multi, takes
precedence) or `<PREFIX>_API_KEY=k1` (single, legacy). Per-source short
names: `vt`, `urlscan`, `onyphe`, `shodan`, `otx`, `abusech`, `abuseipdb`,
`certspotter`, `netlas`, `whoxy`, `zoomeye`, `criminalip`, `opencti`. Sources call
`acquire(src)` and degrade gracefully when None is returned.

### Shodan credit policy (`backend/sources/shodan.py`, `backend/config.py`)

A Shodan **Membership** grants 100 query credits + 100 scan credits per month,
shared by every investigation on the instance and reset monthly (rollover is not
documented — don't count on it). The important asymmetry: **nearly the whole API
is free**, so the platform is wired free-first.

| Call                          | Credits | Notes                                    |
|-------------------------------|---------|------------------------------------------|
| `internetdb_ip`               | 0       | **no key at all**; ports/CPEs/CVEs/hostnames/tags; ~weekly refresh, no banners |
| `shodan_host`                 | 0       | full record incl. banners, TLS, JARM     |
| `shodan_host_count`           | 0       | result count + **facets** for any query, filters included |
| `shodan_api_info`             | 0       | plan + remaining credits + local policy  |
| `shodan_dns_resolve`/`_reverse` | 0     | bulk DNS, one call for many names        |
| `shodan_search`               | **1 per 100 results** | only when the query has a filter or pages past page 1 — i.e. every useful CTI pivot |

Because every high-signal pivot query is filtered, `shodan_search` is **disabled
by default**. It returns a structured refusal *without issuing any HTTP request*
(so a credit cannot be spent) naming the free equivalents. Operators opt in with
`BOUNCE_SHODAN_ALLOW_CREDITS=1` and may cap per-process spend with
`BOUNCE_SHODAN_CREDIT_BUDGET=N`. Policy lives in `config.shodan_credits_allowed()`
/ `config.shodan_credit_budget()` (read live from env, not captured at import).

Consequences elsewhere:
- **Pivot queue** — `shodan_search` is in `pivot_mapping.CREDIT_METERED_OPS`, so
  while credits are off it is enqueued as `skipped` with
  `skip_reason='credit_metered'` (visible in `gaps_report` as a deliberate cost
  decision, not a silent omission). The free `shodan_host_count` is queued in its
  place on `jarm` / `favicon_hash` / `asn` nodes.
- **Mandatory tools** — no seed type may mandate a credit-metered call (a
  mandatory tool the guard refuses could never be satisfied, so the follow-up
  phase would nag forever). `jarm` / `asn` seeds mandate `shodan_host_count`;
  `ip` seeds mandate the keyless `internetdb_ip`. Locked by
  `tests/test_seeds.py::test_mandatory_tools_never_require_credit_metered_ops`.
- **On-demand scanning (`/shodan/scan`) and Network Alerts are deliberately not
  implemented**: scanning spends scan credits *and actively touches the target*
  (breaking the passive-only posture), and alerts mutate the account's persistent
  monitoring state, which an autonomous agent should not do.
- **Transport** — Shodan reports rate limiting as an `error` key with **HTTP
  200**, so status code alone is not a success signal; `_unwrap` detects
  error-in-200, never caches it, and maps systemic failures (auth / tier /
  quota) onto `source_health`. Calls are spaced ≥1.5s (documented limit: 1/s).

### `backend/pivot_mapping.py`
Per-node-type pivot rules. `pivots_for(type, value, has_key, defused)`
returns `[(pivot_op, priority, skip_reason_or_None)]`. Defused nodes only
receive doc-only pivots (rdap, dns_resolve); the rest are inserted as
`skipped` with `skip_reason='defused'`. No-key sources are inserted as
`skipped` with `skip_reason='no_api_key'` so they surface in `gaps_report`.
Credit-metered ops (`CREDIT_METERED_OPS`) are inserted as `skipped` with
`skip_reason='credit_metered'` unless credit spending is enabled.
Unregistered node types return `[]`. The rule table is keyed by canonical type
and shared across verticals; `register_pivots(type, rules, replace=False)` is
the cross-vertical extension point (OSINT/DD source modules add their node-type
pivots at import time instead of editing the monolith), and
`known_pivot_types()` lists the registered types.

Also exports `CLOUD_ASNS` (multi-tenant cloud/CDN ASN list, used by the
convergence check), per-node fan-out caps (`MAX_HIGH_PRIO_PER_NODE=8`,
`MAX_LOW_PRIO_PER_NODE=4`), per-hop cap (`MAX_NEW_NODES_PER_HOP=30`), and
`discriminating_marker(type, tags, metadata)` — the predicate used by the
convergence criterion (jarm, ja3, ja3s, favicon_hash, cert_serial, tracking_id,
wallet_address, email, **person**, plus non-CDN/non-blackhole ip/domain/ns/asn).

### `backend/defuse_lists.py`
Hardcoded lists for noise filtering:
- CDN IP ranges (Cloudflare, Fastly, Akamai, CloudFront, GCP)
- Parking nameservers + parking CNAMEs + parking registrant orgs
- DynDNS TLDs (DuckDNS, No-IP, DDNS.net…)
- Known sinkhole IPs (Shadowserver, Microsoft DCU, OpenDNS, Spamhaus,
  abuse.ch, Team Cymru, FBI/DoJ historical landings)
- Known sinkhole NS substrings (`.shadowserver.org`, `.spamhaus.org`,
  `.abuse.ch`, `sinkhole.*`, `rpz.*`, `blackhole.*`, Microsoft DCU NS, …)
- Blackhole IPs + ranges (`0.0.0.0`, `127/8`, `240/4`, TEST-NET-1/2/3, …)
  — distinct from monitoring sinkholes: these mean the domain has been
  intentionally null-routed rather than handed to a monitoring vendor.
- LE registrant patterns (`@fbi.gov`, `@microsoft.com`, `@shadowserver.org`,
  `Registrar of Last Resort`, …) — when present in the RDAP registrant /
  registrar field, `defuse_check(..., registrant=…, registrar=…)` flags
  `sinkhole_kind="le_seized"`, keeping the historical workflow active.

### `backend/refang.py`
Defang→fang IOC normalisation (`evil[.]com` → `evil.com`,
`hxxps://bad(.)site` → `https://bad.site`, `user[at]evil[dot]com` →
`user@evil.com`). Used at the API boundary so the rest of the codebase only
ever sees live values.

### `backend/pdf_import.py`
Extracts text + IOCs from a CTI report PDF (regex + refang). Used by the
`/api/investigations/from_pdf` endpoints to bootstrap an investigation from
a vendor write-up.

### `backend/sample_import.py`
Handles the malware-sample / command-line ingestion path
(`/api/investigations/from_sample`). Two flavours:

- ``handle_file_upload(blob, filename)`` — hashes the uploaded binary
  (SHA256/SHA1/MD5 + size), sniffs the container type (PE/ELF/Mach-O/zip/
  pdf/gzip/7z/rar/script/text via magic bytes + filename heuristics), and
  when the file decodes as text, also extracts embedded IOCs and produces
  a `command_line` context node. The SHA256 is the primary seed; embedded
  IOCs are queued as add-seeds.
- ``handle_text_paste(text)`` — refangs + IOC-extracts the pasted snippet
  (reuses ``pdf_import.extract_iocs``), graphs the raw text on a
  `command_line` node, and seeds the investigation with the strongest
  extracted IOC. If no IOCs are present, the `command_line` node IS the
  seed and the raw text is passed to the agent as ``report_context``.

Neither helper persists the binary on disk — only hashes, metadata, and up
to ``SCRIPT_TEXT_MAX`` of decoded text are retained.

### `backend/osint_export.py`
Renders an OSINT investigation as a Markdown **identity dossier** — the
identity-centric counterpart to `action_exports.py`. `render_dossier(graph,
inv)` (pure, no DB) lays out the subject, footprint summary (from the
`investigation_summary` report node), discovered accounts / handles, identifiers
(emails, phones with carrier/line-type, wallets with chain/balance), domains,
infrastructure, connections, key findings, and provenance. Served at
`GET /api/investigations/{id}/osint_dossier`; the report panel exposes a
**Dossier** download button.

### `backend/dd_export.py`
Renders a `dd` investigation as a Markdown **KYB dossier** — the entity-centric
counterpart to `osint_export.py`. `render_kyb_dossier(graph, inv)` (pure, no DB)
leads with **sanctions exposure** (the headline KYB finding), then the subject
identity, corporate hierarchy (parent/subsidiary edges), officers / PSC
(`person` nodes), and provenance. Always emits the two disclaimers: ownership is
ESTIMATED (not authoritative UBO/RBE), and sanctions hits are candidates for
human review. Served at `GET /api/investigations/{id}/kyb_dossier`; the report
panel exposes a **KYB** download button.

### `backend/pdf_report.py`
Renders an investigation as a downloadable PDF (DejaVu Sans TTF for full
Unicode support).

### `backend/stix_export.py`
Renders an investigation as a STIX 2.1 bundle (JSON) via `generate_stix_bundle`,
or as a STIX-flavoured CSV of observables via `generate_csv` (one row per
observable, columns map onto OpenCTI's CSV mapper for direct workbench import).

The bundle builder is split into a DB-backed entrypoint (`generate_stix_bundle`)
and a pure, unit-testable `build_stix_bundle(nodes, edges, inv, inv_id, tlp=)`.
Conformance contract enforced by the pure builder (locked by
`backend/tests/test_stix_export.py`):
- **SCO hygiene** — cyber-observables (domain-name / ipv4 / ipv6 / url / file /
  email-addr / autonomous-system / x509-certificate) carry NO `confidence`,
  `labels`, `created`, `modified` or `created_by_ref` (those are SDO/SRO-only
  common properties; a strict validator rejects them on SCOs).
- **Valid emails only** — `email-addr` is emitted only for RFC-valid addresses;
  privacy-hashed WHOIS tokens (e.g. `f651612a2f356ad3s@`) are dropped and kept
  on the report as `x_bounce_unmodelled_observables` instead of a malformed SCO.
- **TLP marking** — a canonical TLP marking-definition (default `TLP:AMBER`,
  selectable via the `tlp` arg) is added and referenced by every object's
  `object_marking_refs`.
- **Spec-valid relationships** — each SRO is checked against the spec's allowed
  source/target type pairs (`_REL_RULES`); a reversed `resolves-to`
  (ipv4 → domain) is flipped, and any out-of-spec pair degrades to `related-to`
  with the original Bounce relation preserved in `x_bounce_relation`.
- **Indicators** — observables tagged malicious/suspicious are promoted to
  `indicator` SDOs with a real STIX `pattern` (e.g. `[domain-name:value = '…']`)
  so the bundle ships deployable detection logic, not just a flat IOC list.
- **Report** — carries `report_types: ["threat-report"]` (SHOULD) alongside the
  legacy `threat-assessment:*` label.
- **Context-pool exclusion** — `lead` nodes and any node still tagged
  `unverified` / `refuted` / `unverifiable` are skipped, and named on the report
  as `x_bounce_unverified_leads_excluded`. The report SDO is emitted even when
  nothing was modellable but something was withheld (falling back to
  `object_refs: [identity]`, which STIX requires to be non-empty), so a bundle
  where everything was excluded still says so instead of arriving silently empty.

### `backend/citation.py`
**Checked citations.** The `source` of `add_node` / `add_edge` is written by the
model; the server no longer takes it on trust. In `graph_mcp`, a node is a fact
only if (a) a tool of the cited source was called in **this** investigation and
(b) the value appears in that tool's answer as recorded in the event log
(`agent_user` tool results), after normalisation (case, defang, IDN both ways,
`host:port` → host, URL → host, abuse.ch dashed tag form, an IP with `_` in a file name, `AS` prefix, a
2-letter country code as a JSON token). Otherwise it is kept as a lead: tag
`unverified` (so `is_actionable` keeps it out of the blocklist, detection,
takedown and STIX, and dossiers / PDF list it under the leads heading),
confidence ≤ 0.35, and `metadata.citation` (written by the server only) says
why. A later checked write lifts it; a later weaker write does not downgrade a
checked node. Tag promotion (`tag_promotion`) never verifies: the promoted
`threat_actor` / `phishing_kit` node is a lead unless a source already ratified
it, and its edge is a lead edge (≤ 0.35). An attribution edge (`attributed_to`,
`operated_by`, `uses_kit`, `related_actor`) whose cited source's answer does not
name the actor is stored with source `unverified:<source>`; STIX drops lead
edges (`is_lead_edge`), and a checked attribution replaces a lead edge on
upsert. An endpoint an edge creates itself (auto-stub) gets the same check
against the source the edge cites, and is `unverified` until a source has it. The seeds are
`declared`; `report` nodes are not checked. Only the server records an origin
that is not a source answer: what the user adds and what an import brings is
written by the server (`graph_store.add_node`, no `citation` key), and a
`source` the agent writes as `user` / `analyst` / `import` / `pdf_import` /
`sample_import` / `seed` is no citation (lead). Three more bypasses are closed:
an **echo** (a value that appears only in answers to calls whose input held it,
"not found: x", verifies nothing unless it is a seed, a node the server wrote,
or in some answer to another query); a **truncated source name** (a cited name
designates a tool whole or as the prefix before `_`: `virustotal` →
`virustotal_domain`, never `c` or `web`); an **attribution read in an answer
about something else** (the answer naming the actor must also hold the
attributed node, in its call or its text). Locked by
`tests/test_citation_check.py`, one test per bypass.

### `backend/context_pool.py`
The **second epistemic tier**. The ~90 source tools return *observations*; this
module governs the two weaker inputs — the agent's **parametric memory** and
**open-web text** — under one rule:

> Claude is not another source. Claude is the *hypothesis generator*, and the
> existing source pool is its *jury*.

Everything entering through the context pool becomes a **`lead` node**, never a
typed IOC:

| Property | Value | Enforced in |
|---|---|---|
| `source` | `parametric_memory` or `web:<host>` | `ctx_mcp` |
| `confidence` | clamped ≤ `0.35` | `graph_mcp.add_node` (server-side, not prompt) |
| lifecycle tag | `unverified` → `corroborated` \| `refuted` \| `unverifiable` | `graph_mcp.corroborate_lead` |
| exports | excluded from blocklist / detection / takedown / STIX | `is_actionable()` |

Key functions: `is_lead_source`, `cap_lead_confidence`, `claim_type_denied`
(the **mechanical** legal guardrails — DD adverse-media and special-category
claims are refused at the tool boundary, not by prompt convention),
`is_primary_evidence_tool` (a context tool may never corroborate a context
tool — memory confirming memory is circular), `corroboration_stats` (the
per-run hallucination thermometer), `check_fetch_url` /
`check_fetch_host_address` (SSRF guard), `split_leads` +
`leads_markdown_section` (shared dossier rendering), and the enablement policy
`context_pool_enabled` (default **on for `osint` + `dd`, off for `cti`**).

Because a lead is capped, tagged and non-exportable, the same mechanism defends
against **prompt injection**: text injected into a fetched page can only ever
mint a low-confidence lead that a primary source must ratify.

### `backend/mcp_servers/ctx_mcp.py`
MCP server exposing the context pool as `mcp__ctx__*`, mounted alongside the
vertical's source pool (its own namespace → counted, budgeted and whitelisted
separately from the `BOUNCE_TOTAL_CTI_BUDGET` the EVAL §4.5 bands are calibrated
on). Tools:
- `recall_prior_knowledge(subject, claim, claim_type, verifiable_by, falsifier,
  self_confidence)` — **no network, no cost**. Forces prior knowledge out of the
  report prose (where it currently leaks untraced) into an auditable, falsifiable,
  queued-for-verification record. Requires the model to name the tool that would
  test the claim and the observation that would kill it.
- `web_search(query, …)` / `web_fetch(url, …)` — cached (deterministic eval
  replay), SSRF-guarded, size-capped, budget-charged. Content is returned with an
  explicit untrusted-data warning.
- `context_budget()` — remaining allowance + the vertical's forbidden claim types.

### `backend/sources/web_context.py`
The open-web source behind `web_search` / `web_fetch`. Search backends in
precedence order: Brave (`BRAVE_SEARCH_API_KEY`) → Serper (`SERPER_API_KEY`) →
keyless DuckDuckGo HTML (best-effort fallback). Every response is cached in the
`cache` table so an eval re-run replays byte-identical content instead of that
hour's SERP. `web_fetch` applies the scheme allowlist, a pre-DNS host check, a
post-DNS check on every resolved address, a redirect re-check, and a byte cap.

### `backend/fixtures.py` (EVAL_PROTOCOL §4.C)
Capture and offline replay of source responses, so two eval runs on the same
code see the same data. Stdlib only, imported by `graph_store` and set up by
`run_mcp.py` (`activate_for_process()`) before any other backend import.

- **Hook points.** `graph_store.cache_get` / `cache_set`: every source memoises
  its answer there under a source-specific key, so capture covers a new source
  without touching it. Capture records writes **and hits** (a warm cache still
  answered the agent). `dns_tools.resolve_all` / `reverse_dns` keep no cache
  entry and go through `fixtures.through()`.
- **What is a source key.** Everything except `BOOKKEEPING_PREFIXES`
  (`counter|`, `source_health|`, `pdf_source:`, `sample_source:`): budgets,
  dead-source marks and uploaded context are recomputed by the replayed run.
- **Capture** (`BOUNCE_FIXTURE_CAPTURE_DIR`, set by `agent_runner._fixture_env`
  to `data/fixtures/capture/<inv_id>/` when `BOUNCE_FIXTURE_CAPTURE=1` is in the
  env or `.env`, or when the investigation was created with `capture: true`,
  stored in `investigations.fixture_capture`): one
  file per key, `<sha256(key)[:24]>.json` = `{key, source, value}`, canonical
  text (same response → same bytes), the response's own key order kept, atomic
  writes. A capture error is logged and swallowed: it never breaks the live run.
  The per-investigation flag is read on every spawn, so resume, pivot, add-seed
  and custom prompts keep recording into the same directory; a rerun deletes
  the previous run's capture first, and deleting the investigation deletes its
  capture (`agent_runner.reset_fixture_capture`).
- **Replay** (`BOUNCE_FIXTURE_DIR`): a source key is answered from the set
  whatever the TTL; `cache_set` of a source key is a no-op; a miss makes
  `http_client` raise `httpx.ConnectError("fixture replay: no recorded response
  for …")` before any request, and is appended to `BOUNCE_FIXTURE_MISSES`
  (`data/fixtures/replay-misses/<inv_id>.jsonl`). `install_offline_guard()`
  refuses `socket.getaddrinfo` and every socket `connect`/`sendto`/`sendmsg`
  that would leave the machine, in the MCP process, so a source with its own
  client (Shodan, InternetDB, WHOIS port 43, DNS) can never fall back to the
  live internet either. Literal loopback IPs and Unix sockets stay open for the
  event loop's own plumbing; a host name (even `localhost`) does not resolve. A replay directory that does not
  exist stops the server at launch (a typo would otherwise score a run where
  every source "failed").
- **Secrets.** Before any write, the value of every env var whose name contains
  `KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `AUTH` or `CREDENTIAL` (so
  `NETLAS_APIKEY` too), plus `OPENCTI_URL`, is replaced by `<secret:SOURCE>` in
  key and value (values of 8 characters or more), and a write still containing
  one is refused. Lookups redact
  the same way. `_env.json` records the NAMES of the keys present at capture;
  replay stands in `fixture-replay-<NAME>` for those (and only those, so a
  source that had no key still answers "no key"), which redacts to the same
  placeholder: a replay needs no API key. `eval/fixture_tool.py verify` is the
  gate before a commit (`.env` values, credential shapes in keys); `promote`
  builds and verifies the set in a temp dir and writes nothing to the tree when
  it fails.
- **Limits.** Replay pins the data, not the agent's sampling: the miss log is
  the measure of drift. Source calls made by the main process (the DD sanctions
  sweep) are replayed but not network-guarded: run replay on a dev instance.
  `get_evidence_for_value` reads the `cache` table directly and sees nothing in
  a replay.

### `run_mcp.py`
Standalone MCP launcher (at project root). Used as `command` in generated
`data/mcp-{id}.json` configs. Adds the project root to `sys.path` and runs the
specified MCP server module. Cross-platform: works whether invoked by Windows
Python or WSL Python. Writes a startup trace to `data/mcp-launcher-*.log`.

### `eval/results_digest.py` → `EVAL_RESULTS.md`
Offline, stdlib-only renderer of the published eval digest. Parses every
`runs/<date>_<sha>/scorecard.md`: the v2 case table (column `Overall`, rows kept
only when `Status == done`) and, when present, the v3 capability table (column
`CAP`, positive cases vs negatives `N1..N3`). A run with neither table is listed
as blocked (never scored) only if its scorecard carries the `RUN STATUS: BLOCKED` line; otherwise the
script raises, so a format change cannot pass for an outage. The headline trend is computed only on runs that
completed the whole fresh subset (cases 2, 3, 8, 9, 12), so a smoke run cannot
read as progress; the page also states the measurement's limits (self-graded,
rubric changes, model change, data decay, Goodhart on CAP). Not part of the
running service. `--check` returns 1 when `EVAL_RESULTS.md` is stale, and
`backend/tests/test_eval_results_digest.py` calls it, so CI fails if a run is
archived without regenerating the page. It also publishes the latest
bare-model baseline (`eval/baseline/<date>/results.json`, next section).

### `eval/baseline.py` → `eval/baseline/<date>/`
The same model without Bounce-CTI (EVAL_PROTOCOL §4.D, roadmap J4). `run --arm
memory|web` gives each case's seed to `claude -p` with no tool, or with only
the CLI's WebSearch/WebFetch, from an empty temp directory (no `CLAUDE.md`), no
MCP server and a filtered environment; it keeps `stream.jsonl`, the parsed
`answer.json`, and a `graph.json` + `transcript.json` in the shapes
`eval/fetch.py` writes, with run facts in `run.json` (model from the init
event, hosts fetched, hosts linked from search results, refused tool calls;
`compare` re-derives the last three from `stream.jsonl`). WebFetch connects from
the machine that runs the eval, so it is granted host by host on
`eval/reference_hosts.py` (minus the seed's own host) and the CLI refuses the
rest: the web arm never opens the seed's infrastructure. `run` exits 3 before the
next seed if the stream shows a host opened off that list. It scores every side with
`scorer.score_case(case, out_dir)` / `score_negative(neg, out_dir)` and, with
`--write`, leaves `results.json` (scores only) and `results.md`. A citation the
model writes is kept as `claimed_*` metadata, never as provenance; the
baseline's corpus is the tool results only, not its own text or queries.
Stdlib only, not part of the running service; locked by
`backend/tests/test_eval_baseline.py`. `run --seeds <batch>/seeds.json P1 …`
runs a prospective batch's seeds instead of `cases.py`'s (next section).

### `eval/prospective.py` → `<batch>/`
Prospective cases (EVAL_PROTOCOL §4.E): fresh seeds, every arm run in one
window, judged after a horizon by what an independent feed lists later. `seal`
reads `<batch>/seeds.json` and one `<arm>/<label>/graph.json` per arm and seed,
keeps as claims what `backend.action_exports._iter_actionable` would ship
(domain, ip, url, hash; no lead, no unverified or defused node; the seed left
out), asks the judge about each, and writes `manifest.json` plus
`commitment.json` (the manifest's sha256 and counts, no value: the part to
commit at T). `check` repeats the lookups after `due_at` (exit 3 before, unless
`--early`), and `score` classes each claim known / ahead / unconfirmed / benign /
undetermined and gives per arm `ahead_share` and a pooled recall. Both refuse a
manifest whose hash is not the committed one (exit 1). Judge v1: OTX pulses,
keyless, a domain asked under `hostname` and `domain`, 3 s between requests; a
failed lookup is undetermined, never "in no pulse", and a lookup failed at T
seals nothing (exit 4: seal again later, or with `OTX_API_KEY`). Before any
lookup, `seal` reads when each seed's run of each arm started (`bounce.json`,
`pivot-1.json`, or baseline.py's `<label>/run.json` `started_at`) and refuses a
start more than 48 h after the seed's `first_seen` (rule 1 at run time) or
outside [first listed, seal], a Bounce-CTI run not `done` (or a `bounce.json`
filled for other seeds), a web run that ended
without an answer, and an arm with no start times unless `--allow-unstamped`.
The starts go into the manifest (`arms.<arm>.runs`), the window into the
commitment (`runs`). `--drop LABEL=<reason>` leaves a seed out at the seal
(the contamination rule) without editing `seeds.json`, whose sha256 ties the
stamped arms to the batch: the manifest keeps it under `dropped`, the
commitment lists its label (`seeds_dropped`). Stdlib plus
`backend.action_exports` and `backend.eval_judge`, not part of the running
service; locked by `backend/tests/test_eval_prospective.py` and
`test_eval_prospective_arms.py`.

`bounce --batch <b> --out <dir>` fills the Bounce-CTI arm through the server:
`POST /api/investigations` per seed (opus-5, `vertical: cti`, optionally
`context_pool: true`), one at a time (the runs spend the operator's
subscription), its row in `GET /api/investigations` polled until it ends,
`POST /resume` (at most twice) after `quota_exceeded` or `error: interrupted`,
and `GET /api/investigations/{id}/graph` written only for a run that ended
`done`. `<dir>/bounce.json` records each run at submission, before the POST
is answered (then the server id, the server's start time, status, resumes), so
a second call picks up where the first stopped and never submits a seed twice:
a submission with no answer is looked for in `GET /api/investigations` (same
seed and model, started since, `find_submitted`); exit 5 while a run is not done.
A server briefly out of reach (connection refused, a 5xx during a restart) is
polled through; a 4xx (an expired session) stops the command.

With `--server <url> --cookies <jar>` (an admin session), the batch uses the
server: `seeds` asks `GET /api/admin/eval/fresh_iocs` and picks by a fixed rule
(`pick/2`, chosen entries read by id first: eligible only, one seed per family, the family's newest entry,
families newest first, `--avoid` the families of an earlier lot), writing
`seeds.json` once; `preflight` judges the seeds alone; `seal` and `check` ask
judge v2 through `POST /api/admin/eval/judge`, 20 claims a request. A batch is
checked by the judge that sealed it. Judge v2 has a positive control: a seed
picked from ThreatFox must be listed in the judge's `threatfox` section at T,
or nothing is sealed (exit 4), since a section blind to a known presence makes
every absence worthless. A seed the search misses is read by its id (route
`entries`): still in the feed with the seed's value, it is `late` (accepted at
T while the search returns another seed of the feed, recorded in
`control_at_t`); gone, another value or unreadable is a refusal. The check's
control is strict (`control` in the check file): a present seed still missed
is a blind search and `score` refuses the check (exit 4); a gone one is
`withdrawn` and reported. Every batch also pre-registers a secondary horizon (30
days, `--secondary-horizon-days`; `check --secondary` waits for it). Under
judge v2, a claim the check finds in an abuse.ch entry dated before the seal is
`known` (`known_late`), not `ahead`, and `score` adds per arm the sections that
confirmed each `ahead`, the `ahead` confirmed independently of the seed
(another feed than the seed's, another author than its reporter) and the days
from the seal to the first dated confirmation.

### `backend/pivot_arm.py`
The mechanical arm of a prospective batch. `run(type, value)` parses each
`mandatory_tools` call example (literals only), awaits the tool from the cti
pool with a 120 s timeout, extracts public IPs, domains, URLs and 32/40/64-hex
hashes from the answer (keys starting `_` are hints, skipped), tags them with
`defuse_check`, and keeps what `_iter_actionable` lets through (at most 300
nodes). Nothing judges them: no node is tagged malicious. No subprocess, no
`agent_runner` (locked by `tests/test_pivot_arm.py`).

### `backend/eval_judge.py`
The server side of prospective cases. `fresh_iocs` is ThreatFox `get_iocs`
turned into candidates (`ip:port` → ip, domain, url, md5/sha1/sha256 → hash),
each excluded by the §4.E rules it breaks: first listed over 48 h ago, no family
(`unknown`), confidence under 50, a compromised site, a non-public address, a
shared platform (the agent's CDN / sinkhole / Tor / dyndns / cloud-platform
lists plus `SHARED_HOSTS`: shorteners, file and code hosting, paste sites,
tunnels). `judge` asks each claim of OTX (both `hostname` and `domain` for a
domain), ThreatFox `search_ioc`, URLhaus (host or URL) and MalwareBazaar
`get_info`, by type. ThreatFox searches by substring, so a listing counts only
when its indicator is the claim (an `ip:port` on the claimed host for an ip).
Listed in any section is listed; "in no listing" needs every section that can
express the value; a section that cannot is `n/a`, which includes a value the
source refuses (OTX's 400 on an unparsable name or a private address,
ThreatFox's `illegal_search_term`). Requests go out with
`urllib`, never through `graph_store`'s cache (a check answered from the cache
would repeat T). `entries` reads a seed's ThreatFox entry by id (`ioc` query)
and searches its value back, wildcard and `exact_match`, so the positive
control can tell a gone entry from a search that does not return it yet.
Locked by `backend/tests/test_eval_judge.py`;
`backend/tests/test_sources_read_only.py` checks that it and every source only
read (every non-GET request to a listed lookup endpoint, abuse.ch read verbs
including ThreatFox `ioc`, no upload, no submission path, no GraphQL mutation).

### Static demo: `backend/demo_snapshot.py`, `eval/demo_export.py`, `frontend/demo/`
One investigation frozen into a JSON snapshot that a static page renders with
`SharedView`, so a reader clicks through a real run with no backend, no PIN and
no API key (roadmap J3).

- **What a snapshot holds** (`demo_snapshot.from_view`): exactly what a share
  link with `graph` + `report` + `timeline` shows (`graph_store.share_view`,
  the function `get_share_payload` now wraps), minus agent session/request ids,
  token usage, the MCP config path and working directory, thinking blocks, and
  everything but the text and tool calls of an assistant message. Report chats
  never go in. Plus `share.demo`: format, label, model, export time.
- **Checks** (`demo_snapshot.check`): the value of any secret of the instance
  that ran the investigation, or a caller-forbidden word, refuses the snapshot;
  a credential shape (`key=…`, `Bearer …`) is a warning that shows only the part
  before the value.
- **Two ways to make one**: the owner route
  `GET /api/investigations/{id}/demo_snapshot` (server's `.env` + environment),
  or `python eval/demo_export.py <inv_id> <name> --db … --dotenv …`, which opens
  the database read-only, copies the investigation's rows into a throwaway
  database, and refuses to run when it cannot read the `.env` it must check
  against (exit 2: checking against nothing would pass on nothing). Snapshots
  live in `eval/demo/<name>.json` (see `eval/demo/README.md`).
- **The page**: `frontend/vite.demo.config.js` (`npm run build:demo` →
  `frontend/dist-demo/`, relative base, any static host) builds
  `frontend/demo/index.html` → `src/demo.jsx` → `SharedView` with `demoSrc`,
  and copies `eval/demo/*.json` to `dist-demo/data/` (`?case=<name>` picks one).
  The app build (`vite.config.js`, served by FastAPI) is unchanged.
  It must be served over HTTP (`python3 -m http.server 8000 --bind 127.0.0.1
  --directory frontend/dist-demo`). Opened from disk (`file://`), the browser
  refuses its module script and the snapshot fetch, so `demo/index.html`
  carries a hint inside `#root`, unhidden by an inline classic script only on
  `file:`, plus a `<noscript>` (React replaces both over HTTP; pinned by
  `backend/tests/test_demo_page_offline.py`).
  `.github/workflows/demo-pages.yml` publishes it to GitHub Pages, **by hand
  only** (`workflow_dispatch`), and refuses a build with no snapshot.

### `frontend/`
React 18 + Vite + Cytoscape.js (cose-bilkent layout). No router — view
switching is local state.

| File              | Responsibility                                                                            |
|-------------------|-------------------------------------------------------------------------------------------|
| `main.jsx`        | React entrypoint                                                                          |
| `App.jsx`         | `MainApp`: owns the graph state, the Cytoscape instance, the WebSocket event pump and the investigation actions, and composes the panels; `AppRoot` routes between login, share link and app |
| `components/`     | Panels fed by `MainApp` through props: `Sidebar` (`NewInvestigationForm`, `InvestigationHistory`, `AddSeedPanel`, `RunProgress`, `AgentLog`), `GraphPane` (canvas, toolbar, filter chips), `GraphLegend` (opened on demand: the node types present, each in its shape and colour, and the border meanings present), `ReportTab` (`LeadsCard`, `HypothesisCard`, `BudgetLog`), `NodeTab` (`StaticAnalysis`, `NodeProvenance`), `TimelineTab`, `ActionsPanel`, `ChatTab`, `PromptBox`, `PickedChips`, `HighlightedText`, `CopyLabel` (the label of a copy button: both texts stacked, so the button keeps one width; the check mark of "copied" draws itself), `BusyLabel` (the same for a button whose action runs), `Icon` (one icon of `lib/icons.js` as an inline SVG: 1em, `currentColor`, hidden from assistive technology) |
| `hooks/`          | State slices of `MainApp`: `useRunSettings`, `useNewInvestigation`, `useNodeData` (lead stats, cross-investigation hits, node note, `useNodeTies`: the selected node's edges), `useQuota`, `usePanelResize`, `useTheme`, `useIsMobile`, `useServerReconnect`, `useGraphSummary` (node types, border meanings and defused count of the graph), `useRunProgress` (the progress document of the open investigation: fetched on open, on run-level WebSocket events, and every 10 s while the run is live) |
| `lib/`            | Pure modules: `constants`, `ioc` (refang, IOC type detection, subdomain vertical), `graph` (Cytoscape stylesheet, layout options, node data, the theme colours of the canvas, `isDefused`), `legend` (shape glyphs, border meanings, graph summary), `provenance` (a node's origin and ties as plain data, `provenance.test.js`), `timeline`, `reportMarkdown`, `format`, `runProgress` (phase labels, the words of the progress line and of its announcements; `runProgress.test.js`, `node --test`, run in CI), `icons` (the icon set, 16x16 stroke paths, and the rule for which buttons take one; `icons.test.js` checks the sources against it), `pressable` (the props that make an element other than a `<button>` a keyboard button, and `busyProps`, those of a button while its action runs; `buttons.test.js` checks the button rules of `styles.css`: nothing moves on hover or press, transitions of 110ms at most, both animations off under reduced motion) |
| `Login.jsx`       | PIN login                                                                                 |
| `AdminPanel.jsx`  | Admin dashboard: users, allowed-models per user, impersonation                            |
| `ShareModal.jsx`  | Build a share link (section opt-in + expiry + label)                                      |
| `SharedView.jsx`  | Public viewer for a `/?share=<token>` link, with import-into-account button; with `demoSrc`, the static demo viewer (no backend, no import; a case picker in the top bar when the build holds more than one snapshot) |
| `demo.jsx`        | Entry of the static demo build (`frontend/demo/index.html`, `vite.demo.config.js`)        |
| `styles.css`      | All styling                                                                               |

Browser suite (`frontend/e2e/`, `frontend/playwright.config.js`, `npm run
test:e2e`): Playwright drives the app in Chromium with no backend. It starts the
Vite dev server on `127.0.0.1:5199`; `e2e/mockApi.js` answers every `/api/`
request and the `/ws/<inv_id>` WebSocket from `e2e/fixtures/data.js`
(hand-written, synthetic). A test fails on an `/api/` call the mock has no
answer for, and on an uncaught error in the page. It covers boot and login,
the history and the `?inv=` deep link, the graph search, the copy buttons, the
Report / Node / Timeline tabs, the phone drawers, and an axe-core scan in both
themes that tolerates no violated rule (`e2e/a11y-baseline.js` is empty). Canvas
clicks and pixel comparisons are left out (`e2e/README.md`).

Key in-app helpers:
- `HighlightedText` — tokenises text, matches IOC values against the graph node
  map, wraps matches in clickable spans that call `focusNode(id)`
- `focusNode(id)` — selects a node in Cytoscape (and only that one) + animates fit to its neighborhood
- `NodeProvenance` (Node tab, share viewer) — why a node is in the graph, as
  text. First where it came from: the source names recorded when it was added
  (`source`), the names recorded since (`metadata.sources_seen`), the date
  (`created_at`) and the confidence. The wording follows the tier: a `lead` is
  a hypothesis from the agent's memory or from open-web text, with its verdict
  and the tool that gave it (`verdict_evidence_tool` / `_value`); a node with
  source `agent`, `edge_autostub` or `tag_promotion` says so, and those three
  are not counted as sources. Then how it is tied to the graph: one line per
  edge, `this <type>` on the selected node's side, the relation as named on
  the canvas, the neighbour as a button that calls `focusNode`, and the edge's
  `evidence` under it. Edges with evidence first, 12 shown, the rest behind a
  control that gives their exact count. `lib/provenance.js` builds the data
  (`edgesOf`, `nodeTies`, `nodeOrigin`); `useNodeTies` re-reads the edges on
  Cytoscape's edge `add` / `remove` events, so the list follows a running
  investigation (an `edge_added` event writes to Cytoscape and seldom touches
  React state). In
  the Node tab the cached source answers ("Evidence (raw data)", loaded on
  demand, kept per node) are the last level of the same section.
- `applyFilters(ft)` — hides/shows node types and their incident edges
- WebSocket handler — dispatches `snapshot/node_added/edge_added/node_tagged/...`
  events to Cytoscape
- `RunProgress` — one sentence on the open investigation's run: the phase in
  plain words, the time since the run started (ticking on the server's clock)
  and the source calls made; a full investigation adds a thin bar, calls ÷
  pivot-drain budget (`role="progressbar"`). A run that is over leaves one
  quiet sentence (for good in the sidebar, for a minute in the phone strip,
  which takes room from the graph). It sits above the agent log, at the foot of
  the sidebar, and, under 768px, in a strip under the top bar.
  `RunProgressAnnouncer` is the polite live region: it speaks on a phase change
  and at the end of a run, and stays silent on ticks and tool calls

UI panels:
1. **Left sidebar**: new investigation form (single seed or batch, PDF upload,
   model selector), investigation history, add IOC and share for the open
   investigation: one column that scrolls. Under it, while an investigation is
   open, its run keeps the foot of the panel at a height of its own: the
   progress line and the agent event log (7 lines or more during a run, up to
   7 once it is over). On a phone the drawer scrolls as one column, the log
   at its end.
2. **Center graph**: Cytoscape canvas + floating toolbar (Fit / Relayout /
   Labels / Pins / Notes / Defused / Export / Copy-to-Maltego / STIX / PDF) +
   node-type filter chips + edge-relation filter + a legend opened from the
   bottom-right corner. The canvas follows the light / dark theme. A node's
   border says what it is (seed, tag, lead state, pinned); a ring marks the
   selected node and the picked ones, a flat backdrop a search match. Node
   types, relations and defused nodes are hidden by one stylesheet `display`
   rule each; hidden nodes stay in the copies and the counts.
3. **Right panel**: tabs — Report (investigation summary with clickable IOCs,
   finding cards with source chips, pivot suggestions), Chat (free-form
   custom-prompt history), Node (provenance: origin, ties to the graph with
   the reason on each edge, cached source answers on demand; metadata, copy
   JSON, pivot/enrich, pin, note), Timeline (chronological agent activity).

## Data flow (investigation lifecycle)

```
1. User submits seed (type+value, or auto-detect; or batch; or PDF) via UI
2. POST /api/investigations → create_investigation() → returns inv_id
3. asyncio.create_task(run_investigation(inv_id, ...))
4. agent_runner writes per-inv mcp.json (path-aware for WSL/Windows)
5. Spawns: claude -p "Seed: domain diia.me\nInvestigate now."
           --model sonnet
           --append-system-prompt "<seed-type-specific workflow>"
           --mcp-config data/mcp-{inv_id}.json
           --strict-mcp-config
           --output-format stream-json
           --allowedTools mcp__graph__* mcp__cti__*
           --disallowedTools Bash,Edit,Write,...
           --max-turns 120
6. Claude reads system prompt, executes the workflow via MCP tools
7. Each add_node/add_edge call → SQLite write + event insert
8. pump_stdout() streams agent JSON events → events table. Lines are read by
   _iter_stream_lines(), which puts a line longer than the reader's 64 KiB
   limit back together (a tool result often is longer); one past 8 MiB is
   logged as agent_stdout_oversize (size + head). A pump that dies anyway logs
   agent_stream_error. Before 2026-10-15 the first line past 64 KiB ended the
   phase's log in silence (EVAL_PROTOCOL §4.A note; measure it with
   eval/stream_audit.py).
9. Follow-up phase: if mandatory tools were skipped or no report node exists,
   a second claude -p invocation is launched with a targeted prompt
10. WS /ws/{inv_id} polls events table every 0.5s → pushes to browser
11. Browser handles:
    - node_added/updated → cy.add() / cy.data() + relayout
    - edge_added → cy.add() + relayout
    - agent_assistant → extract tool_use name → event log line
    - agent_exit → refresh investigation status
12. Agent writes report node → browser shows Report tab
13. Optional: user exports PDF or STIX, or creates a share link
```

## Configuration

All keys in `.env` (copy from `.env.example`):

```
# Core sources (existing)
VIRUSTOTAL_API_KEY=    # 4 req/min free tier
URLSCAN_API_KEY=       # free
ONYPHE_API_KEY=        # free community tier
SHODAN_API_KEY=        # paid, optional
OTX_API_KEY=           # free
ABUSECH_AUTH_KEY=      # free, register at https://auth.abuse.ch/  (URLhaus + MalwareBazaar)

# Phase 3 sources (added 2026-05-03)
ABUSEIPDB_API_KEY=     # free 1000 req/day
CERTSPOTTER_API_KEY=   # free 100 req/day (SSLMate)
NETLAS_API_KEY=        # free 50 req/day
WHOXY_API_KEY=         # free 1500 lifetime
ZOOMEYE_API_KEY=       # free 10k/month
CRIMINALIP_API_KEY=    # free ~50/day

# Phase 4 sources (added 2026-05-21)
DNSDUMPSTER_API_KEY=        # free 50 req/day
HACKERTARGET_API_KEY=       # optional — lifts the anonymous ~50/day cap
LEAKIX_API_KEY=             # optional — gives 1k/day vs ~50/day anonymous
PULSEDIVE_API_KEY=          # free 500 req/month
CENSYS_API_KEY=             # PAT format `censys_<id>_<secret>` (Platform v3) or `id:secret` (legacy Search v2)
EMAILREP_API_KEY=           # optional — 250/month vs 10/day anonymous
PROJECTHONEYPOT_API_KEY=    # http:BL access key, free
# No-auth sources (no env var): whois (RFC 3912, TCP/43), circl_lu, alienvault_rep, phishtank, tor_exits, dnstwist (local), takeover

# Multi-key rotation (optional; if set, takes precedence over the single-key form)
# Useful for free tiers (VT, Netlas, CertSpotter, CriminalIP).
# VIRUSTOTAL_API_KEYS=k1,k2,k3
# NETLAS_API_KEYS=...
# CERTSPOTTER_API_KEYS=...

# Context pool (model memory + open web) — see backend/context_pool.py
BOUNCE_CTX_ENABLED=         # auto (default: osint+dd) | all | 0 | explicit list "osint,dd"
BOUNCE_CTX_WEB=             # 0 disables web_search/web_fetch, keeps recall_prior_knowledge
BOUNCE_CTX_BUDGET=          # max context-pool calls per investigation (default 12, 0 = unlimited)
BOUNCE_CORROBORATE_MAX_TURNS=  # turn budget for the corroboration phase (default 30)
BRAVE_SEARCH_API_KEY=       # optional web_search backend (1st choice)
SERPER_API_KEY=             # optional web_search backend (2nd choice); else keyless DuckDuckGo

# Eval fixtures (EVAL_PROTOCOL §4.C) — see backend/fixtures.py. Both off by default.
BOUNCE_FIXTURE_CAPTURE=     # 1 = record each investigation's source responses into data/fixtures/capture/<inv_id>/
BOUNCE_FIXTURE_DIR=         # replay from this set (e.g. eval/fixtures/case02), network off; dev instance only

CLAUDE_BIN=claude      # path to claude CLI if not in PATH
ADMIN_PIN=             # optional admin code: 6 digits, or 12-128 characters with a letter. Applied on every start. No auto-generation if unset.
BOUNCE_LOGIN_MAX_FAILURES_PER_HOUR=50  # failed sign-ins per hour for the whole server
```

## Development setup

```bash
# Backend
python -m venv .venv
source .venv/bin/activate            # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
cp .env.example .env                 # fill in API keys
uvicorn backend.main:app --host 127.0.0.1 --port 8001 --reload

# Frontend (separate terminal)
cd frontend
npm install
npm run dev     # dev server with HMR on :5173, proxies /api + /ws to :8001
# OR: npm run build  # for production, served by FastAPI at :8001
```

### Docker (local run, not the production path)

`docker compose up -d --build` builds one image in two stages: `node:22-slim`
runs `npm ci && npm run build`, then `python:3.12-slim` gets `requirements.txt`,
the `claude` CLI from Anthropic's native installer (`~/.local/bin`, one of the
paths `_resolve_claude_bin()` probes) and the built `frontend/dist`. Everything
runs as the non-root user `bounce` (uid 10001), because `claude -p
--permission-mode bypassPermissions` refuses root. uvicorn listens on
`0.0.0.0:8001` inside the container; compose publishes it on the host's
`127.0.0.1:8001` only.

Configuration is the same `.env` as a source checkout, bind-mounted read-only
at `/app/.env` (`create_host_path: false`: a missing file stops the stack
instead of mounting an empty directory), so `backend/config.py` and the
per-investigation MCP config read it exactly as they do outside Docker. `data/`
(SQLite, cache, `secret.key`, launcher logs, captures) is the `bounce-data`
volume. `init: true` reaps the claude and MCP-server processes of each phase.
`backend/tests/test_docker_packaging.py` pins the three properties: no secret or
database in the build context or the image history, loopback-only publishing,
non-root runtime.

## Deployment (CI/CD)

The project uses **GitHub Actions** for continuous deployment. Every push to
`main` triggers an automatic deploy to the production VPS.

### Merge-gate (`.github/workflows/ci.yml`)

Because `main` deploys straight to prod with no staging, a CI merge-gate runs
on every PR targeting `main` (and as a backstop on push to `main`):

```
Pull request → main
  │
  ▼
GitHub Actions (.github/workflows/ci.yml)
  ├─ backend-import : Python 3.12 (production's), pip install -r requirements.txt
  │                   → python -m compileall backend
  │                   → import backend.main
  ├─ backend-tests  : Python 3.11 and 3.12, pip install -r requirements-dev.txt
  │                   → pytest backend/tests   (golden/regression tests)
  ├─ frontend-build : Node 22 (the image's), npm ci
  │                   → node --test "src/**/*.test.js"   (front-end unit tests)
  │                   → npm run build
  │                   → npm run build:demo   (static demo, frontend/dist-demo/)
  ├─ frontend-e2e   : Node 22, npm ci → npx playwright install --with-deps chromium
  │                   → npm run test:e2e   (browser suite, API and WebSocket mocked)
  └─ docker-image   : docker build, then boot the image with no .env: the app
                      answers, the bootstrap admin logs in, uid 10001, claude CLI
```

A failing gate must be fixed before merge. The repository ruleset on `main`
requires the checks **Backend imports** and **Frontend builds** by name, so
those two jobs keep their names and carry no matrix (GitHub appends matrix
values to a check name). `backend/tests/test_ci_workflows.py` pins that, ties
the CI Python and Node to the Dockerfile's (production runs Python 3.12), and
refuses any action not pinned to a full commit SHA: `deploy.yml` hands the
production SSH key to a third-party action, so a movable tag is not acceptable.

`.github/dependabot.yml` proposes updates once a month, grouped, at most two
open per ecosystem: the pinned actions, the frontend lockfile (minor and patch;
majors are migrations), and `requirements.txt` only when a floor or a cap must
move (the `mcp<2.0` cap is never proposed). No Docker entry: the image's Python
is production's, and moving it is deliberate. A Dependabot PR goes through the
same gate, and merging it deploys like any other commit.

### How it works

```
Push on main
  │
  ▼
GitHub Actions (.github/workflows/deploy.yml)
  │  one run at a time (concurrency: deploy-production): a push that lands
  │  during a deploy waits for it, a later push replaces the one that waits
  │  SSH into VPS using secrets (VPS_HOST, VPS_USER, VPS_SSH_KEY)
  ▼
Inline script (defined in deploy.yml, runs on VPS via SSH)
  ├─ preflight: claude CLI resolves (fatal if CLAUDE_BIN in .env not executable)
  ├─ git fetch + reset to origin/main
  ├─ pip install (only if requirements.txt changed)
  ├─ npm ci + npm run build (only if frontend/ changed outside e2e/,
  │     playwright.config.js and .md files)
  │       any failure up to here: the checkout is reset to where it was,
  │       the run fails, nothing is restarted
  ├─ sudo systemctl restart bounce-cti (only if a path outside the script's
  │     INERT list changed, or the service is not running)
  └─ health check (verify service is running)
```

A restart ends every investigation in flight (they come back as
`error: interrupted` and can be resumed). It is therefore kept for what the
running service loads: `backend/` (its tests aside), `requirements.txt`,
`run_mcp.py`, `mcp.json`, `deploy.sh`, and any path nobody classified. The
script's `INERT` list names what restarts nothing: top-level `*.md`, `media/`,
`backend/tests/`, `frontend/`, `eval/`, `runs/`, `.github/`,
`requirements-dev.txt`, `.env.example`, the ignore files, the Docker files and
the licence files. The bundle is rebuilt and served from disk by the process
already running, so a tab that is already open keeps the old bundle until it is
reloaded (a restart reloads every open tab through the `server_shutdown` frame).

The steps are decided on the diff between the checkout and `origin/main`, which
is only right if the checkout is what the service runs. So a run that stops
before its restart resets the checkout to where it was: the service finds on
disk the code it runs (the MCP processes of each investigation are spawned from
disk), and the next push, or a re-run of the failed job, redoes everything. For
a run killed outright, `.git/bounce-deploy-pending` holds the commit it started
from, from the moment the checkout moves until the deploy is over; a run that
finds the file starts from that commit.

`backend/tests/test_deploy_script.py` extracts the script from the workflow and
runs it in a sandbox for each of these cases, and checks `INERT` against the
files of the repository: a new top-level file fails it until it is classified.

### Production stack

- **Reverse proxy**: Caddy (automatic HTTPS via Let's Encrypt)
- **App server**: uvicorn behind systemd (`bounce-cti.service`)
- **Database**: SQLite in `data/bounce.db` (persistent, not in git)
- **Auth secrets**: `data/secret.key` (generated on first run, not in git)

On a graceful restart, the backend broadcasts a `server_shutdown` frame on
every connected WebSocket so the UI can show a banner and reconnect when the
service comes back up.

### GitHub secrets required

Three secrets must be configured in **Settings > Secrets > Actions**:

| Secret | Description |
|--------|-------------|
| `VPS_HOST` | IP address of the production server |
| `VPS_USER` | SSH username on the VPS |
| `VPS_SSH_KEY` | Private SSH key (ed25519) authorized on the VPS |

### Manual deploy

To deploy manually on the VPS (e.g. to test before pushing):

```bash
/opt/bounce-cti/deploy.sh
```

### Rollback

```bash
# On the VPS
cd /opt/bounce-cti
git log --oneline -5          # find the good commit
git reset --hard <commit-sha>
sudo systemctl restart bounce-cti
```

## Adding a new source

1. Create `backend/sources/newsource.py` with an `async def` function. Use
   `backend/sources/http_client.py` for the shared HTTPX client.
2. Call `cache_get/cache_set` from `graph_store` for caching.
3. Add an `@mcp.tool()` async function in `backend/mcp_servers/cti_mcp.py`.
4. Add the tool name to `_ALLOWED_TOOLS` in `backend/agent_runner.py`.
5. Document the tool's use case in the relevant `SYSTEM_PROMPT*` if it should
   be called for a specific seed type or pivot.
6. Update the source list in `CLAUDE.md` and this file in the same commit
   (see the "Documentation upkeep" rule in `CLAUDE.md`).

## Known issues / limitations

- **WSL/Windows path duality**: `run_mcp.py` launcher solves the cross-environment
  path issue. If MCP servers show as `pending` in the agent log, check that
  `claude` is authenticated and that the Python path in the generated
  `data/mcp-{id}.json` is accessible. Inspect `data/mcp-launcher-*.log` for
  the per-server startup trace.
- **VT rate limits**: Free tier = 4 req/min. The agent respects
  `rate_limit_event` and waits, but heavy investigations may be slow.
- **Cache TTL**: Default 1h for most sources, 24h for RDAP/Wayback. Delete
  `data/bounce.db` to clear the cache (this will also wipe investigations
  and users).
- **Graph relayout**: cose-bilkent reruns on every node/edge addition (can
  be slow on large graphs). Use the "Labels off" toggle to improve readability
  on dense graphs.
- **No staging environment**: every commit on `main` deploys live. Make sure
  imports, syntax, the frontend build, and the SQLite schema are clean before
  pushing.
