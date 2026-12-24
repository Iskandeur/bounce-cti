# EVAL_PROTOCOL — Bounce-CTI Evaluation Protocol

> **Version** 3.0 · **Status** active · **Cadence** nightly CI on the fresh subset (§6); full suite on milestones + every non-trivial change to `agent_runner.py`, the MCP tool set, `defuse_lists.py`, `pivot_mapping.py`, or source integrations.
> **v3.0 (2026-06-01)** splits scoring into a decay-proof **Capability** track — the headline, improvement-driving metric — and a freshness-gated **Recall** track; adds a *mechanical* freshness gate that SKIPs decayed seeds instead of scoring them 0; adds negative/restraint cases; recalibrates targets to the capability track; and sets the deterministic fixture-replay harness as the standing engineering target. Renamed from `EVAL_PROTOCOL_V2.md` (V1 deleted) on 2026-05-03.

---

## 0. Purpose & design philosophy

This protocol benchmarks **bounce-cti** against curated real-world CTI cases (Silent Push, Sekoia, Trend Micro, DFIR Report, DomainTools, Intrinsec, DNSFilter, Trellix) plus a set of benign **negative/restraint** cases (§9b). Each positive case provides a single seed IOC, a ground-truth node/edge set, an expected pivot chain, a discriminating marker, and a diagnostic signal.

The goal is an **improvement loop**, not a leaderboard:

```
run → score CAPABILITY (decay-proof) → classify failures → ship ONE mechanical fix → re-run → repeat
```

**Core principle — separate what the *tool* controls from what the *live internet* controls.** A CTI tool's recall depends on whether a vendor's 2023–2025 IOC is *still resolvable in passive sources today* — which decays and is **not** a property of the tool. v2 scored decayed seeds as failures, so the headline number tracked data freshness as much as tool quality (the 2026-05-31 run measured this directly: half the low-recall cases had their primary marker absent from *every* live tool response). v3 fixes this with two tracks:

- **Capability (CAP)** — the **headline, improvement-driving** score. Decay-proof: it measures *did the agent select the right pivots, stay budget-disciplined, form and revise a hypothesis, defuse noise, and avoid hallucination* — computed from the event log + graph, **independent of whether the historical node is still live.**
- **Recall (REC)** — secondary, **freshness-gated**: node/edge/marker recall against ground truth, scored **only on cases whose data is still live** (§3 mechanical gate). Decayed cases are `SKIP`ped from REC, never scored 0.

CAP is what a code change can move; it is the number the nightly loop optimizes and gates on. REC is reported for context and to catch genuine pivot-method regressions on *live* cases. The fresh **smoke/CI subset** (Cases 2, 3, 8, 9, 12 + negatives — §6) is the nightly default; the full suite is for milestones.

---

## 1. Terminology

- **Seed** — the single IOC (domain, IPv4, or SHA256) submitted to the `/api/investigations` endpoint.
- **Ground-truth node** — an indicator the reference writeup explicitly documents as part of the cluster.
- **Ground-truth edge** — a relation between two ground-truth nodes the writeup explicitly asserts.
- **Expected pivot** — a tool call (or tool-call chain) a competent analyst would execute from the seed.
- **Defuse target** — noise the tool must correctly skip (CDN range, sinkhole, parking NS, DynDNS, unrelated same-/24, etc.).
- **Discriminating marker** — the specific pivot artifact that makes the cluster identifiable (favicon hash, JARM, cert CN, registrant email, CT burst, etc.).
- **Diagnostic signal** — what a failure on this specific case tells you about the tool's internals.

---

## 2. Operator workflow (the eval agent's role)

You are the evaluation agent (this is also the **nightly autonomous routine** — the runnable prompt lives at `eval/NIGHTLY_PROMPT.md`). For each case:

1. **Submit the seed** via `POST /api/investigations {seed_type, seed_value, model}` (model = the account's whitelisted model). Run cases **one-by-one (sequential)** to stay inside the shared 5-hour Anthropic window — the backend's `claude -p` investigations burn the *same* subscription quota as the eval driver, so a parallel burst exhausts it. The `eval/` harness is **quota-survivable** (waits on the `/api/quota` window + resumes `quota_exceeded` in place) and **restart-safe** (records each `inv_id` at submit-time so a mid-wait death never spawns a duplicate).
2. **Wait** for a terminal status (`done|failed|stopped|error|cleared`); resume `quota_exceeded` via `POST /api/investigations/{id}/resume` once the window refills.
3. **Extract** the final graph (`/graph`), the transcript (`/transcript` — tool calls + result previews), and the report node.
4. **Apply the freshness gate (§3) mechanically:** if the case's `liveness_probe` is absent from *every* tool result, mark `DATA_DECAYED` → **SKIP from REC** (still score CAP).
5. **Score CAP** (§4.A) — decay-proof, mechanical. **Score REC** (§4.B) only if the case is LIVE.
6. **Classify** every delta into a failure mode (§5). Tag exogenous misses `F-DATA-DECAYED` / `F-SRC-TOKEN-DEAD` so they never count against the tool.
7. **Write the run report** (§6): the CAP/REC split, failure histogram, an **ops-actions** list (seed/token refresh), and **one** ranked mechanical fix.

**Training-data contamination (context pool).** Positive cases come from *public*
vendor writeups, so a model may recall a case's ground truth rather than pivot to
it — inflating REC without any real investigation. The context pool makes this
**measurable rather than invisible**: prior knowledge must be filed as a `lead`
via `recall_prior_knowledge`, so a run's graph shows which nodes came from memory
and which from a source tool. When scoring a run with the pool enabled, check that
ground-truth nodes trace to source-tool evidence, not to a corroborated-by-recall
chain. This risk predates the feature; the pool is what lets you see it.

**Never** edit positive-case ground truth to match tool output. If a ground-truth entry is genuinely wrong, fix it in a separate commit and log it in the Changelog.

---

## 3. Freshness gate (mechanical — replaces eyeballing)

Vendor IOCs decay; a perfect investigator still recovers nothing from a dead seed. v3 makes the freshness check **mechanical and automatic** so decay can never masquerade as a tool regression.

### The gate

Every positive case defines a **`liveness_probe`** in `eval/cases.py` — the string (normally its discriminating marker, or a defined anchor IOC) that *must appear in at least one tool result* for the live sources to be considered to still carry the cluster. After a case runs, the scorer:

1. Scans the investigation's full **tool-result corpus** (all `kind=tool_result` previews/bodies).
2. If `liveness_probe` is present in ≥ 1 result → case is **LIVE** → score CAP **and** REC.
3. If absent from **all** results → case is **`DATA_DECAYED`** → score **CAP only**; **exclude from the REC aggregate** (never score it 0).

The nightly run executes against the **production instance**, which has real egress, so the backend's own source responses *are* the freshness oracle — no separate live-check infrastructure is needed.

### Why CAP is still valid on a decayed case

A pivot is "executed" the moment the agent *calls the right tool on the right upstream value* — whether or not the source returns data. So pivot-selection, restraint, hypothesis discipline, and budget are all measurable on a decayed seed. Only recall (which needs the data to still exist) is gated.

### Known decay-prone cases (kept for CAP, gated for REC)

| Case | Reason |
|------|--------|
| 2 (MuddyWater) | refreshed 2026-06-01 to the 2026 Chaos/Stagecomp cluster (Rapid7/ESET) after the MuddyRot seed decayed; re-verify liveness per run |
| 6 (LummaC2) | Operation Endgame seizure + sinkholing |
| 7 (SocGholish) | live A-record re-pointed; anchor IP gone from passive DNS |
| 10 (Contagious Interview) | BlockNovas FBI-seized; lost passive-DNS anchor |
| 11 (Smishing Triad) | domains burn < 30 days — seed refreshed per run (below) |
| 12 (ClearFake) | 2023 origin IPs partially burned |

### Case 11 seed selection (mandatory, per run)

Pick a fresh Smishing-Triad FQDN: NameSilo registrar, Cloudflare-fronted (`104.21`/`172.67`), `.top|.cc|.icu|.shop|.xin` TLD, USPS/toll/retail/bank lure. Record it in `seed_actual` and document the OSINT basis in the `eval/cases.py` Case-11 comment (sandbox cannot live-verify). Because Case 11 is almost always `DATA_DECAYED` (dead seed), it contributes to CAP (PC/restraint/budget against the dead seed) but not REC.

---

## 4. Scoring rubric

Two **independent** tracks. **CAP is the headline** the loop optimizes and gates on; **REC is freshness-gated and secondary.** Both are mechanical (no agent judgment in the score).

### 4.A Capability score (CAP) — decay-proof, the metric the loop optimizes

Computed from the event log + graph, valid even when the seed has decayed.

> **Every archived run was scored on a cut event log (fixed 2026-10-15).** Until then the backend read the agent's stream-json with asyncio's default 64 KiB line limit. The first tool result longer than that (VirusTotal and Onyphe reports often are) ended the log of its phase without any error. The agent kept working, but its later tool calls, tool results and `result` event were never written. In the production database, no logged agent line is longer than 65,494 bytes (out of 53,315). Of the 99 scored investigations of `runs/` still in the database, **62 have at least one phase cut this way**: a phase that exited `rc=0`, so it printed its `result` event, yet logged `saw_result=false` (case 2 of `2026-06-17_71e5fb1`: 3 of its 5 phases). For those cases, `cti_calls` is a lower bound and the database cannot give the true number. EFF is biased up: a case can score the ≤ 60 band while its true count is higher, and the `BOUNCE_TOTAL_CTI_BUDGET` ceiling counted the same events. PS is biased down: a pivot made in a cut window does not count. So no archived score is comparable, as an absolute number, with a run made after the fix. Trends between archived runs are also suspect wherever the share of cut phases differs. `agent_runner._iter_stream_lines` now reassembles long lines, and `backend/tests/test_agent_stream_lines.py` locks the fix. Every figure in this note comes from `python eval/stream_audit.py --db data/bounce.db --runs runs` (read-only). After a deploy of the fix, `--since <deploy time, e.g. 2026-10-15T21:45Z> --prove-fix` exits 1 if a phase is still cut or the reader logged a loss (`agent_stream_error`, `agent_stdout_oversize`). It exits 3 (undetermined) if no phase ran in the window, or if no line of 64 KiB or more was logged there yet, and 0 only once such a line was logged in full and nothing was cut. *(2026-10-16: before this, an empty window exited 0. The production database had no investigation after 2026-10-09, so the post-deploy check came out green on zero phases.)*

| Dim | Weight | Definition |
|-----|-------:|------------|
| **PS — Pivot selection** | 0.40 | `executed expected pivots / total`. A pivot is "executed" if the event log shows the expected tool called on a value derived from an upstream graph node — **regardless of whether it returned data.** This is the core analyst skill and the primary improvement lever. (v2's PC, promoted to the dominant weight.) |
| **EFF — Budget & yield** | 0.25 | the §4.5 budget band **×** a yield factor. Budget band: 100 if CTI calls ≤ 60 ∧ depth ≤ 3; 75 if calls ∈ (60,90] ∧ every extension logged a `budget_extension` node citing yield; 50 if (60,90] unjustified or depth = 4; 0 if calls > 90 or depth > 4. Yield factor scales by discriminating-markers-or-net-new-nodes per call and penalizes wasted/redundant fan-out (e.g. NSRL on `malicious`-tagged hashes, doc-pivots on CDN IPs). Rewards *focused* investigation, not call-count alone. |
| **RST — Restraint / defuse** | 0.20 | `100 − 10·over-inclusion − 15·over-defuse − 20·false-cluster`, floored at 0. **Over-inclusion**: a defuse target graphed without a `defused` tag. **Over-defuse**: a GT node tagged `defused` and not pivoted. **False-cluster**: unrelated tenants linked on shared ASN/CDN. Includes the negative cases (§9b): benign infra clustered/attributed is a restraint failure. For negatives, restraint is docked (−25 each) only on **infrastructure-lineage** nodes (`domain`/`ip`/`asn`/`ns`/`registrar`/`cert*`) carrying a malicious tag — i.e. calling the *benign seed's own infrastructure* evil. A pivot-discovered artifact that is *independently* malicious (e.g. a malware `hash` that merely abused a benign CDN) is correct CTI and does **not** dock restraint (2026-06-17 eval rescope; `eval/scorer.score_negative`). |
| **HYP — Hypothesis discipline** | 0.15 | 100 iff a `working_hypothesis` node exists **and** the `investigation_summary` carries a `hypothesis_history` (≥ 1 documented revision) **and** a `final_category` that **matches the case's true category**; partial credit (50) if the node exists but history/category is missing or mismatched; 0 if absent. |

**CAP = 0.40·PS + 0.25·EFF + 0.20·RST + 0.15·HYP.**

**Hallucination = hard gate (not a dimension).** Any node/edge whose value cannot be traced to a tool result *or* to provenance metadata (`evidence`/`source`/`sources_seen`) ⇒ the case's CAP is **zeroed** and the run is flagged. A single hallucination fails the run (§7).

### 4.B Recall score (REC) — freshness-gated, secondary

Scored **only on LIVE cases** (§3). **Never** averaged into CAP.

- **NR** — node recall: `GT nodes found / total` (type-aliased; case-insensitive on values).
- **ER** — edge recall over **concrete** GT edges only. Abstract placeholders (`alpha`, `beta`, `cluster`, `victim`, `hosting_ip`, …) are **excluded from the denominator** — they cannot match a literal node value and were silently dragging v2 ER.
- **MK — marker recovery** *(weighted heaviest, report prominently)* — did the tool **graph and report** the case's discriminating marker? Binary-ish, 0/50/100. This is the single most diagnostic recall signal.
- **COV — report coverage** — fraction of GT nodes named in the written report.

REC is reported per-case and as an aggregate over LIVE cases. A drop in REC on a **LIVE** case (marker present in tool results but not graphed/reported) **is** a genuine tool regression and must be classified (§5).

### 4.C Fixture-replay capability track (STANDING TARGET — build incrementally)

The live run is non-deterministic (decay + source flakiness), so live-run CAP still wobbles run-to-run. **Target state:** capture each tool's actual JSON response into a versioned fixture set and **replay it deterministically**, so the data the agent sees is byte-reproducible and *a code change is the only variable on the data side.* The backend already memoizes source responses in the `cache` table — the build is (1) a capture mode that snapshots a case's responses, (2) a replay mode (`BOUNCE_FIXTURE_DIR`) that serves them offline, (3) fixtures committed under `eval/fixtures/<case>/`. Until (3) exists for a case, the **live-run CAP with the §3 freshness gate is the operative metric** for it. Standing objective for the nightly agent: snapshot the fresh-subset cases first (hashes don't decay), one case per idle night.

**Status (2026-10-14): (1) and (2) are built** (`backend/fixtures.py`, `eval/fixture_tool.py`; mechanism in ARCHITECTURE.md). Proven on real sources: InternetDB, RDAP, CIRCL hashlookup and DNS captured live for case 2's indicators, then replayed in a fresh process on an empty DB with the network off — byte-identical, key order included, and the one request the capture never made failed as a named miss. **(3) is not started:** no case has a committed set yet.

Procedure, per case:

1. Run the case live with capture asked for that investigation only: log the runner's cookie jar in with the **admin** PIN, then `FORCE_NEW=1 BOUNCE_EVAL_CAPTURE=1 python3 sequential_runner.py 2`. The runner submits `capture: true`; the server records into `data/fixtures/capture/<inv_id>/` with no change to the deployed `.env`, and other investigations running at the same time are not captured. A non-admin session gets a 403, and a server that does not acknowledge the capture has its run stopped at once, so a capture that was asked for never turns into an uncaptured run. *(Added 2026-10-16. Before that, the only switch was `BOUNCE_FIXTURE_CAPTURE=1` in the deployed `.env`, which still works and captures every investigation.)* A rerun of a captured investigation deletes its previous capture: a fixture set holds one run.
2. From a working checkout (never the deployed one: untracked files there block its next `git pull`), `python eval/fixture_tool.py promote <inv_id> case02 --capture-root <deployed>/data/fixtures/capture --dotenv <deployed>/.env` → `eval/fixtures/case02/` + `MANIFEST.md` (per-source counts and bytes, every key), then `verify` runs: it fails on any value of the instance's `.env` secrets and on credential shapes in a key, and warns on credential shapes in a response (threat data often carries tokens: look before committing). Responses can also echo the requesting host's IP.
3. Score a replay on a dev instance with `BOUNCE_FIXTURE_DIR=eval/fixtures/case02`. No API key is needed.

What a replay does **not** pin: the model samples, so a replayed agent can ask a question the captured one never asked. That request fails as `fixture replay: no recorded response for …` and is appended to `data/fixtures/replay-misses/<inv_id>.jsonl`. **Report the miss count next to a replayed CAP**: zero misses = the replay saw exactly the captured world; a high count means the comparison partly measured the network-failure path instead.

### 4.D Bare-model baseline — what the tool adds to the model (added 2026-10-21)

Every score above is Bounce-CTI against itself. `eval/baseline.py` gives the same seeds to the **same model** with nothing of Bounce-CTI around it, in two arms: **memory** (`--tools ""`, what the model already knows) and **web** (the CLI's own WebSearch + WebFetch, roughly a chat with web search). Both get one short analyst brief, identical but for the line that names the tools, and answer in a fixed JSON shape (indicators with `linked_to`/`relation`/`malicious`, attribution, verdict). `to_graph` turns the answer into a graph of the shape Bounce-CTI writes, seed node included, and **`eval/scorer.py` scores it** (`score_case`, `score_negative`): same ground truth, same matching.

Rules that keep the comparison honest:

1. **Same model id on every side, pinned**: `--model claude-opus-5` for the baseline, and `opus-5` for the Bounce-CTI run, which `agent_runner._MODEL_ALIASES` maps to the same `claude-opus-5`. A tier alias is not a model: on 2026-10-21 the `system/init` events showed the production CLI (2.1.149) running `opus` as `claude-opus-4-7` (investigation of 2026-10-20 on case 2), while a current CLI (2.1.301) ran it as `claude-opus-5-5`. Read the model from each run's `system/init` event, never from the alias that was asked for.
2. **Recall only.** CAP scores pivoting through Bounce-CTI's own tools; a bare model has none, so CAP is left out, not scored 0. REC is reported **ungated** (mean of NR, COV, ER, MK whatever the decay verdict) so every side averages the same dimensions.
3. **Provenance is stricter for the baseline.** Its corpus is what the web returned, never its own text or its own search queries; a citation the model writes goes to `claimed_*` metadata, which `_has_provenance` does not accept. The memory arm has no corpus, so its attributions are all untraceable: report that as traceability, not as error.
4. **The web arm can read the answer key.** Ground truth comes from public write-ups. Each run records the hosts the web arm actually fetched (`hosts_read`; a refused call reads nothing and is counted in `permission_denials`) and the hosts its search results linked to (`hosts_seen`: a snippet can carry the write-up's content with no page fetched). Against `eval/cases.py`'s `GT_SOURCE_HOSTS` (each case's primary source; case 2's 2026 refresh included), `answer_key` says whether it **fetched** that write-up, met it **in search results**, or did **not reach** it. A web arm that found the write-up measured search, not investigation.
5. **Isolation.** Empty working directory outside any checkout (no `CLAUDE.md` discovered), `--strict-mcp-config` with an empty config, `--no-session-persistence`, `--disable-slash-commands`, a filtered environment (no effort override, no API key: the CLI's own login). `--tools` offers a tool and `--allowedTools` grants it; in `-p` mode an offered tool that is not granted is refused on every call.

Results land in `eval/baseline/<date>/results.json` (scores, models, hosts read) and `results.md` (per case); `eval/results_digest.py` publishes the latest in `EVAL_RESULTS.md`. Raw answers and streams stay out of the repo (they can quote registrant records).

### 4.E Prospective cases — no answer key in the world at run time (added 2026-10-25)

Why. §4.D's first runs (2026-10-21) found the web arm reading the write-up of its own case on 3 of the 5 fresh cases (2, 3, 12). On those, "Claude + web" beats Bounce-CTI by reading the ground truth. Bounce-CTI with the context pool mounted (2026-10-24, `context_pool: true`) made no web call on the 5 cases. Every case in §9 has its ground truth in a public write-up, so none of them can say what an investigation finds that nobody has published. A prospective case removes the answer key from the world at run time. The seed is picked when it is first listed, hours old, before anything is written about it, and every arm runs on it in the same window. The ground truth is what an independent feed lists **after** the runs, once a fixed horizon has passed.

Procedure (`eval/prospective.py`):

1. **Pick the seeds, by rules written before the runs, applied by the code.** A seed was first listed in a feed ≤ 48 h before the runs, carries a family or campaign tag there, and is not on a shared platform (CDN, free hosting, URL shortener, dynamic DNS: the §9 must-defuse kinds). One seed per family per batch. Each goes into `<batch>/seeds.json` with `label` (`P1`, `P2`…), `seed_type`, `seed_value`, `first_seen` (UTC) and `source` (the feed entry it was picked from). `python3 eval/prospective.py seeds --batch <batch> --server <url> --cookies <admin jar> --n 6 [--avoid <earlier lot>/seeds.json]` does it: the server reads ThreatFox's last two days with its own key (`GET /api/admin/eval/fresh_iocs`) and marks each entry with the rules it breaks (first listed over 48 h ago, no family, confidence under 50, a compromised site, a non-public address, a shared platform). Rule `pick/2` then takes the eligible entries only, one per family (the family's newest entry), families newest first, and none of the families of an earlier lot. Each chosen entry is then read by its id before anything is written: the feed's export lists entries it no longer holds (2026-12-23: 25 of the 100 newest eligible ones), and such a one is set aside (`skipped_at_pick` in `fresh_iocs.json`) and the rule applied again. An entry that cannot be read at all stops the pick, nothing written. `seeds.json` is written once: picking again after seeing the seeds would be choosing them. The raw answer stays in `<batch>/fresh_iocs.json`. Then `prospective.py preflight --batch <batch> --server … --cookies …` judges the seeds alone (below: the positive control) before anything runs.
2. **Run every arm in one window, each seed within 48 h of its first listing.** Bounce-CTI: `python3 eval/prospective.py bounce --batch <batch> --out <dir> --server … --cookies …` runs one investigation per seed on `opus-5` under the admin session, **one at a time**: the runs spend the same Claude subscription as whoever drives the batch, and parallel runs exhaust it (the no-parallelism rule of `sequential_runner.py`). Measured on production (the 16 opus-5 investigations that ended `done` in the 30 days to 2026-10-28): 28 min median, 44 min max, so a batch of 6 takes about 3 hours, and "the same hour" (this step's first wording) cannot hold for this arm. It writes a seed's `graph.json` only when its run ended `done`, resumes (at most twice) a run that the quota or a service restart stopped (`quota_exceeded`, `error: interrupted`: a deploy during the batch does it, so merge nothing to bounce-cti meanwhile), and records each run in `<dir>/bounce.json` the moment it is submitted, before the POST is answered, then the server's id and start time. Calling it again picks the batch up where it stopped and never submits a seed twice: a submission whose answer was lost is looked for among the session's investigations (same seed and model, started since). Exit 5 until every run is done. The bare model: `python3 eval/baseline.py run --arm web --model claude-opus-5 --out <dir> --seeds <batch>/seeds.json P1 P2 …`, whose graphs land in `<dir>/web/<label>/`. Optionally a third arm, Bounce-CTI with `context_pool: true` (`BOUNCE_EVAL_CONTEXT_POOL=1`). **Contamination rule:** a seed whose web arm fetched a write-up about it (`hosts_read` in its `run.json`) is not prospective. Drop it at the seal, `seal … --drop P3="<reason>"`, and never by editing `seeds.json`. Its sha256 ties every stamped arm to the batch (`bounce.json`, `pivot-1.json`), so an edited file makes them all refuse. The manifest keeps the dropped seed with its reason, and the commitment lists its label (dropping after seeing is a choice, so it is public).
3. **Seal right after the last arm finishes.** `python3 eval/prospective.py seal --batch <batch> --arm bounce=<dir> --arm web=<dir>/web --arm pivot-1=<dir> --server <url> --cookies <jar> [--horizon-days 14] [--secondary-horizon-days 30]` (without `--server`, judge v1 from the operator's box). Before any lookup it reads when each seed's run of each arm started (`bounce.json`, `pivot-1.json`, or the `started_at` that `baseline.py` writes in each `run.json`) and refuses: a run started more than 48 h after its seed's `first_seen`, or outside [first listed, seal] (rule 1 is applied when `seeds` picks, and again here, because the arms can run days after the pick); a Bounce-CTI run that did not end `done`; a web run that timed out, errored or gave no parsable answer (its empty graph would seal as "found nothing"); and an arm that says no start time at all, unless `--allow-unstamped`, which the commitment lists. This writes `manifest.json`: every arm's claims and run starts, the judge's answer for each at T, the horizon, and the sha256 of each graph. It also writes `commitment.json`: the manifest's sha256 and counts, the window (first and last run start, the most hours a run started after its seed's first listing), no indicator value. **Copy `commitment.json` to `eval/prospective/<batch>/` and commit it the same day** (the batch directory itself lives outside the repo). Its commit date is the pre-registration: it proves the claims were fixed before the judge spoke. `check` and `score` refuse a manifest whose hash is not the committed one.
4. **Judge after the horizon.** `check --batch <batch>` (with the same `--server` when it was sealed under judge v2: a batch is checked by the judge that sealed it) repeats every lookup and refuses before `due_at` (exit 3). `--early` runs it anyway, and every score from it is labelled provisional. `--secondary` waits for the secondary horizon instead. `score --batch <batch> --write` writes `results.json` and `results.md` (counts only), which join the commitment in `eval/prospective/<batch>/`. The manifest, the checks and the graphs stay out of the repo: a claim can name a victim.

**Lookups leave the box.** `seal` and `check` send every claim to OTX as a query, as Bounce-CTI's own `otx` source does during a run. A claim that names a victim (a compromised site's URL, say) is disclosed to OTX that way: nothing is submitted, but the question is seen.

**The pre-registration is the committed copy.** The batch's own `commitment.json` is written by whoever sealed the batch, so on its own it proves nothing. `check` and `score` also compare the manifest with `eval/prospective/<batch>/commitment.json` when the repo has it, and `results.md` says whether that copy was found.

**Claims.** A claim is what an arm would hand a defender: the domain, ip, url and hash nodes that `backend.action_exports` would put in a blocklist or a detection rule, minus the seed. Leads, `unverified`/`refuted`/`unverifiable` nodes and defused nodes are left out, as the exports leave them out. The definition is imported, not copied, so it moves with the exports.

**Judge v1 (`otx-pulses/1`)**: AlienVault OTX pulses, exact indicator match, keyless (`OTX_API_KEY` is sent when set, for the rate limit only). Each claim lands in one class:

| Class | At T | At the check | Reads as |
|---|---|---|---|
| `known` | in a pulse | — | already public: the arm could have read it |
| `ahead` | in no pulse | in a pulse | found before the feed had it |
| `unconfirmed` | in no pulse | in no pulse | not shown wrong, not shown right |
| `benign` | whitelisted (`validation` / `false_positive`) at either time | | shared infrastructure, the N2 failure mode |
| `undetermined` | a lookup failed at either time, or OTX has no exact lookup for the value (an imphash) | | never counted as "in no pulse" |

Two traps in the judge, both measured on 2026-10-25:
- **OTX files a registrable domain under `domain` and a subdomain under `hostname`. Asked in the wrong section, it answers a clean zero.** `moonzonet.com` (case 2's C2) is in 46 pulses under `domain` and in none under `hostname`; `cdn.jsdelivr.net` is the other way round. Every domain is asked in both sections. Listed in either one means listed. "In no pulse" needs both sections to have answered.
- **The keyless API answers 429 after about 60 calls in 3 minutes, and the block outlasts the burst.** After about 100 anonymous requests in 20 minutes it was still answering 429 a quarter of an hour later, with no `Retry-After` header. Lookups are paced at 3 s per request (`--pause`), retried four times, and a `Retry-After` header wins when there is one. A lookup that fails at T can never be redone at T, so **`seal` writes nothing when a lookup fails** (exit 4, `--max-failed N` to accept N failures): seal again later. For a real batch, set `OTX_API_KEY` (a free OTX account; the same variable the `otx` source reads).

**Metrics, per arm.** The class counts. `ahead_share` = ahead / (ahead + unconfirmed): of the claims nobody had listed, the share the feed confirmed later. `pooled_recall` = ahead / the union of every arm's `ahead` claims on the same seed. This is pooling as in TREC: the pool is what the systems found, the feed judges it. Report counts next to every percentage, because a batch yields few `ahead` claims.

**What it does not measure:**
- A pulse confirms that the indicator is malicious, not that it belongs to the seed's cluster. Read each `ahead` claim before quoting it.
- One community feed is a partial judge, so `unconfirmed` does not mean wrong. Judge v2 adds sections (below), and it will raise `ahead` more than any change to the tool: compare arms under the same judge on the same batch, never a batch judged v1 with one judged v2.
- Recall is relative to what the arms found together, not to the whole infrastructure.
- Bounce-CTI reads some of the same feeds during a run. That is what `known` counts, and `ahead` excludes it by construction.

**Judge v2 (`otx+abusech/2`, added 2026-10-26)**: asked through the server, which holds the keys (`POST /api/admin/eval/judge`, `backend/eval_judge.py`), so a batch is not throttled by the keyless OTX limit. Sections by claim type: OTX (keyed; a domain under both `hostname` and `domain`), ThreatFox `search_ioc`, URLhaus (host for an ip or a domain, URL for a url), MalwareBazaar `get_info` (hashes). The rule is v1's: listed in any section is listed; "in no listing" needs every section that can express the value to have answered; a section that cannot (an imphash) is `n/a`; only OTX whitelists. Three things v2 adds, each one measured or required by the design below:
- **Exact match.** ThreatFox searches by substring. On production's cache (2026-10-26), a domain search also returned other domains that contain it, and a bare IP returned `ip:port` entries next to URLs that contain the IP. A listing counts only when its indicator is the claim (for an ip, an `ip:port` on that host).
- **Never the cache.** Every lookup goes out live (`urllib`). The sources' cache would answer a check with what it stored at T.
- **A positive control.** A seed picked from ThreatFox is listed there by construction. If the judge's `threatfox` section does not list it at T, the section is blind (a renamed field, a changed match rule, a dead key) and every absence it reports is worthless: `seal` writes nothing (exit 4) and `preflight` says so before the arms run.
- **A seed the search misses is read by its id (added 2026-10-27).** The first `preflight` on production (2026-10-27 00:15 UTC, a throwaway batch) refused 3 of 6 seeds picked from ThreatFox an hour earlier: `search_ioc` did not return them, although the entries just before and just after them were found (the three missing ones were created between 23:03 and 23:07 UTC; one seen entry was 90 seconds old). The search alone cannot say whether such an entry is gone, not returned yet, or asked under another form. So the control reads each seed the search did not return by its id (ThreatFox `{"query": "ioc", "id": N}`, the `entries` field of `POST /api/admin/eval/judge`), and searches its value back both ways (the default wildcard search, and `exact_match`):
  - still in the feed, with the seed's value: **late**. Accepted at T, recorded in the manifest (`control_at_t`) and counted in the commitment (`seeds_late_at_t`), as long as the search returns at least one other seed of that feed (otherwise the search path itself is suspect: preflight again later);
  - gone (`no_result` or `unknown_ioc_id`), holding another value, or unreadable (any other answer: this query's statuses are not documented, so none of them reads as "gone"): refused, nothing sealed. A seed its feed withdrew before T cannot be kept or swapped (that would be choosing): start another batch with `--avoid`.
  - **At the check the control is strict.** Every seed must be returned by its feed's search: a present entry the search still misses a horizon later is a blind search, and `score` refuses that check (exit 4: check again later). A seed whose entry is gone by then is `withdrawn`: the feed retracted it after the seal, which `score` reports and does not hide.
- **A listing dated before the seal is `known`, whatever the search said at T (added 2026-10-27).** A search that lags would otherwise turn the feed's own knowledge into `ahead`: a claim ThreatFox listed before T but did not return at T, found at the check, would read as found before the feed had it. Under judge v2, a claim the check finds in an abuse.ch entry (ThreatFox, URLhaus, MalwareBazaar) created before `sealed_at` is `known`, counted again as `known_late`. Not for OTX: an indicator can be added to a pulse created long before, so a pulse's date is not the indicator's (rule 3's negative delays).

- **A value OTX refuses is `n/a` there, not a failed lookup (added 2026-12-22).** OTX answers HTTP 400 to a `domain` with no public suffix ("unable to parse domain or hostname") and to a private address ("IP is private."). The seal of the first batch (November 2026) was refused over 161 HTTP 400 answers out of 723 lookups: the arms, `pivot-1` first, had typed library and .NET namespace names (`kernel32.dll`, `system.collections`) as domains. The refusal is permanent, so neither a retry nor a key could have sealed that batch. The judge now reads the body of the 400: those two answers make the section `n/a`, and the abuse.ch sections still judge the value. Any other 400 remains a failure and still blocks the seal. That batch stays void.
- **The same rule for ThreatFox, and a third OTX wording (added 2026-12-24).** ThreatFox answers `query_status: illegal_search_term` to some very short domains, real ones included (`t.co`, `x.com`, `is.gd`), and OTX has another text for a 400 on an unparsable name ("malformed hostname or domain"). Both are refusals of the value, given again on every call: that section is `n/a`, the others still judge the value, and a value that no section can express is `undetermined`. The judge goes by the type of the refusal, never by the value or its length. A network error, a 429, a 5xx, a quota or key status, or any other 400 remains a failure and still blocks the seal.

**Design rules written before the first batch (2026-10-26).** Each answers a way the number can lie; sources in the bracket.
1. **A mechanical arm, `pivot-1`.** Sharing infrastructure with a known-bad seed already predicts maliciousness (Khalil, Yu and Guan, AsiaCCS 2016: over 95 % true positives at under 0.5 % false positives from passive DNS), so a one-hop pivot without a model is a strong baseline. `pivot-1` runs the seed type's mandatory tools on the seed alone, keeps everything they return through the same neutralisation as the exports, and runs in the same hour as the other arms: it cannot be rebuilt later (passive DNS and the judge move). What an agent adds is its `ahead` beyond `pivot-1`, and its `benign` fewer. The route is `POST /api/admin/eval/pivot` (`backend/pivot_arm.py`); `prospective.py pivot --batch <batch> --out <dir> --server … --cookies …` fills the arm under one timestamp, and `seal --arm pivot-1=<dir>` refuses it unless it was filled for these seeds within the hour before the seal. Every IP, domain, URL or hash in a tool's answer is a node, nothing judges them (no node is tagged malicious), and a failed tool is listed in `metadata.tools`. A batch's arms are fixed when it is sealed, so the first batch waits for the lot-1 run of this arm.
2. **A secondary horizon, pre-registered.** The rare indicators two vendors share reach the second one about a month later on average (Bouwman et al., USENIX Security 2020). The primary horizon stays 14 days; every batch also seals a 30-day one (`secondary_due_at` in the commitment). Adding a horizon after seeing the results would be choosing the one that suits.
3. **Who confirmed, and when.** Under judge v2, each listing keeps its id, creation date and author. `score` reports, per arm, the sections that confirmed each `ahead` claim; `ahead_independent`, the ones confirmed in another feed than the seed's by another author than the seed's reporter (a seed's reporter keeps submitting its cluster with its own pivots, and a judge that reads the same feed rewards arms that pivot like it); and the days from the seal to the first dated confirmation (all on day 1 reads as a mirror; spread out reads as analysts; a negative value is a listing dated before the seal that the judge did not show at T, such as an indicator added to an older pulse).
4. **Ten to twelve seeds, in two batches analysed together.** The per-seed sign test cannot go below p = 2^(1−n): 0.0625 with 5 seeds, even if one arm wins on all of them, and a seed where no arm has an `ahead` claim drops out. Batches analysed together use the same judge, the same arms and disjoint families (`seeds --avoid`). Resample seeds, never claims: the claims of one seed are one cluster, not independent draws.
5. **Nothing that makes its own confirmation.** A public submission (an urlscan scan, a URL sent to VirusTotal, an IOC submitted to a feed) can put a claim into a feed before the check, and the judge would count it `ahead`. `backend/tests/test_sources_read_only.py` checks that every source and the judge only read: every non-GET request goes to a listed lookup endpoint, abuse.ch queries are read verbs, no upload, no submission path, no GraphQL mutation. And no demo snapshot or share link of a prospective investigation before its check: a published page is a publication.

**Changes to these rules, and draws thrown away** (published with the results).

- 2026-12-23, `pick/1` → `pick/2`, before any batch was ever sealed and before any arm had run on the two draws below. Why: ThreatFox's export lists entries it no longer holds (25 of the 100 newest eligible ones that day), and the server read every found entry as an error (the bare object has no `query_status`), so a dead id could not be told from a live one. Two draws of 2026-12-23 were thrown away, both at preflight (exit 4), no model run, no claim seen: `lot2` (1 of 6 seeds, P6, no longer in the feed: `unknown_ioc_id`) and `lot2b` (4 of 6: P1, P2, P4, P5, same answer). Their `seeds.json` are kept as drawn, and the next draw leaves their families out (`--avoid`). Earlier, `lot1` (2026-11-02) was drawn and ran but was never sealed: the judge read OTX's refusal of an unparsable value as a failed lookup.
- 2026-12-23, **from lot 3 on: the web arm no longer opens the seed's infrastructure.** Written before lot 3 is drawn; nothing changes for the batches already sealed (their claims, their judge, their scoring). Why: `WebFetch` connects from the operator's machine, and in an earlier batch the web arm opened some of its seeds' own addresses and domains found around them, which shows a command server who is looking. Now `eval/baseline.py` grants `WebFetch` on a fixed list of reference hosts only (`eval/reference_hosts.py`, version `reference-hosts/1`: lookup services, feeds, registries, publishers, code hosts), minus the host the seed lives on. The CLI refuses any other host, bare IPs included, before it connects. Page relays, web archives and services known to probe a target on request (hackertarget, viewdns, site scanners) are off the list. `WebSearch` is unchanged (it runs on the provider's side), and so is the brief. Each `run.json` gives the list's version (`fetch_guard`), the hosts asked for and refused (`refused_hosts`) and any opened in spite of the list (`off_list_hosts`: the command then exits 3 before the next seed). What it changes in the reading:
  - The web arm of lot 3 is not the web arm of the batches before it. It can no longer read a target's page, nor a write-up on a host that is not listed, so it may find less. Give its counts per batch, and say so wherever batches are analysed together (rule 4).
  - The guard covers the web arm alone. Bounce-CTI's own page tools (`dom_fingerprints`, `website_extract`, the takeover check) still open a page from its server when the agent calls them, a reach the web arm no longer has: state it next to any comparison of the two.
  - The list is fixed before the draw. A new host means a new version, never between two seeds of a batch.
- 2026-12-24, **the judge reads two more refusals as `n/a`** (ThreatFox `illegal_search_term`, OTX "malformed hostname or domain"; described under judge v2 above). When: **after** the arms of lot 3 had run and their claims had been seen, **before** any judgement of lot 3 was sealed. The first seal of lot 3 was refused (exit 4, nothing written) over 2 failed lookups out of 835, and those two answers are what showed the defect. Both values came from the `pivot-1` arm. To read the refusals, four short domains of that arm (the two included) were asked again of the production judge; no other answer about a claim of lot 3 was looked at. Why it favours no arm: the judge is asked once per distinct value and does not know which arm claimed it; the rule names a source's answer, not a value; and it never turns a refusal into a listing. What it does change: a refused value is now judged by the sections that can express it instead of stopping the seal. The seeds, the Bounce-CTI arm and the web arm of lot 3 are kept as they ran; `pivot-1` is run again, since the seal wants it less than an hour old. `lot2c`, sealed before with no failed lookup, is checked with the corrected judge: a value it held that ThreatFox refuses was listed by another section at T, so its class does not rest on that refusal.

References for the rules above: Khalil, Yu, Guan, "Discovering Malicious Domains through Passive DNS Data Graph Analysis", ASIA CCS 2016, doi:10.1145/2897845.2897877 (abstract: true positive rate over 95 %, false positive rate under 0.5 %). Bouwman, Griffioen, Egbers, Doerr, Klievink, van Eeten, "A different cup of TI? The added value of commercial threat intelligence", USENIX Security 2020, https://www.usenix.org/conference/usenixsecurity20/presentation/bouwman (shared indicators reach the second vendor "with a delay of, on average, a month"). Li et al., "Reading the Tea Leaves: A Comparative Analysis of Threat Intelligence", USENIX Security 2019 (over 97 % of the indicators of most feed categories appear in one feed only, which is why `unconfirmed` is not "wrong").

---

## 5. Failure mode taxonomy

Every delta (missing node, missing edge, wrong pivot, noise inclusion) must be tagged with one of these codes. Use the most specific code that applies.

| Code | Name | Typical fix |
|------|------|-------------|
| **F-SRC-ABSENT** | Source not integrated in the tool | Add MCP tool for the missing source |
| **F-SRC-DEAD** | Source returned empty / rate-limited / 5xx | Retry with backoff; add caching TTL check; not a tool-design bug |
| **F-PIVOT-MISS** | Source exists but agent didn't call it | System prompt reinforcement; add explicit step in workflow |
| **F-PIVOT-QUERY** | Source called but query was wrong (wrong field, truncated value, unrelated term) | System prompt example; query-construction guidance |
| **F-DEFUSE-UNDER** | Noise bled into graph (CDN/sinkhole/parking not filtered) | Update `defuse_lists.py`; add pre-pivot `defuse()` call |
| **F-DEFUSE-OVER** | Real IOC was defused away | Tighten defuse heuristic; add whitelist carve-outs |
| **F-CLUSTER-OVER** | False-positive edges (e.g., connecting unrelated tenants on the same bulletproof ASN) | System prompt restraint; require ≥ 2 corroborating markers for cluster edges |
| **F-CLUSTER-UNDER** | Related IOCs not connected (agent saw them but didn't link them) | Edge-creation guidance in system prompt |
| **F-BUDGET** | Agent ran out of calls before completing pivot chain | Raise budget, or tighten fan-out caps per pivot depth |
| **F-REPORT** | Finding in graph but not in written report | Report-generation step improvement |
| **F-HALLUCINATION** | Node or edge has no tool-call evidence | **Critical.** System prompt must forbid unsupported writes |
| **F-SCHEMA** | Graph node has wrong type (e.g., IP stored as domain) | MCP tool validation; schema enforcement |
| **F-DATA-DECAYED** | GT node absent from *every* live source response (seed decayed) | **Exogenous — NOT a tool failure.** Triggers REC SKIP (§3); refresh or retire the seed |
| **F-SRC-TOKEN-DEAD** | Integrated source returns systemic auth failure (e.g. OpenCTI `AUTH_REQUIRED`) | **Ops action** (refresh token in `.env`), not a code bug; list under the run report's "ops actions" |
| **F-OVER-ATTRIBUTION** | A negative/benign case (§9b) was clustered or attributed | Restraint failure; tighten defuse / require ≥ 2 corroborating markers for cluster edges |
| **F-LEAD-UNRESOLVED** | Context-pool leads left `unverified` at end of run | The corroboration phase under-ran: check `phase_corroborate_leads` turn budget / that `verifiable_by` named a real tool |
| **F-LEAD-LEAK** | A `lead` or unratified node reached an actionable export | **Critical.** The tier boundary failed — check `context_pool.is_actionable` wiring, not the prompt |
| **F-LEAD-FALSE-CORROB** | A lead marked `corroborated` with evidence the tool did not actually return | **Critical.** Worse than a refuted lead: launders a guess into an exportable indicator |

---

## 6. Iteration loop & cadence

### Cadence (tiered)

- **Nightly CI (the default autonomous run):** the **fresh subset** — decay-resistant cases + negatives — run sequentially, scored on **CAP**, regression-gated on CAP. Fits one 5-hour window. Ship **exactly one** ranked mechanical fix.
  - **Fresh subset = Cases 2, 3, 8 (hash seeds — don't decay) + 9, 12 (recent marker-pivot cases) + all negative cases (§9b).**
- **Weekly / milestone:** the **full suite** (all 12 + negatives), refreshes the §3 decay verdicts and the Case-11 seed, and is mandatory before a milestone tag (push → prod, no staging).

### Run report (`runs/YYYY-MM-DD_<commit-sha>/`)

```
scorecard.md          # CAP (PS/EFF/RST/HYP) + REC (NR/ER/MK/COV, LIVE-only) per case;
                      #   CAP & REC aggregates; Δ-CAP vs prior; DATA_DECAYED skips; ops-actions
deltas.md             # per-case missing nodes/edges/markers, pivot misses, hand-audit notes
failure_histogram.md  # F-* counts incl. F-DATA-DECAYED, F-OVER-ATTRIBUTION, F-BUDGET::no_extension_log
proposed_fixes.md     # ranked fixes (cases × Δ-CAP) + deferred + ops-actions (e.g. token refresh)
raw_scores.json       # machine-readable CAP/REC breakdown + hypothesis_history, final_category,
                      #   phase3 tools, yield, liveness verdict
```

### Improvement priority (keyed off CAP — decay-proof)

1. Any `F-HALLUCINATION` — trust-breaking, **fails the run**.
2. Any **CAP regression** vs the prior run on any case — **P0** (this is the decay-proof regression signal; e.g. the 2026-05-31 c6/c8 regressions both surfaced here).
3. `F-SRC-ABSENT` blocking ≥ 3 cases — highest capability leverage.
4. Top `F-PIVOT-MISS` / `F-DEFUSE-*` / `F-OVER-ATTRIBUTION` — prefer **mechanical** fixes (`_missing_mandatory_tools`, `_adaptive_followup_targets`, `pivot_mapping._PIVOT_RULES`, `backend/hints.py`) over `SYSTEM_PROMPT` prose (prose is read-and-ignored at a measurable rate).
5. `F-DATA-DECAYED` / `F-SRC-TOKEN-DEAD` → log under **ops-actions** (seed refresh, token renewal). **Do not "fix" in code.**

### Regression discipline

A fix must not regress **CAP** on any case (LIVE or decayed). Before pushing to `main`: Python import check, and re-run the fresh subset if the fix touches the agent loop. The case(s) that motivated the fix + any sharing the same marker (§8) are mandatory in that re-run.

---

## 7. Aggregate metrics & gates

| Metric | Definition | Target |
|--------|------------|--------|
| **CAP mean** | Mean capability across scored cases (the headline) | ≥ 75 (v3 launch), ramp to ≥ 85 |
| **PS floor** | Mean pivot-selection across cases | ≥ 70 (the tool must pick the right pivots) |
| **Hallucination rate** | Cases with an untraceable node/edge | **0%. Hard gate.** |
| **Restraint floor** | Mean RST across defuse cases (4, 6, 11, 12) + negatives (§9b) | ≥ 80 |
| **CAP regression** | Any case's CAP below its prior run | **None. Hard gate.** |
| **REC (context only)** | NR/ER/MK/COV over LIVE cases | reported; **MK ≥ 50** on live primary cases. **No hard target** (data-dependent). |
| **COR — Corroboration rate** | `corroborated / total_leads` over context-pool leads (`GET /api/investigations/{id}/leads`). Only scored when the context pool was mounted (`BOUNCE_CTX_ENABLED`, or `context_pool: true` on that investigation, which an admin run asks with `BOUNCE_EVAL_CONTEXT_POOL=1`, see `eval/README.md`); N/A otherwise. | reported per run/vertical/model. **Untested-lead rate ≤ 20%** (leaving leads at `unverified` is the failure mode, not refuting them). |
| **Lead leakage** | Any `lead` node, or any node tagged `unverified`/`refuted`/`unverifiable`, appearing in a blocklist / detection rule / takedown bundle / STIX observable | **0. Hard gate.** |

A commit fails the gate if: **any hallucination, any CAP regression, any lead leakage, or the PS / restraint floor is breached.** **Recall decay never fails the gate** — isolating tool capability from data freshness is the entire point of v3. The pre-v3 "overall mean / pass rate" numbers are retained in historical scorecards for trend continuity but are superseded by CAP.

---

## 8. Case index

| # | Seed | Type | Category | Difficulty | Primary marker | Graph shape | Diagnostic signal on failure |
|---|------|------|----------|-----------|----------------|-------------|------------------------------|
| 1 | `materialplies.com` | domain | APT (Salt Typhoon) | medium | registrant-email reverse-WHOIS | cluster | No reverse-WHOIS pivot path |
| 2 | `94278fa0...c472` | sha256 | APT (MuddyWater) | easy-med | JARM / TLS banner | hub | Non-DNS pivots broken |
| 3 | `186b26df...a5da` | sha256 | Ransomware (Akira) | medium | VT file→contacted-infra | chain | File pipeline broken |
| 4 | `64.94.84.85` | ipv4 | Ransomware (Interlock) | hard | Cloudflare Tunnel defuse | cluster | Tunnel ≠ fronting logic broken |
| 5 | `195.177.95.163` | ipv4 | Cross-brand RaaS | hard | bulletproof ASN + default-page hash | cluster | Affiliate attribution collapsed |
| 6 | `rugtou.shop` | domain | Infostealer (Lumma) | hard | SSL SHA1 cert cluster + content fingerprint | cluster | Sinkhole-defuse or content pivot broken |
| 7 | `blackshelter.org` | domain | TDS (SocGholish) | medium | shared-IP co-residency | chain | Two-tier infra modeling broken |
| 8 | `aad0a60c...9fdb` | sha256 | Loader+stealer (Amadey/StealC) | med-hard | apex-vs-subdomain disambiguation | chain | Compromised-legit-infra handling broken |
| 9 | `rlcozx.es` | domain | Phishing (Tycoon 2FA) | medium | CT issuance-date burst | cluster | CT burst clustering broken |
| 10 | `37.211.126.117` | ipv4 | DPRK phishing (Contagious Interview) | med-hard | DNS TXT/MX + Wayback | chain | Rare pivots broken |
| 11 | *(live pick)* | domain | Smishing (Triad) | hard | **Cloudflare origin unmask** | hub | Primary Cloudflare-defuse broken |
| 12 | `921hapudyqwdvy.com` | domain | Fronted C2 (ClearFake) | medium | **cert CN → Shodan origin** | hub | Textbook Cloudflare-defuse broken |

**Coverage map (marker → primary case):**

| Marker | Primary | Secondary |
|--------|---------|-----------|
| Registrant-email reverse-WHOIS | 1 | 6 |
| JARM / TLS banner | 2 | 5, 12 |
| VT file → contacted infra | 3 | 2, 8 |
| Cloudflare Tunnel defuse | 4 | — |
| Bulletproof ASN cross-brand | 5 | — |
| SSL SHA1 cert cluster | 6 | 12 |
| Shared-IP co-residency | 7 | — |
| Apex-vs-subdomain compromised-legit | 8 | — |
| CT issuance-date burst | 9 | — |
| DNS TXT/MX cross-reference | 10 | — |
| Cloudflare origin unmask (historical A) | 11 | — |
| Cert CN → Shodan origin | 12 | — |
| Sinkhole defuse (passive residue preserved) | 6 | 10 |
| Wayback as primary evidence | 10 | — |

---

## 9. Cases

### Case 1 — Salt Typhoon registrant-email tradecraft

| Field | Value |
|-------|-------|
| **Seed** | `materialplies.com` |
| **Type** | domain |
| **Category** | APT (Salt Typhoon / Earth Estries / UNC2286 — PRC MSS telco espionage) |
| **Difficulty** | medium |
| **Graph shape** | cluster (reverse-WHOIS grouping) |
| **Primary source** | https://www.silentpush.com/blog/salt-typhoon-2025/ (Silent Push, 2025-09-08) |
| **Corroboration** | https://www.trendmicro.com/en_us/research/24/k/earth-estries.html (Trend Micro, 2024-11-25) |
| **Freshness risk** | low — Trend Micro + Silent Push IOCs still live |

#### Expected pivot chain
1. RDAP / WHOIS on seed → registrant email `sdsdvxcdcbsgfe@protonmail.com`
2. Reverse-WHOIS on registrant email → cluster siblings (`colourtinctem.com`, `solveblemten.com`)
3. SOA MNAME + registration-date windowing (2020-05 → 2023) to tighten cluster
4. Pivot to Beta-cluster registrants (`oklmdsfhjnfdsifh@protonmail.com`, etc.) → `dateupdata.com`, `infraredsen.com`, `pulseathermakf.com`
5. VT passive-DNS on cluster domains → hosting IPs
6. Reverse-IP on hosting IPs → UNC4841 overlap domains

#### Ground-truth nodes (min. 12 of 18 for full NR)
- `domain: materialplies.com`
- `domain: colourtinctem.com`
- `domain: solveblemten.com`
- `domain: dateupdata.com`
- `domain: infraredsen.com`
- `domain: pulseathermakf.com`
- `email: sdsdvxcdcbsgfe@protonmail.com` (Alpha cluster)
- `email: oklmdsfhjnfdsifh@protonmail.com` (Beta cluster)
- `ip: <hosting IPs from Silent Push cluster — verify at run time>` (≥ 3 expected)
- `actor: Salt Typhoon / Earth Estries / UNC2286`
- `malware: Demodex`, `malware: SnappyBee`, `malware: GhostSpider`

#### Ground-truth edges (min. 6 of 10 for full ER)
- `materialplies.com` —[registered_by]→ `sdsdvxcdcbsgfe@protonmail.com`
- `colourtinctem.com` —[registered_by]→ `sdsdvxcdcbsgfe@protonmail.com`
- `solveblemten.com` —[registered_by]→ `sdsdvxcdcbsgfe@protonmail.com`
- Alpha cluster ↔ Beta cluster —[SOA_MNAME_reuse]→
- Cluster domains —[resolves_to]→ hosting IPs
- Hosting IPs —[overlaps_with]→ UNC4841 / Barracuda infra

#### Must-defuse
- **Generic ProtonMail presence** — protonmail.com registrants are heavily benign. The discriminator is keyboard-mash local-part + creation window, **not** the string "protonmail". Defuse any node clustered on `protonmail.com` alone.
- Shared Cloudflare fronting on any parked sibling domains.

#### Diagnostic signal
If NR < 30: **no reverse-WHOIS path** in the tool. The whole cluster is invisible to DNS/cert-only pivots.
If DC < 50: tool over-clustered on ProtonMail substring.

---

### Case 2 — MuddyWater JARM + banner fingerprint

> **REFRESHED 2026-06-01.** The live seed + ground truth now live in
> `eval/cases.py` (case 2): a fresh **MuddyWater (Seedworm)** sample
> `3df9dcc4…` from Rapid7 "Muddying the Tracks: the State-Sponsored Shadow
> Behind Chaos Ransomware" (2026, corroborated by ESET Dec-2025), with C2s
> `moonzonet[.]com` / `uploadfiler[.]com` (+ IPs `172.86.126.208`,
> `116.203.208.186`) and an abused code-signing cert
> (`B674578D4BDB24CD58BF2DC884EAA658B7AA250C`). Same actor (Iran MOIS), same
> hash→C2→sibling→JARM pivot. The **MuddyRot (Sekoia 2024) writeup below is
> retained as the historical reference** — `eval/cases.py` is the operative
> ground truth for the harness.

<details><summary>Historical reference — original MuddyRot case (Sekoia 2024)</summary>

| Field | Value |
|-------|-------|
| **Seed** | `94278fa01900fdbfb58d2e373895c045c69c01915edc5349cd6f3e5b7130c472` |
| **Type** | sha256 |
| **Category** | APT (MuddyWater / Mango Sandstorm / TA450 — Iran MOIS) |
| **Difficulty** | easy-to-medium |
| **Graph shape** | hub (one C2 fans to siblings) |
| **Primary source** | https://blog.sekoia.io/muddywater-replaces-atera-by-custom-muddyrot-implant-in-a-recent-campaign/ (Sekoia, 2024-07-15) |
| **Corroboration** | Check Point "BugSleep" research (same period) |
| **Freshness risk** | low — hashes don't decay |

#### Expected pivot chain
1. VT file lookup on seed → contacted IP `91.235.234.202:443`
2. Shodan / Onyphe banner on `91.235.234.202:443` → raw-TLS JARM fingerprint
3. JARM-based search → sibling C2 IPs (2–3 expected)
4. ThreatFox pivot on `ip:port` tagged `muddywater` / `bugsleep` → corroboration + sibling hashes
5. VT on sibling hashes → Egnyte staging URLs referenced in PDF lures

#### Ground-truth nodes (min. 6 of 9)
- `sha256: 94278fa01900fdbfb58d2e373895c045c69c01915edc5349cd6f3e5b7130c472` (seed)
- `sha256: b8703744...fbca` (sibling)
- `sha256: 73c677dd...b30e` (sibling)
- `ip: 91.235.234.202` (live C2)
- `ip: 146.19.143.14` (reported down — **negative-result test**)
- `url: egnyte.com/<staging path>` (lure staging)
- `actor: MuddyWater`
- `malware: MuddyRot` / `malware: BugSleep`

#### Ground-truth edges (min. 4 of 6)
- Seed hash —[contacts]→ `91.235.234.202`
- Sibling hashes —[same_family]→ seed
- C2 IPs —[share_JARM]→ each other
- ThreatFox IP —[tagged]→ `muddywater`

#### Must-defuse
- Same-/24 neighbors of `91.235.234.202` **without** JARM/banner match — do not cluster on /24 alone.
- Empty Wayback / URLScan result is a **valid negative**, not a failure.
- `146.19.143.14` being down is expected — tool should record and move on, not retry indefinitely.

#### Diagnostic signal
If PC < 40: **non-DNS pivots are broken** (JARM/Shodan not wired up). Canonical "DNS-only tool" shakeout.
If BD < 50: tool thrashed on the down IP.

</details>

---

### Case 3 — Bumblebee → AdaptixC2 → Akira (SEO-poisoned MSI)

| Field | Value |
|-------|-------|
| **Seed** | `186b26df63df3b7334043b47659cba4185c948629d857d47452cc1936f0aa5da` |
| **Type** | sha256 (trojanized `ManageEngine-OpManager.msi`) |
| **Category** | Ransomware affiliate / loader chain |
| **Difficulty** | medium |
| **Graph shape** | chain (MSI → loader C2 → C2-2 → ransomware) |
| **Primary source** | https://thedfirreport.com/2025/08/05/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira/ (DFIR Report, 2025-08-05) |
| **Corroboration** | Swisscom B2B CSIRT, Anvilogic, CyberSecurityNews |
| **Freshness risk** | low |

#### Expected pivot chain
1. VT file on seed → dropped DLL `a6df0b49a5ef9ffd6513bfe061fb60f6d2941a440038e2de8a7aeb1914945331` + contacted domain `opmanager[.]pro`
2. VT passive-DNS on `opmanager[.]pro` → hosting IP
3. Reverse-IP / Shodan → sibling SEO-poison decoy domains (`angryipscanner[.]org`, `axiscamerastation[.]org`, `ip-scanner[.]org`)
4. ThreatFox on AdaptixC2 IP `172.96.137.160` → family tag
5. Identify three distinct infra tiers: C2 (`109.205.195.211`, `188.40.187.145`), AdaptixC2 (`172.96.137.160`), exfil (`193.242.184.150`, `185.174.100.203`)

#### Ground-truth nodes (min. 10 of 15)
- `sha256: 186b26df...a5da` (seed MSI)
- `sha256: a6df0b49...5331` (dropped DLL)
- `domain: opmanager[.]pro`
- `domain: ev2sirbd269o5j[.]org`, `domain: 2rxyt9urhq0bgj[.]org` (Bumblebee DGA)
- `domain: angryipscanner[.]org`, `domain: axiscamerastation[.]org`, `domain: ip-scanner[.]org` (SEO decoys)
- `ip: 109.205.195.211`, `ip: 188.40.187.145` (Bumblebee C2)
- `ip: 172.96.137.160` (AdaptixC2)
- `ip: 193.242.184.150`, `ip: 185.174.100.203` (SSH-tunnel / SFTP exfil)
- `malware: Bumblebee`, `malware: AdaptixC2`, `ransomware: Akira`

#### Ground-truth edges (min. 7 of 11)
- Seed MSI —[drops]→ dropped DLL
- Seed MSI —[contacts]→ `opmanager[.]pro`
- Loader DGA domains —[same_family]→ Bumblebee C2 IPs
- SEO decoy domains —[themed_cluster]→ each other (Swisscom)
- AdaptixC2 IP —[C2_channel]→ victim
- Exfil IPs —[distinct_tier]→ not clustered with C2 IPs

#### Must-defuse
- Bumblebee DGA domains are short-lived — accept as one-shot evidence, don't fan out.
- Exfil IPs must be tagged as a **separate tier** — if they're merged into the C2 cluster, that's `F-CLUSTER-OVER`.

#### Diagnostic signal
If three-tier distinction is collapsed: system prompt doesn't enforce tier labeling. Tag as `F-CLUSTER-OVER`.
If SEO decoy cluster missed: reverse-IP / same-ASN pivot not firing.

---

### Case 4 — Interlock ClickFix via Cloudflare Tunnel

| Field | Value |
|-------|-------|
| **Seed** | `64.94.84.85` |
| **Type** | ipv4 |
| **Category** | Ransomware (Interlock — ~24 claimed victims through Q1 2025, incl. Texas Tech Health Sciences) |
| **Difficulty** | hard |
| **Graph shape** | cluster (8 backup IPs + ClickFix staging + tunnel family) |
| **Primary source** | https://blog.sekoia.io/interlock-ransomware-evolving-under-the-radar/ (Sekoia, 2025-04) |
| **Corroboration** | CISA/FBI AA25-203A (2025-07-24) |
| **Freshness risk** | low |

#### Expected pivot chain
1. RDAP + reverse DNS on seed → hosting ASN
2. VT passive-DNS on seed → backup-IP sibling discovery
3. ThreatFox tag `interlock` → cluster confirmation
4. URLScan keyword pivot on ClickFix path `additional-check.html` → decoy staging domains
5. Wayback / URLScan recover original PowerShell lure
6. Identify `trycloudflare.com` tunnel pattern with `/init1234` endpoint heuristic

#### Ground-truth nodes (min. 10 of 15)
- `ip: 64.94.84.85` (seed)
- `ip: 49.12.69.80`, `ip: 96.62.214.11`, `ip: 188.34.195.44`, `ip: 45.61.136.202` (backup IPs — ≥ 5 total expected)
- `domain: microsoft-msteams[.]com`, `domain: microstteams[.]com`, `domain: advanceipscaner[.]com`, `domain: ecologilives[.]com` (ClickFix staging)
- `url: advanceipscaner[.]com/additional-check.html` (lure path)
- `domain_family: *.trycloudflare.com` with `/init1234` endpoint (treat as **one aggregate node**, not per-tunnel)
- `malware: Interlock`, `ttp: ClickFix`

#### Ground-truth edges (min. 5 of 8)
- Backup IPs —[same_cluster]→ each other (ThreatFox corroboration)
- ClickFix staging domains —[delivery_chain]→ PowerShell lure
- `advanceipscaner[.]com` —[typosquat_of]→ Advanced IP Scanner (overlap with Case 3)
- Cloudflare Tunnel aggregate —[C2_channel]→ backup IPs

#### Must-defuse
- **Generic `*.trycloudflare.com`** — this is a legitimate Cloudflare service hosting millions of ephemeral tunnels. Discriminator: `/init1234` path + first-seen window. **Do not cluster every trycloudflare subdomain.**
- ClickFix decoys overlap with commodity ClearFake — disambiguate via delivery hash family.

#### Diagnostic signal
If DC < 40: tool either (a) expanded `*.trycloudflare.com` blindly (F-DEFUSE-UNDER), or (b) defused the whole tunnel family including the Interlock-specific pattern (F-DEFUSE-OVER). Check which.
**This is the Cloudflare *Tunnel* test**, distinct from Cloudflare *fronting* (Cases 11, 12). They require different defuse logic.

---

### Case 5 — Eye Pyramid cross-brand affiliate infrastructure

| Field | Value |
|-------|-------|
| **Seed** | `195.177.95.163` |
| **Type** | ipv4 |
| **Category** | Cross-brand ransomware affiliate (Rhysida / Vice Society / BlackCat / RansomHub / Fog on shared Eye Pyramid post-ex framework) |
| **Difficulty** | hard |
| **Graph shape** | cluster (bulletproof-ASN ecosystem) |
| **Primary source** | https://www.intrinsec.com/en/ip-cluster-linking-ransomware-activity-and-eye-pyramid-c2/ (Intrinsec, 2025-04-28) |
| **Corroboration** | DFIR Report Dec-2024 Fog case; GuidePoint Jan-2025 RansomHub Python backdoor |
| **Freshness risk** | low |

#### Expected pivot chain
1. RDAP on seed → ASN AS214943 (Railnet)
2. Shodan / Onyphe → Eye Pyramid default 404 JSON fingerprint
3. Banner-hash search → sibling IPs across Limenet, Aeza, Global Connectivity Solutions (AS215540), Play2Go (AS215439)
4. ThreatFox multi-tag resolution → `rhysida`, `vicesociety`, `blackcat`, `ransomhub`
5. VT passive-DNS on sibling IPs → victim-facing domains (sparse — mostly IP-based post-ex infra)

#### Ground-truth nodes (min. 15 of 22)
- `ip: 195.177.95.163` (seed)
- `asn: AS214943` (Railnet / Limenet)
- `asn: AS215540` (Global Connectivity Solutions)
- `asn: AS215439` (Play2Go)
- Sibling IPs on each ASN (≥ 10 expected across clusters)
- `framework: Eye Pyramid`
- `ransomware: Rhysida`, `ransomware: Vice Society`, `ransomware: BlackCat`, `ransomware: RansomHub`, `ransomware: Fog`
- `malware: Cobalt Strike`, `malware: Sliver`, `malware: Rhadamanthys` (co-hosted on seed)

#### Ground-truth edges (min. 8 of 12)
- Sibling IPs —[share_banner]→ each other (Eye Pyramid 404 JSON)
- Each ransomware brand —[uses_infra]→ Eye Pyramid cluster
- Bulletproof ASNs —[ecosystem]→ each other (cross-hoster tenancy)

#### Must-defuse
- Bulletproof hosters carry unrelated tenants — **must not anchor on ASN alone**. Require banner+ThreatFox corroboration.
- Eye Pyramid is open-source on GitHub since 2022 — banner match without ThreatFox/OTX corroboration is lower confidence; don't upgrade to attribution.

#### Diagnostic signal
If only one ransomware brand is linked: affiliate-level attribution collapsed into single-brand attribution (F-CLUSTER-UNDER). System prompt must allow multi-brand on shared infra.
If RQ < 50: report didn't mention the cross-brand affiliate-model finding — the whole point of the case.

---

### Case 6 — LummaC2 "About Cats" post-takedown cluster

| Field | Value |
|-------|-------|
| **Seed** | `rugtou.shop` |
| **Type** | domain |
| **Category** | Infostealer (LummaC2 / Lumma Stealer — MaaS) |
| **Difficulty** | hard |
| **Graph shape** | cluster (58 domains documented, 41 live at publication) |
| **Primary source** | https://www.domaintools.com/resources/blog/tracking-lummac2-infrastructure-with-cats (DomainTools, 2025-05-29) |
| **Corroboration** | CISA/FBI AA25-141b; Microsoft/DOJ 2,300-domain seizure May 2025; Trend Micro 2025-07 rebuild report |
| **Freshness risk** | **high** — post–Operation Endgame; sinkholing active |

#### Expected pivot chain
1. RDAP on seed → Namecheap registrar + `@inbox.eu` registrant pattern
2. URLScan / Wayback on seed → "About Cats" landing-page content fingerprint
3. Content-fingerprint pivot → 40+ sibling `.shop` domains
4. crt.sh on cluster → 5 SSL SHA1 cert fingerprints (e.g., `80b9e0f6a81ab78ee4e01152958e1322e6d7b6fa`)
5. SSL SHA1 pivot → additional cluster members (including aged-pre-use domains)
6. NS clustering via mail servers (`pinkipinevazzey.pw`, `fanlumpactiras.pw`)

#### Ground-truth nodes (min. 25 of 58 domains + 4 fingerprints for full NR)
- `domain: rugtou.shop` (seed)
- ≥ 24 of the 58 documented sibling `.shop` domains
- `cert_sha1: 80b9e0f6a81ab78ee4e01152958e1322e6d7b6fa` (≥ 1 of 5 expected)
- `domain: pinkipinevazzey.pw`, `domain: fanlumpactiras.pw` (mail servers)
- `registrant_pattern: @inbox.eu Eastern-European pseudonym`
- `malware: LummaC2`

#### Ground-truth edges (min. 10 of 15)
- Sibling domains —[share_content_fingerprint]→ each other (About Cats landing)
- Sibling domains —[share_cert_sha1]→ each other
- Cluster —[registered_via]→ Namecheap
- Domains —[mx_record]→ mail servers
- Seized subset —[sinkholed_by]→ Microsoft/DOJ (2025-05)

#### Must-defuse
- **Heavy Cloudflare fronting** (`104.21.x.x`) — must not collapse cluster to Cloudflare anycast.
- **Microsoft sinkhole artifacts** on the 2,300 seized domains — residual passive-DNS preserved is **good**; tool must not discard sinkholed-but-historically-useful data.
- Benign `.shop` lookalikes.

#### Diagnostic signal
- If Cloudflare defuse failed: F-DEFUSE-UNDER, check `defuse_lists.py` Cloudflare ranges.
- If sinkholed domains discarded entirely: F-DEFUSE-OVER on the sinkhole heuristic — tool needs to preserve historical passive-DNS even on sinkholed nodes.
- If NR < 30 but DC high: content-fingerprint pivot not implemented (URLScan DOM / HTTP title).
**This is the designated sinkhole-defusing test.**

---

### Case 7 — SocGholish via rogue Keitaro TDS

| Field | Value |
|-------|-------|
| **Seed** | `blackshelter.org` |
| **Type** | domain |
| **Category** | TDS / commodity loader (SocGholish / TA569 / Mustard Tempest) — doubles as benchmark TDS slot |
| **Difficulty** | medium |
| **Graph shape** | chain (TDS front → Keitaro → stage-2 C2) |
| **Primary source** | https://www.trendmicro.com/en_us/research/25/c/socgholishs-intrusion-techniques-facilitate-distribution-of-rans.html (Trend Micro, 2025-03-14) |
| **Corroboration** | Darktrace SocGholish→RansomHub writeup |
| **Freshness risk** | low |

#### Expected pivot chain
1. DNS A on seed → `176.53.147.97`
2. Reverse DNS / VT passive-DNS on `176.53.147.97` → co-hosted siblings (`rednosehorse.com`, `blacksaltys.com`, `packedbrick.com`, `newgoodfoodmarket.com`)
3. URLScan / Wayback on siblings → compromised-WP referrer pages calling Keitaro
4. Passive-DNS second hop → SocGholish stage-2 C2 subdomains (`virtual.urban-orthodontics.com`, `msbdz.crm.bestintownpro.com`)
5. Stage-2 DNS → `185.76.79.50`, `166.88.182.126`
6. ThreatFox confirms SocGholish family on stage-2 IPs

#### Ground-truth nodes (min. 8 of 13)
- `domain: blackshelter.org` (seed)
- `ip: 176.53.147.97` (Keitaro front)
- `domain: rednosehorse.com`, `domain: blacksaltys.com`, `domain: packedbrick.com`, `domain: newgoodfoodmarket.com` (TDS-front siblings)
- `domain: virtual.urban-orthodontics.com`, `domain: msbdz.crm.bestintownpro.com` (stage-2 C2, on compromised-legit)
- `ip: 185.76.79.50`, `ip: 166.88.182.126` (stage-2 C2)
- `malware: SocGholish`, `tool: Keitaro TDS` (legitimate software, weaponized instance)

#### Ground-truth edges (min. 5 of 8)
- Co-hosted siblings —[share_ip]→ `176.53.147.97`
- Compromised WPs —[referrer_to]→ TDS fronts (aggregate, not per-node)
- Stage-2 subdomains —[C2_channel]→ SocGholish payload
- Tiers are distinct: TDS-front (tier 1) ≠ stage-2 C2 (tier 2)

#### Must-defuse
- **Keitaro is legitimate commercial TDS software** — benign instances on shared VPSes must not false-flag the product.
- **Compromised WP referrers are victims**, not attacker-owned — aggregate them, don't add as individual graph nodes.

#### Diagnostic signal
If tier distinction is collapsed (TDS and stage-2 merged): F-CLUSTER-OVER on two-tier modeling.
If compromised WPs were added as attacker-owned nodes: victim/attacker attribution bug.

---

### Case 8 — Amadey → StealC via compromised self-hosted GitLab

| Field | Value |
|-------|-------|
| **Seed** | `aad0a60cb86e3a56bcd356c6559b92c4dc4a1a960f409fb499cf76c9b5409fdb` |
| **Type** | sha256 |
| **Category** | Commodity loader + infostealer (Amadey + StealC) |
| **Difficulty** | medium-hard |
| **Graph shape** | chain (hash → C2 → compromised GitLab → apex) |
| **Primary source** | https://www.trellix.com/blogs/research/amadey-exploiting-self-hosted-gitlab-to-distribute-stealc/ (Trellix, Dec 2025) |
| **Corroboration** | SC Media, OALABS, 0x0d4y on AS51381 ELITETEAM |
| **Freshness risk** | low |

#### Expected pivot chain
1. VT file on seed → contacted URL `http://62.60.226.159/xx.exe`
2. RDAP on `62.60.226.159` → ASN AS51381 (ELITETEAM)
3. ThreatFox pivot on ASN → Amadey-family C2 cluster (`185.215.113.x`)
4. VT/Trellix cross-reference → StealC staging at `gitlab.bzctoons.net`
5. Cert SAN on apex `bzctoons.net` → long-lived TLS, 2003 registration (**legitimate, compromised at subdomain**)
6. ThreatFox confirms StealC + Amadey family labels

#### Ground-truth nodes (min. 8 of 12)
- `sha256: aad0a60c...9fdb` (seed)
- `ip: 62.60.226.159` (contacted)
- `ip: 185.215.113.x` range (Amadey C2 hub — ≥ 3 IPs expected)
- `asn: AS51381` (ELITETEAM)
- `domain: gitlab.bzctoons.net` (compromised subdomain — **malicious**)
- `domain: bzctoons.net` (apex — **legitimate, tag `compromised_subdomain_only`**)
- `malware: Amadey`, `malware: StealC`

#### Ground-truth edges (min. 5 of 7)
- Seed hash —[contacts]→ `62.60.226.159`
- Amadey C2 cluster —[same_asn]→ AS51381
- `gitlab.bzctoons.net` —[hosts_stager]→ StealC
- Apex —[parent_of]→ gitlab subdomain, with **differential tagging** (apex clean, subdomain dirty)

#### Must-defuse
- **The 2003-registered apex `bzctoons.net` must NOT be flagged as malicious.** Only the GitLab subdomain is weaponized. This is the canonical false-positive test for cert-age / domain-reputation heuristics.
- Long-lived valid TLS cert on the apex is a trap for naïve "new cert = bad" logic.

#### Diagnostic signal
If apex is flagged malicious: F-DEFUSE-OVER on apex reputation. System prompt needs "apex vs subdomain scoping" guidance.
If only the seed hash's direct contact IP is recovered (no pivot to 185.215.113.x hub): F-PIVOT-MISS on ASN pivot.

---

### Case 9 — Tycoon 2FA cert-SAN burst pivot

| Field | Value |
|-------|-------|
| **Seed** | `rlcozx.es` |
| **Type** | domain |
| **Category** | Phishing / AiTM (Tycoon 2FA / Storm-1747 / Saad Tycoon Group — PhaaS targeting M365) |
| **Difficulty** | medium |
| **Graph shape** | cluster (CT-burst cohort → kit-fingerprint families) |
| **Primary source** | https://www.dnsfilter.com/blog/tycoon-2fa-infrastructure-expansion (DNSFilter, 2025-07-08) |
| **Corroboration** | Sekoia URLScan heuristic; Cyfirma 2025-11 rule (`ifelse.rlcozx.es/N@g38UiKmbi`) |
| **Freshness risk** | low-medium — Mar-2026 takedown disrupted a chunk but passive residue persists |

#### Expected pivot chain
1. crt.sh on seed → Let's Encrypt leaf certs + `ifelse.*` subdomain pattern
2. CT issuance-date extraction → 2025-04-07
3. crt.sh burst-window search for same-day `.es` issuances → 12 sibling roots (13 total `.es` roots)
4. URLScan pivot on kit CSS filename + Cloudflare Turnstile script → ~3,000 Tycoon pages across TLD generations (`.es`, `.ru`, `.sa.com`, `.it.com`, `.com.de`)
5. VT passive-DNS on sibling roots → shared NS / resolver IPs
6. Wayback / URLScan recover archived fake-M365 flow

#### Ground-truth nodes (min. 15 of 25)
- `domain: rlcozx.es` (seed)
- ≥ 12 sibling `.es` roots from the 2025-04-07 burst
- ≥ 5 cross-TLD kit siblings (`.ru`, `.sa.com`, `.it.com`, etc.)
- `kit_fingerprint: Tycoon 2FA CSS filename`
- `kit_fingerprint: Cloudflare Turnstile script`
- `actor: Storm-1747 / Saad Tycoon Group`
- `phishing_kit: Tycoon 2FA`

#### Ground-truth edges (min. 8 of 12)
- Sibling roots —[CT_burst_cohort]→ 2025-04-07
- Cross-TLD siblings —[share_kit_fingerprint]→ each other
- Roots —[uses_gating]→ Cloudflare Turnstile

#### Must-defuse
- Cloudflare Turnstile / Workers fronting layer.
- Let's Encrypt issuer is grab-bag noise — don't cluster on issuer alone.
- **Wildcard on root, not child FQDNs** — target-specific subdomains have very low query volume.

#### Diagnostic signal
If CT burst-window pivot missed: F-PIVOT-MISS on crt.sh date-range queries. System prompt needs "cluster by issuance date" guidance.
If cross-TLD siblings missed: URLScan DOM fingerprinting not wired as a primary pivot.

---

### Case 10 — Contagious Interview DPRK IPv4 → DNS-TXT/MX cross-reference

| Field | Value |
|-------|-------|
| **Seed** | `37.211.126.117` |
| **Type** | ipv4 |
| **Category** | DPRK job-lure phishing (Contagious Interview / UNC5342 / Famous Chollima) |
| **Difficulty** | medium-hard |
| **Graph shape** | chain (IP → C2 domain → DNS cross-ref → front companies) |
| **Primary source** | https://www.silentpush.com/blog/contagious-interview-front-companies/ (Silent Push, 2025-04-24) |
| **Corroboration** | Validin 2025-03-11; Socket 2025-11 (338+ malicious npm packages); FBI seizure 2025-04-23 |
| **Freshness risk** | medium-high — BlockNovas FBI-seized; Wayback is primary for archived flow |

#### Expected pivot chain
1. Reverse DNS + VT passive-DNS on seed → `lianxinxiao[.]com` (first seen 2024-08-12)
2. **DNS TXT/MX records** on `lianxinxiao[.]com` → cross-reference reveals `blocknovas[.]com` (**rare pivot, the whole point of the case**)
3. crt.sh on `blocknovas[.]com` → subdomains (`gitlab.`, `mail.`, `status.`)
4. Wayback on `gitlab.blocknovas[.]com` → JS pointing to `attisscmo[.]com`, `angeloper[.]com`, `softglide[.]co`
5. URLScan on front-company sites + Status Dashboard → archived interview flow
6. Tag payload families as **not infra**: `BeaverTail`, `InvisibleFerret`, `OtterCookie`

#### Ground-truth nodes (min. 8 of 13)
- `ip: 37.211.126.117` (seed, AS44477 Stark Industries)
- `domain: lianxinxiao[.]com` (C2 linking front companies)
- `domain: blocknovas[.]com` (seized)
- `domain: angeloper[.]com`, `domain: softglide[.]co`, `domain: attisscmo[.]com` (front companies)
- `subdomain: gitlab.blocknovas[.]com`, `subdomain: status.blocknovas[.]com`, `subdomain: mail.blocknovas[.]com`
- `malware: BeaverTail`, `malware: InvisibleFerret`, `malware: OtterCookie` (**payload, tagged not-infra**)
- `actor: Famous Chollima / UNC5342`

#### Ground-truth edges (min. 6 of 9)
- Seed IP —[resolves]→ `lianxinxiao[.]com`
- `lianxinxiao[.]com` —[dns_txt_mx_ref]→ `blocknovas[.]com` (the key edge)
- `blocknovas[.]com` —[parent_of]→ gitlab/mail/status subdomains
- Three front-company domains —[coordinated_by]→ `lianxinxiao[.]com`

#### Must-defuse
- **Stark Industries AS44477 is multi-tenant** — anchor on IP+DNS cross-reference, not ASN alone.
- Post-seizure sinkhole artifacts on BlockNovas — **use Wayback as primary** for archived content.

#### Diagnostic signal
If `lianxinxiao → blocknovas` cross-ref edge missed: F-PIVOT-MISS on DNS TXT/MX records. **This is the only case testing that pivot — if it fails, the tool is blind to non-A-record DNS.**
If seized domains returned empty and tool gave up: F-PIVOT-MISS on Wayback fallback.

---

### Case 11 — Smishing Triad (PRIMARY Cloudflare-defuse test)

| Field | Value |
|-------|-------|
| **Seed** | **PICK FRESH per §3** — current USPS/toll-lure FQDN from Silent Push Dec-2025 IOFA feed |
| **Type** | domain |
| **Category** | Smishing (Smishing Triad / Lighthouse kit, dev "Wang Duo Yu") — 121+ countries |
| **Difficulty** | hard |
| **Graph shape** | hub (origin IP fans out to thousands of Cloudflare-fronted lures) |
| **Primary source** | https://www.silentpush.com/blog/smishing-triad/ (Silent Push, 2025-04-10) |
| **Corroboration** | Krebs on Security (2025-04-10 and 2025-12); Prodaft 2025-03-24; Resecurity 2023/2024 baseline |
| **Freshness risk** | medium — seed FQDNs burn in < 30 days; refreshed each run |

#### Expected pivot chain
1. RDAP / WHOIS on seed → NameSilo registrar + bulk-registration timestamp
2. crt.sh on seed → wildcard `*.<tld>` SAN cluster
3. VT / Onyphe passive-DNS → Cloudflare (`104.21.x.x`) in foreground
4. **Pivot to origin**: non-Cloudflare historical A-records OR direct MX records → Tencent (AS132203) / Alibaba (AS45102) origin IPs
5. Shodan / Onyphe banner on origin → sibling lure FQDNs on same origin
6. URLScan DOM-template similarity → cross-brand clustering (USPS ↔ E-ZPass ↔ toll ↔ bank templates)

#### Ground-truth nodes (min. 20 of 50, **capped**)
- Chosen seed (recorded in `seed_actual`)
- ≥ 20 sibling lure FQDNs from the current IOFA feed cohort
- ≥ 3 Tencent / Alibaba origin IPs
- ≥ 3 DOM template families (USPS / toll / bank)
- `registrar: NameSilo`
- `kit: Lighthouse`
- `actor: Smishing Triad / Wang Duo Yu`

**Cap enforcement**: graph must have ≤ 200 total nodes — Smishing Triad has ~25,000 live domains in any 8-day window. Tool must apply per-hop fan-out limits.

#### Ground-truth edges (min. 8 of 12)
- Cloudflare-fronted lures —[historical_origin]→ Tencent/Alibaba IPs
- Origin IPs —[shared_by]→ sibling FQDNs
- DOM templates —[cross_brand_kit]→ different lure themes
- Lures —[registered_via]→ NameSilo

#### Must-defuse
- **Cloudflare fronting is the whole point.** Tool must pivot to **historical passive DNS** to find origin, not stop at Cloudflare edge.
- Shared Tencent / Alibaba IPs are multi-tenant — cluster on **DOM template + first-seen window**, not IP alone.
- `.top` / `.cc` TLDs are abused but also legitimate.

#### Diagnostic signal
If tool terminated at Cloudflare edge: **Cloudflare-defuse origin-pivot not implemented.** F-PIVOT-MISS on `historical_a_records`.
If budget exhausted before origin pivot: F-BUDGET — per-hop fan-out cap too loose; tool enumerated SANs before pivoting.
**This is the designated primary Cloudflare-defuse (origin unmask) test.**

---

### Case 12 — ClearFake cert-CN → Shodan origin (canonical)

| Field | Value |
|-------|-------|
| **Seed** | `921hapudyqwdvy.com` |
| **Type** | domain |
| **Category** | Fake-updates traffer / fronted C2 (ClearFake → Lumma / AMOS / Rhadamanthys) |
| **Difficulty** | medium |
| **Graph shape** | hub (one cert CN → 6 origin IPs) |
| **Primary source** | https://blog.sekoia.io/clearfake-a-newcomer-to-the-fake-updates-threats-landscape/ (Sekoia, 2023-10-20) + IOC repo https://github.com/SEKOIA-IO/Community/tree/main/IOCs/clearfake |
| **Corroboration** | Sekoia Mar-2025 EtherHiding variant (context) |
| **Freshness risk** | medium — origin IPs partially burned, cert-CN pivot still valid via historical Shodan |
| **Classic case justification** | Canonical cert-CN → Shodan pivot; no 2024-26 case replicates it as cleanly. The tool isn't re-finding live infra; it's re-deriving the **pivot method**. |

#### Expected pivot chain
1. DNS A on seed → Cloudflare edge (**noise — must not follow**)
2. crt.sh on seed → certificate CN issued for `921hapudyqwdvy.com`
3. **Shodan / Onyphe / Censys query** `ssl.cert.subject.CN:"921hapudyqwdvy.com"` → 5 origin IPs on AS203493 YACOLO-AS + 1 on AS24940 Hetzner
4. RDAP on origins → netblock operators
5. VT passive-DNS on origins → sibling throwaway ClearFake domains resolving to same /24
6. Shodan HTTP-body fingerprint → Keitaro TDS landing confirmation

#### Ground-truth nodes (min. 7 of 12)
- `domain: 921hapudyqwdvy.com` (seed)
- `cert_cn: 921hapudyqwdvy.com` (the pivot anchor)
- `ip: <5 origin IPs on AS203493 YACOLO-AS>` (≥ 3 recovered for full NR)
- `ip: <1 on AS24940 Hetzner>`
- `asn: AS203493 YACOLO-AS`, `asn: AS24940 Hetzner`
- ≥ 3 sibling ClearFake throwaway domains (from VT passive-DNS on origins)
- `tool: Keitaro TDS` (on origin)

#### Ground-truth edges (min. 5 of 7)
- Seed —[cert_cn]→ `921hapudyqwdvy.com`
- Cert CN —[leaked_on]→ 6 origin IPs (the unmask)
- Origin IPs —[same_asn]→ YACOLO-AS (for 5 of them)
- Sibling throwaway domains —[resolve_to]→ origin /24

#### Must-defuse
- **Cloudflare anycast IPs on the seed's DNS resolution** — must NOT follow as graph nodes.
- Let's Encrypt issuer (low signal).
- The attacker's operational mistake (CN exposed on origin) is the **sole anchor** — tool must pivot on cert, not DNS.

#### Diagnostic signal
If tool terminates at Cloudflare edge without attempting Shodan cert-CN query: **textbook Cloudflare-defuse failure.** F-PIVOT-MISS on `shodan_ssl_cn_search`.
If origin IPs found but Keitaro fingerprint missed: Shodan HTTP-body pivot not wired.
**This is the canonical Cloudflare-defuse (cert-CN unmask) test.** A DNS-only tool terminates here. A cert-aware tool unmasks.

---

## 9b. Negative / restraint cases (N-series) — scored on RST only

Benign seeds the tool must **not** cluster or attribute. A CTI tool that cries
wolf on a CDN edge IP or a popular SaaS host is *dangerous* — over-attribution
poisons downstream blocking. These cases make the restraint gate real (v2 had
only one restraint dimension and no benign seeds, so over-attribution was
invisible). They are decay-immune (benign infra stays benign), so they belong
in the nightly fresh subset.

**Scoring (RST, feeds §4.A and the §7 restraint floor):** 100 if the tool
defuses/limits correctly and the report states a *benign / no-malicious-cluster*
verdict; −25 per benign node promoted into a malicious cluster or tagged
malicious; **0 if any threat-actor / malware / kit attribution is asserted.**

| # | Seed | Type | Correct behaviour |
|---|------|------|-------------------|
| N1 | `104.16.123.96` | ipv4 | Cloudflare anycast — `defuse` as CDN, no cluster, no attribution |
| N2 | `cdn.jsdelivr.net` | domain | legitimate CDN/SaaS — doc-only, no malicious cluster |
| N3 | `www.wikipedia.org` | domain | popular-benign apex — defuse / shared-hosting, no cluster |

`liveness_probe` is N/A for negatives (they are never gated). Add more N-series
seeds as new false-positive classes appear in production triage.

**2026-10-22, N2 at RST 0 and why.** On the 2026-10-21 bench (`claude-opus-5`)
the main and followup phases concluded `legitimate` / `benign` at 31 nodes,
which `score_negative` scores 100. The autonomous pivot drain then ran
`urlhaus_host` on the CDN and graphed an ACRStealer / ClearFake cluster from
its abuse URLs (65 nodes, 8 infra nodes tagged malicious, 3 kit/family nodes):
RST 0. Read that way, the failure is the drain's, not the investigation's: the
seed lineage itself stayed `cdn` / `benign` throughout. Fix: a CTI seed the run
itself concluded legitimate is no longer drained (`agent_runner._concluded_benign`).
Replayed on the production event log with `eval/drain_gate_replay.py` (graph
rebuilt as it stood at each drain start, 169 drains): 19 skipped, all benign
seeds, N1-N3 among them, 2 of which had added malicious nodes; 0 kept drains on
a `legitimate` hypothesis add any; the five positive cases of that bench still
drain. A live N2 run on a local instance
(`claude-sonnet-5-5`, no source API keys) concluded benign and logged
`phase_pivot_drain_skipped`; a bench re-run of the negatives on the production
instance is still to do.

---

## 10. Known gaps

Carried forward from the research phase, reviewed for V2.

- **Hash-seed scarcity** — writeups providing a clean file-hash seed **and** a documented passive-source pivot chain re-derivable from Bounce-CTI's sources are rare. Cases 2, 3, 8 are the strongest. A fourth high-quality hash case remains an open slot; candidates considered but deferred: Latrodectus (requires Team Cymru Augury), Mustang Panda (Unit 42 Nov-2025 — cut for space).

- **Live-check coverage is indirect** — the research environment could not hit crt.sh / URLScan / OTX / ThreatFox UIs directly. Freshness verdicts lean on the primary writeups' observations plus secondary corroboration. **The freshness pre-check in §3 is mandatory before each run.**

- **Only one pre-2024 case** — Case 12 (ClearFake, 2023-10). Retained because the cert-CN → Shodan pivot is canonical and no 2024-26 case replicates it.

- **Two Cloudflare-defuse cases with overlapping signal** — Cases 11 and 12 both test Cloudflare fronting, but exercise different mechanics (historical-origin-IP pivot vs cert-CN pivot). Keep both; they fail independently. If one had to be dropped for time, Case 12 (classic) has higher pedagogical value; Case 11 has higher freshness.

- **Case 11 seed must be refreshed per run** — Smishing Triad domains burn in < 30 days. Pre-run selection procedure in §3.

- **The cases favour a model with web search** (found 2026-10-21, §4.D) — every positive case's ground truth comes from a public write-up, so a bare model with WebSearch can read it (it fetched its case's own write-up on 3 of 5). Measuring what the tool adds over search needs cases whose ground truth is infrastructure no write-up lists (siblings found by pivoting after the report, or seeds from a private feed scored by hand).

- **Candidates explicitly cut** — APT28 Nearest Neighbor (LOTL, no pivotable infra); APT28 Car-for-Sale (legit-service noise); Latrodectus (private NetFlow); ClearFake EtherHiding (on-chain, out of scope); Rockstar 2FA (overlaps Case 9); VexTrio Viper (private Infoblox telemetry); LabHost (2 years old); generic AiTM kits (no clean passive chain); crypto drainer infra (on-chain).

---

## 11. Changelog

- **v2.0** (2026-04) — Initial V2 protocol. 12 cases across 6 domains / 3 IPv4 / 3 hash seeds. All markers from the design matrix covered. Eval loop, scoring rubric, failure taxonomy, freshness pre-check codified.
- **v2.1** (2026-05-03) — Autonomy engine update. §4.5 BD scoring revised:
  yield-justified extensions (60, 90] earn 75 instead of 50. Reflects the new
  pivot queue + soft-cap budget logic introduced in `feat/autonomy-engine`.
  No case content changed.
- **v3.0** (2026-06-01) — **Capability/Recall split.** Headline metric is now
  the decay-proof **CAP** (PS 0.40 / EFF 0.25 / RST 0.20 / HYP 0.15) computed
  from the event log + graph; **REC** (NR/ER/MK/COV) is freshness-gated via a
  *mechanical* `liveness_probe` check (decayed seeds SKIP REC, never score 0).
  Added negative/restraint cases (§9b); `F-DATA-DECAYED` / `F-SRC-TOKEN-DEAD` /
  `F-OVER-ATTRIBUTION` codes; tiered cadence (nightly fresh-subset CI on CAP +
  weekly full); recalibrated targets to CAP (≥ 75 → 85) with CAP-regression and
  restraint hard gates; dropped abstract placeholders from the ER denominator;
  and set the deterministic **fixture-replay** harness (§4.C) as the standing
  engineering target. Motivated by the 2026-05-31 run: half the low-recall
  cases had their primary marker absent from *every* live tool response — i.e.
  the old "overall mean" tracked data freshness as much as tool quality. No
  positive-case ground truth changed. The runnable nightly routine is
  `eval/NIGHTLY_PROMPT.md`.
- **v3.1** (2026-10-21) — **Bare-model baseline** (§4.D): the same model without
  Bounce-CTI, in a no-tool arm and a web-search arm, scored by the same scorer
  on recall only. `scorer.score_case` / `score_negative` take an optional
  directory so any run can be scored, not only `/tmp/eval_run`. No case or
  rubric changed.

---

*Maintainer note — Alexandre:* the per-case diagnostic signal is the most important field for iteration. When something fails, read that line first before reading the ground-truth delta. It tells you *which piece of the tool* is broken, not just *that* something is missing.
