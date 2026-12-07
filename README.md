# bounce-cti

[![CI merge-gate](https://github.com/Iskandeur/bounce-cti/actions/workflows/ci.yml/badge.svg)](https://github.com/Iskandeur/bounce-cti/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

> **Copyright (c) 2026 Alexandre Pinoteau · Licensed under the
> [Apache License 2.0](./LICENSE).**

Autonomous CTI investigation tool. Feed it a domain, IP, file hash, URL, JARM
fingerprint, ASN, malicious command line, or just the **filename** of a
malicious binary (e.g. `dropper.exe`, no upload needed), and a Claude Code
agent pivots through ~50 public-source
tools (DNS / RDAP, crt.sh, CertSpotter, VirusTotal, URLScan, Onyphe, Shodan,
Netlas, ZoomEye, CriminalIP, OTX, ThreatFox, AbuseIPDB, abuse.ch URLhaus &
MalwareBazaar, Mnemonic pDNS, ip-api, Wayback, Whoxy reverse-WHOIS, OpenPhish,
DOM fingerprints) building a live infrastructure graph in your browser.

**At a glance**

- **An agent that pivots, under rules it cannot talk its way out of.** Noise
  (CDN ranges, parking, sinkholes) must be defused before a pivot; a global
  call budget caps each run; the agent writes findings to the graph through
  MCP tools only, never through prose.
- **Facts and guesses kept apart.** What the model remembers or reads on the
  web becomes a capped, dashed *lead* that a primary source must corroborate
  before it counts, and that never reaches a blocklist or a STIX bundle.
- **Measured, with its limits stated.** The same five real-world cases,
  re-run after agent changes and published with what the numbers do not show
  ([`EVAL_RESULTS.md`](./EVAL_RESULTS.md)); source answers can be recorded
  and replayed offline (EVAL_PROTOCOL §4.C).
- **Deliverables an analyst can use.** PDF report and STIX 2.1, plus
  blocklists (hosts / RPZ / Palo Alto EDL / Cisco ACL…), Sigma / Snort / YARA
  stubs and per-host takedown emails. Unverified leads never enter the
  actionable ones, and defused indicators stay out of them by default.

> **Status:** the OSINT and Due-Diligence (DD) verticals are experimental and
> frozen: no further development is planned on them. Active work is on CTI.

## Demo

![Bounce-CTI: one IOC pasted, the graph builds itself, defused nodes greyed, a lead turns into a finding once a source corroborates it](media/demo.gif)

One IOC pasted, CDN ranges and parked nameservers defused before the pivot, and
a lead promoted to a finding only once a source corroborates it (a 15-second
loop, no sound). The [20-second version with music](media/demo.mp4) opens as a
file. Asset provenance and licenses: [`media/README.md`](media/README.md).

**A whole investigation to click through, with no login.** `npm run build:demo`
(in `frontend/`) builds a static, read-only page from the investigations frozen
in [`eval/demo/`](eval/demo/README.md): the graph, the report and the agent's
timeline, exactly as a share link shows them, with no backend and no API key.
Serve the folder to open it, with no network:
`python3 -m http.server 8000 --bind 127.0.0.1 --directory frontend/dist-demo`,
then http://127.0.0.1:8000/. Opened straight from disk, the page cannot load and
says so: browsers do not run its scripts on a `file://` address.
What to look at once it is open, in two minutes:
[`eval/demo/WALKTHROUGH.md`](eval/demo/WALKTHROUGH.md) (case 2).

## Results

Full page, with what the numbers do not show: [`EVAL_RESULTS.md`](./EVAL_RESULTS.md).

- **Against the same model without the tool** (2026-10-21, `claude-opus-5`
  throughout, five real-world positive cases): mean NR is 55.5 with
  Bounce-CTI, 83.0 for the bare model with web search and 14.7 for the bare
  model alone. The web-search figure favours search over investigation: the
  ground truth is built from public write-ups, and the bare model fetched its
  case's own write-up on 3 of the 5 cases.
  A [reach audit](eval/baseline/2026-10-21/reach.md) of the 23 ground-truth
  nodes Bounce-CTI missed finds 2 in a logged source response (a substring
  search: one is a false positive, one a real reading miss) and 20 absent
  from the logged responses; 9 oversized responses could not be searched.
  That is consistent with a reach gap, not proof of one.
- **Over time, on the same five cases:** the v2 overall score went from 49.7
  (2026-04-19) to 74.4 (2026-06-17); the decay-proof capability score (v3 CAP)
  reads 92.9 → 96.0 over its three runs. Across that series the rubric changed
  along the way, and so did the model.
- **Hallucination is a hard gate:** it fired once, in the first run, and the
  scorecards that audit it report 0 since.
- **Limits:** every score is self-graded by this project's own scorer; the
  bare-model baseline is a reference point scored the same way, not an
  independent judge.

## Features

- **Live graph**: Cytoscape canvas updated over WebSocket as the agent pivots.
  Node types and edge relations can be filtered, defused nodes (CDN, parking,
  sinkhole…) hidden with one toolbar toggle, and a legend lists the shapes and
  borders the current graph uses.
- **Run progress**: one line says which phase the agent is in, how long the run
  has lasted and how many source calls it has made, against the pivot-drain
  budget; a screen reader hears each phase change and the end of the run.
- **PIN auth + admin dashboard**: per-user model whitelist, account labels,
  one-click impersonation. Admin PIN is bootstrapped from `ADMIN_PIN` env var
  on first start (see "First login" below).
- **Model + thinking-effort selection**: pick the Claude model (the current
  Sonnet / Opus / Haiku, labelled with the version they run — Sonnet 5.5,
  Opus 5, Haiku 5.5 — or a pinned Sonnet 5, Opus 5, Fable 5, Opus 4.8 or
  Opus 4.7) and an extended-thinking effort level (low → max, or the model
  default) per investigation. Admins gate which models each user may spawn.
  A model the server's `claude` CLI is too old to run fails the investigation
  at once as `error: model`, with what to update.
  Fable 5's safety classifiers target offensive-cyber content, so
  malware-heavy investigations may be refused on it; Opus 5 is the safer pick.
- **Investigation vertical**: choose the lens for a new investigation — **CTI**
  (threat-infrastructure attribution, the default), **OSINT** (identity /
  entity footprint correlation), or **Due Diligence / KYB** (company identity +
  corporate hierarchy from authoritative registries — v1 seeds a `company` and
  resolves it via GLEIF, incl. Level-2 "who owns whom", pulls UK officers / PSC
  from Companies House, US-issuer identity from SEC EDGAR, and French company +
  dirigeants from Recherche d'entreprises, and screens the company and its
  directors against the OFAC / EU / UK sanctions lists; ownership is shown as
  *estimated*, never as authoritative beneficial ownership). OSINT adds people/identity seeds — a free
  no-key **username** sweep across ~49 public platforms, **email**→public
  profile (Gravatar) and GitHub-profile enrichment, a **phone** lookup (offline
  carrier / line-type / country), and **wallet** on-chain activity (BTC free,
  ETH with a key). The selector appears in the new-investigation form; bare
  handles are seeded as usernames under OSINT (including when adding a seed to
  an existing OSINT investigation). OSINT investigations are badged in the list.
- **Shareable investigations**: signed share links with section opt-in
  (graph / report / timeline / evidence / chats), expiry, and import-into-account flow.
- **PDF in / PDF out**: bootstrap an investigation from a vendor write-up
  (server-side IOC extraction + refanging) and export the finished
  investigation as a PDF report or a STIX 2.1 bundle. OSINT investigations can
  also be exported as a Markdown **identity dossier** (accounts, identifiers,
  connections, provenance), and Due-Diligence investigations as a **KYB dossier**
  (sanctions exposure, company identity, corporate hierarchy, officers/PSC).
- **Mobile-friendly**: drawer layout, touch-sized targets, single-finger pan.
- **Light / dark theme**: toggle in the sidebar header (☀ / ☾); the choice is
  persisted per browser and applied before first paint. The graph labels follow it.
- **Custom prompts on top of an existing graph**: ask the agent to dig further
  with the current graph (and a selection) as context.
- **Noise defusing**: built-in CDN ranges, parking nameservers, sinkhole IPs
  and DynDNS TLDs — agent must call `defuse()` before pivoting on infrastructure.
- **Provenance of every node**: the Node tab says in plain text where a node
  came from (the sources named when it was added and since, the date, the
  confidence; a lead is called a hypothesis, with its verdict), lists the edges
  that tie it to the graph with the reason written on those that carry one,
  every neighbour one click away, and shows on demand the cached source answers
  about that exact value. The share viewer and the static demo carry the first
  two.
- **Leads, separated from facts**: the agent can also draw on its own prior
  knowledge and on the open web — useful for naming a campaign, routing a
  company to the right registry, or connecting a handle to a public project,
  none of which the source pool can answer. Because that material is
  unverifiable at the point of production, it never enters the graph as a
  finding: it becomes a **lead** (confidence capped at 0.35, tagged
  `unverified`, dashed on the canvas) and is **excluded from every actionable
  export** — blocklists, detection rules, takedown emails and STIX. A lead
  becomes a real node only once a *primary* source tool corroborates it, and the
  promoted node carries that tool as its provenance. `refuted` and
  `unverifiable` are recorded as normal outcomes, and each investigation reports
  a **corroboration rate** — how much of what the model proposed actually
  survived contact with a source. Reports, dossiers and the PDF list leads under
  their own clearly-labelled heading, never in the body. Enabled by default for
  OSINT and Due Diligence; opt-in for CTI (`BOUNCE_CTX_ENABLED`).

## Architecture

```
React + Cytoscape  ⇄ WebSocket ⇄  FastAPI  ⇄ spawn ⇄  claude -p (headless)
                                      │                       │
                                      │                       ├─ MCP: graph (write nodes/edges/tags)
                                      │                       └─ MCP: cti   (call sources)
                                      └─ SQLite (investigations + graph + cache + events + auth + shares)
```

The agent never returns findings via stdout — it writes them to the graph via
MCP tools. The frontend streams those writes over WebSocket.

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the full breakdown and
[`PURPOSE.md`](./PURPOSE.md) for scope and intent.

## Setup

### With Docker (one command)

```bash
cp .env.example .env   # set ADMIN_PIN and Claude auth; API keys optional (see below)
docker compose up -d --build
```

Open **http://localhost:8001** and sign in with your `ADMIN_PIN`. The image
builds the frontend, installs the backend and the `claude` CLI, and runs them
as a non-root user. Claude auth inside the container comes from `.env`:
`CLAUDE_CODE_OAUTH_TOKEN` (run `claude setup-token` wherever you are logged in
to a Pro/Max plan) or `ANTHROPIC_API_KEY`.

- `.env` is mounted read-only and never copied into the image; without it the
  stack refuses to start. The database, cache and logs live in the
  `bounce-data` volume (`docker compose down -v` deletes them).
- The port is published on `127.0.0.1` only. The session cookie is `Secure`:
  browsers accept it over `http://localhost`, not over plain HTTP on any other
  address. To reach it from elsewhere, put HTTPS in front, as production does
  (see [Deployment](#deployment)).
- `CLAUDE_CODE_VERSION` (build argument, default `stable`) picks the CLI:
  `docker compose build --build-arg CLAUDE_CODE_VERSION=latest`.

### From source

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Unix:     source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env  # fill in your API keys (see below)

cd frontend
npm install
npm run build  # or `npm run dev` in another terminal
cd ..
```

Make sure `claude` (Claude Code CLI) is on your `PATH`, or set `CLAUDE_BIN` in
`.env`. The CLI must already be authenticated.

### API keys (in `.env`)

All free-tier or community keys; everything except VirusTotal is optional but
strongly recommended for full coverage. See `.env.example` for the full list
including the Phase 3 sources (AbuseIPDB, CertSpotter, Netlas, Whoxy, ZoomEye,
CriminalIP) and the Tier 1/2 sources (DNSDumpster, HackerTarget, LeakIX,
Pulsedive, Censys, EmailRep, Project Honey Pot).

```
# Core
VIRUSTOTAL_API_KEY=    # 4 req/min on free tier
URLSCAN_API_KEY=       # free
ONYPHE_API_KEY=        # free community tier
SHODAN_API_KEY=        # Membership; optional. Free endpoints only by default —
                       # metered search is off unless BOUNCE_SHODAN_ALLOW_CREDITS=1
OTX_API_KEY=           # free
ABUSECH_AUTH_KEY=      # free, register at https://auth.abuse.ch/  (URLhaus + MalwareBazaar)

# Phase 3 (added 2026-05-03; all optional, free tiers)
ABUSEIPDB_API_KEY=     # 1000 req/day  https://www.abuseipdb.com
CERTSPOTTER_API_KEY=   #  100 req/day  https://sslmate.com (SSLMate)
NETLAS_API_KEY=        #   50 req/day  https://app.netlas.io
WHOXY_API_KEY=         # 1500 lifetime https://www.whoxy.com (reverse WHOIS)
ZOOMEYE_API_KEY=       #  10k /month   https://www.zoomeye.org
CRIMINALIP_API_KEY=    #  ~50/day      https://www.criminalip.io

# Community knowledge graph (read-only). Demo at https://demo.opencti.io
# exposes a generous 10k/window quota; the token format is `flgrn_octi_tkn_…`.
OPENCTI_URL=https://demo.opencti.io
OPENCTI_API_KEY=

# Tier 1/2 (added 2026-05-21). Required ones error out without a key;
# HackerTarget / LeakIX / EmailRep also work anonymously (key lifts the cap).
DNSDUMPSTER_API_KEY=     #   50 req/day  https://dnsdumpster.com/developer/  (required)
PULSEDIVE_API_KEY=       #  500 req/mo   https://pulsedive.com/api/          (required)
CENSYS_API_KEY=          #  250 req/mo   https://search.censys.io/account/api (required; `id:secret` or `censys_<id>_<secret>`)
PROJECTHONEYPOT_API_KEY= #  free http:BL https://www.projecthoneypot.org/httpbl_configure.php (required, IPv4 only)
HACKERTARGET_API_KEY=    #  ~50/day anon https://hackertarget.com            (optional)
LEAKIX_API_KEY=          #  works anon   https://leakix.net                  (optional)
EMAILREP_API_KEY=        #  10/day anon  https://emailrep.io/key             (optional)

# No-auth sources (no key needed): CIRCL hashlookup + vuln-lookup, AlienVault
# reputation feed, PhishTank, Tor exit-relay list, dnstwist (local binary —
# `pip install dnstwist`, already in requirements.txt).

# Context pool (leads). No key required: `recall_prior_knowledge` needs no
# network at all, and web search falls back to a keyless DuckDuckGo endpoint.
BOUNCE_CTX_ENABLED=      # auto (default: OSINT+DD) | all | 0 | "osint,dd"
BOUNCE_CTX_WEB=          # 0 = prior-knowledge only, no web (no injection surface)
BOUNCE_CTX_BUDGET=       # context calls per investigation (default 12, 0 = unlimited)
BRAVE_SEARCH_API_KEY=    # optional, preferred search backend
SERPER_API_KEY=          # optional, second choice

# Multi-key rotation (optional). Supersedes the single-key form per source.
# VIRUSTOTAL_API_KEYS=k1,k2,k3
# NETLAS_API_KEYS=...

CLAUDE_BIN=claude      # path to claude CLI if not in PATH
```

## Run

```bash
# Production-style: backend serves the built frontend
uvicorn backend.main:app --host 127.0.0.1 --port 8001

# Dev: HMR frontend in another terminal
cd frontend && npm run dev    # http://localhost:5173
```

Open **http://localhost:8001** for the production build, or
**http://localhost:5173** for the Vite dev server (which proxies `/api` and
`/ws` to `:8001`).

### First login

Set `ADMIN_PIN=<6-digit PIN>` in the environment before the first start so the
backend bootstraps an admin user with that PIN. The bootstrap is idempotent:
on subsequent starts it re-promotes the same PIN to admin if you ever lose
admin rights, but it does **not** auto-generate a PIN — the env var is
required. Once logged in as admin, use the admin dashboard to issue PINs to
additional users (with optional model whitelists).

## Defusing

`backend/defuse_lists.py` contains hardcoded CDN ranges, parking nameservers,
DynDNS TLDs and known sinkholes. The agent MUST call `graph.defuse()` before
pivoting on an IP or NS — the system prompt in `backend/agent_runner.py`
enforces this and adds an early-exit when a domain looks parked or sinkholed.

## Adding a CTI source

1. Create `backend/sources/myapi.py` with an `async def` function. Use
   `backend/sources/http_client.py` for the shared HTTPX client and
   `graph_store.cache_get/cache_set` for response caching.
2. Expose it as a `@mcp.tool()` in `backend/mcp_servers/cti_mcp.py`.
3. Whitelist the tool name in `_ALLOWED_TOOLS` inside `backend/agent_runner.py`.
4. If it's signal-rich, mention it in the relevant `SYSTEM_PROMPT_*` so the
   agent knows when to call it.
5. Update `CLAUDE.md` and `ARCHITECTURE.md` source lists in the same commit
   (see "Documentation upkeep" in `CLAUDE.md` — docs must stay in sync with
   the code at every commit).

## Security

How to report a vulnerability privately, and the threat model (what the agent
can touch, what the guards cover and what they do not):
[SECURITY.md](./SECURITY.md).

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](./CONTRIBUTING.md). They
enter the project under Apache-2.0, like the rest of the code; there is no CLA
to sign. A CI merge-gate must pass before any PR is
merged, since `main` deploys straight to production: the backend imports on
production's Python (3.12) and its tests pass on 3.11 and 3.12, the frontend
builds and passes its browser suite (`cd frontend && npm run test:e2e`, no
backend needed, see [`frontend/e2e/README.md`](./frontend/e2e/README.md)), and
the Docker image builds and boots. Actions are pinned to commit
SHAs, and Dependabot proposes the updates once a month.

## Deployment

Every push to `main` auto-deploys to the production VPS via GitHub Actions.
There is no staging environment — see `CLAUDE.md` and `ARCHITECTURE.md` for
the deploy pipeline, required GitHub secrets, and rollback procedure.

## Eval

The figures are summed up under [Results](#results) and published in full in
[`EVAL_RESULTS.md`](./EVAL_RESULTS.md).

`EVAL_PROTOCOL.md` is the active scoring rubric for the agent. Re-run it
against a new commit whenever you touch the agent system prompt, MCP tool set,
defuse lists, or source integrations. Past runs live under `runs/`; after
archiving one, regenerate the digest with `python eval/results_digest.py`
(CI fails if `EVAL_RESULTS.md` is stale).
