# Security

## Reporting a vulnerability

Please do **not** open a public issue for security vulnerabilities. Use GitHub's
private vulnerability reporting (the repository's Security tab, "Report a
vulnerability"), or open an issue asking for a private channel without giving
details.

There is no bug bounty and no guaranteed response time: this is a research
project. Fixes land on the default branch; there are no maintained release
branches.

## Threat model: an agent that reads hostile data

Bounce-CTI hands an LLM agent the answers of several dozen CTI sources: WHOIS
and RDAP records, certificate fields, passive-DNS rows, page titles, pulse and
report names. Much of that text is written, directly or indirectly, by the
people being investigated. The first question for a tool like this is therefore
prompt injection through data: what can a registrant, a page author or a feed
contributor make the agent do?

This section lists what the code enforces today, each point with the file that
enforces it and the test that guards it. The next section lists what it does
not enforce. Every path and identifier quoted in backticks in this document is
checked against the tree by `backend/tests/test_security_doc.py`, so this page
cannot silently drift from the code.

### What the agent can touch

The investigation agent is a headless `claude` process spawned by
`backend/agent_runner.py`. It gets an explicit `--allowedTools` whitelist made
of MCP tools only, a `--disallowedTools` list (`_DISALLOWED_TOOLS`) that removes
the native `Bash`, `Edit`, `Write`, `Read`, `Glob`, `Grep`, `WebSearch`,
`WebFetch` and `Task` tools, and `--strict-mcp-config`, so MCP servers
configured elsewhere on the machine are not loaded. The agent has no shell, no
file access and no native web access. Guard:
`test_whitelist_and_prompt_follow_the_investigation` in
`backend/tests/test_context_pool_per_investigation.py`.

The only way the agent changes the investigation graph is through the tools of
`backend/mcp_servers/graph_mcp.py` (`add_node`, `add_edge`, `tag_node`,
`defuse`, `corroborate_lead`). That server is bound to one investigation, and
its `cross_investigation_lookup` tool only reads investigations of the same
owner.

### Sources only read

Every request under `backend/sources/` is either a GET or a POST to an endpoint
listed as a lookup in `backend/tests/test_sources_read_only.py`
(`READ_ONLY_POSTS`, `SUBMISSION_MARKERS`). There is no code path that submits a
URL for scanning, uploads a sample, reports an IP or writes to a feed. Injected
text cannot turn the agent into a publisher on those services. Guard:
`test_sources_and_the_judge_only_read`.

### Model memory and open-web text are a separate tier

Anything that comes from the model's own memory or from the open web enters the
graph as a `lead`, never as a typed indicator. `backend/mcp_servers/graph_mcp.py`
(`_add_node_impl`) forces the type, the `unverified` tag and a confidence
ceiling (`LEAD_CONFIDENCE_CAP` in `backend/context_pool.py`) whenever the
declared source matches `is_lead_source`. This is done in the tool, not by a
prompt rule.

Leads and unverified nodes are kept out of everything a third party would act
on. `is_actionable` in `backend/context_pool.py` has no analyst override, and it
gates the blocklists, the detection rules and the takedown drafts in
`backend/action_exports.py` (`_tier_actionable`). `backend/stix_export.py` skips
them (`_SKIP_TYPES`) and discloses what it withheld in
`x_bounce_unverified_leads_excluded`. Guards, in
`backend/tests/test_lead_exclusion.py`:
`test_every_blocklist_format_excludes_unverified`,
`test_takedown_never_targets_an_unverified_lead`,
`test_stix_bundle_excludes_leads_and_unverified_nodes`.

### Open-web access is off by default in CTI

The tools that read the open web (the "context pool") are mounted by default
for the OSINT and due-diligence verticals only; in the CTI vertical they are
off unless an admin opts one investigation in, and `BOUNCE_CTX_ENABLED` set to
`0` turns them off everywhere (`context_pool_enabled` in
`backend/context_pool.py`). Guard:
`test_default_is_on_for_osint_and_dd_off_for_cti` in
`backend/tests/test_context_pool.py`.

When the pool is mounted, fetching goes through `backend/sources/web_context.py`
and not through the native web tools: `check_fetch_url` and
`check_fetch_host_address` (`backend/context_pool.py`) refuse non-HTTP schemes,
loopback, private, link-local and metadata addresses, on the URL, on every
address the host resolves to, and again after a redirect; the body is cut at
`MAX_FETCH_BYTES`; the text is returned labelled as
`UNTRUSTED THIRD-PARTY CONTENT`. Calls are counted against `BOUNCE_CTX_BUDGET`.
Guard: `test_unsafe_fetch_urls_are_refused` in
`backend/tests/test_context_pool.py`.

### Secrets

API keys passed as query parameters are stripped from cache keys
(`cache_params` and `_SECRET_PARAMS` in `backend/sources/http_client.py`), so a
copy of the database does not carry them, and keys written by older versions
are purged at startup (`purge_secret_cache_keys` in `backend/graph_store.py`).
Guards: `backend/tests/test_http_client_cache_key.py`,
`backend/tests/test_purge_secret_cache_keys.py`.

### Packaging

The container image runs as an unprivileged user (`USER bounce` in
`Dockerfile`), and `docker-compose.yml` publishes the port on the host loopback
only (`127.0.0.1:8001:8001`) and mounts the environment file with
`read_only: true`. Guards, in `backend/tests/test_docker_packaging.py`:
`test_runtime_runs_the_app_as_a_non_root_user`,
`test_compose_publishes_on_loopback_only`,
`test_no_secret_is_baked_into_the_image`.

### Access to the web interface

Users log in with a PIN generated by the server; only its HMAC is stored
(`pin_hmac` in `backend/auth.py`). Failed attempts are limited per client
address (`is_rate_limited`, `RL_MAX` attempts per `RL_WINDOW_S`), and
`rotate_pin` invalidates the user's sessions. The session cookie is set in
`backend/main.py` with `httponly=True`, `secure=True` and `samesite="lax"`, and
every investigation route checks ownership (`_require_owner`).

## What this does not protect against

- **Injection through the CTI sources themselves.** The "untrusted content"
  label and the lead tier apply to the open-web tools. The answers of the CTI
  source tools (`backend/mcp_servers/cti_mcp.py`) reach the model as plain tool
  results, with no marking and no sanitising, although a WHOIS field, a
  certificate subject or a page title is attacker-written. A successful
  injection there can steer the agent inside its tool set: add or tag nodes
  with a normal confidence, defuse real ones, waste the query budget, or bend
  the written report.
- **The lead tier trusts the declared source.** `_add_node_impl` in
  `backend/mcp_servers/graph_mcp.py` applies the ceiling when the `source`
  argument, which the agent supplies, says memory or web. A steered agent that
  labels a node with another source gets an ordinary node, and ordinary nodes
  are exported.
- **Exports are not reviewed by the tool.** A blocklist, a STIX bundle or a
  takedown draft contains what the graph contains. Read them before they reach
  a firewall, a TIP or a third party's mailbox. Nothing is sent automatically.
- **No operating-system sandbox around the agent.** The agent runs with
  `--permission-mode` set to `bypassPermissions` (`backend/agent_runner.py`);
  its containment is the tool lists above, enforced by the `claude` CLI. The
  source API keys are present in the environment of that process and of the
  MCP servers it starts (`_build_env`).
- **Lookups disclose what you investigate.** Sources are read-only, but each
  lookup tells a third-party service which indicator you are interested in,
  and the agent chooses the lookups. Tool results are also sent to the model
  provider.
- **The login is a short PIN.** `PIN_LENGTH` is 6 digits and there is no
  username or second factor (`backend/auth.py`). The attempt counter lives in
  memory, so it resets on restart, and the client address is taken from the
  `x-forwarded-for` header when present (`_client_ip` in `backend/main.py`):
  without a reverse proxy that overwrites that header, the limit can be
  bypassed. The application does not terminate TLS. It is meant to be used on
  loopback or behind a TLS reverse proxy, not exposed directly.
- **No encryption at rest.** The SQLite database, the cache of source answers
  and the per-investigation logs are plain files in the data directory.
- **The evaluation baseline is a different agent.** `eval/baseline.py` runs a
  bare agent with the native `WebSearch` and `WebFetch` tools on purpose, as a
  comparison arm. None of the above applies to it.
