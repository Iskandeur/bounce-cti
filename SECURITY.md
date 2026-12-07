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
enforces it and, where one exists, a test. The next section lists what it does
not enforce. `backend/tests/test_security_doc.py` checks that the paths and
identifiers quoted in backticks here still exist in the files cited next to
them, so a rename or a removal is caught. It does not check that the sentences
around them are true: that part is reviewed by hand and can go stale.

### What the agent can touch

The investigation agent is a headless `claude` process spawned by
`backend/agent_runner.py`. It is started with `--strict-mcp-config`, so the only
MCP servers it sees are the ones this project writes into its configuration,
not those configured elsewhere on the machine. Its native tools are restricted
by a deny list: `--disallowedTools` (`_DISALLOWED_TOOLS`) removes `Bash`,
`Edit`, `Write`, `MultiEdit`, `Read`, `Glob`, `Grep`, `NotebookEdit`,
`WebSearch`, `WebFetch`, `Task` and `TodoWrite`.

That is a deny list, not an allow list. The `--allowedTools` value names the
MCP tools of the investigation, but it is a permission list, and the agent runs
with `--permission-mode` set to `bypassPermissions`: it removes nothing. Any
native tool that the installed CLI ships and that the deny list does not name
stays available to the agent (see the limits below). No test asserts that the
agent is left without native tools. The assertions that exist are narrower:
`test_whitelist_and_prompt_follow_the_investigation` in
`backend/tests/test_context_pool_per_investigation.py` checks that `WebSearch`
stays denied when the open-web tools are mounted, and
`backend/tests/test_security_doc.py` checks that the tools listed above are
entries of the deny list.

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
off by default. Two switches turn them on in CTI: an admin opting one
investigation in, or the operator setting `BOUNCE_CTX_ENABLED` to a true value,
to `all` or to a list that contains `cti`, which mounts them for every CTI
investigation. Set to `0`, the same variable turns them off everywhere and wins
over the per-investigation opt-in (`context_pool_enabled` in
`backend/context_pool.py`). Guard for the default:
`test_default_is_on_for_osint_and_dd_off_for_cti` in
`backend/tests/test_context_pool.py`.

When the pool is mounted, fetching goes through `backend/sources/web_context.py`
and not through the native web tools: `check_fetch_url` and
`check_fetch_host_address` (`backend/context_pool.py`) refuse non-HTTP schemes,
loopback, private, link-local and metadata addresses, on the URL as written
and on every address its host resolves to before the request is sent; the body
is cut at `MAX_FETCH_BYTES`; the text is returned labelled as
`UNTRUSTED THIRD-PARTY CONTENT`. Calls are counted against `BOUNCE_CTX_BUDGET`.
Redirects are followed (`max_redirects=3`) and only partly covered; see the
limits below. Guard for the first request:
`test_unsafe_fetch_urls_are_refused` in `backend/tests/test_context_pool.py`.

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

Users log in with a PIN. The PINs of ordinary users are generated by the
server (`_gen_pin` in `backend/auth.py`); the admin PIN is chosen by the
operator and read from the `ADMIN_PIN` environment variable at startup
(`bootstrap_admin`). The database stores the HMAC of each PIN (`pin_hmac`), not
the PIN. Failed attempts are limited per client address (`is_rate_limited`,
`RL_MAX` attempts per `RL_WINDOW_S`), and `rotate_pin` invalidates the user's
sessions. The session cookie is set in `backend/main.py` with `httponly=True`,
`secure=True` and `samesite="lax"`.

The routes under `/api/investigations/{inv_id}` in `backend/main.py` check that
the caller owns the investigation (`_require_owner`). Two things are readable
without being the owner, both by design: a share link (`get_public_share`,
which requires no session at all) and admin impersonation
(`admin_impersonate`). Both are described in the limits below.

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
- **The agent's native tools are denied by name, not allowed by name.** The
  agent runs with `--permission-mode` set to `bypassPermissions`
  (`backend/agent_runner.py`), so the only thing that removes a native tool is
  `_DISALLOWED_TOOLS`. That list was written against one version of the
  `claude` CLI. A CLI that ships other native tools (scheduling, skills,
  messaging, launching other agents or workflows) leaves them available, and a
  review of this document found such tools still listed with these exact flags
  on a development host. That observation was not repeated inside the project's
  container image, and what those tools can reach from there has not been
  assessed. Until the runner restricts the built-in tool set itself (the CLI
  has an option for that), do not read the deny list as "no shell, no file
  access".
- **No operating-system sandbox around the agent.** Nothing but the `claude`
  CLI and the container boundary stands between the agent process and the
  machine. The source API keys are present in the environment of that process
  and of the MCP servers it starts (`_build_env` in `backend/agent_runner.py`).
- **Redirects weaken the fetch guard.** In `backend/sources/web_context.py` the
  HTTP client follows redirects by itself (`follow_redirects=True`), so the
  request to a redirect target has already been sent when the code looks at it.
  The check that then runs is `check_fetch_url` on the final URL only
  (`backend/context_pool.py`): it looks at the scheme, a list of internal host
  names and literal IP addresses, and does not resolve the name. A public page
  that redirects to a host name resolving to a private or metadata address is
  fetched and its body returned. A redirect to a literal internal address is
  refused, but after the request went out. Intermediate hops are never
  checked. The addresses checked before the first request (`_resolve_all`) are
  resolved separately from the ones the client connects to, so DNS rebinding
  is not covered either. If the open-web tools are mounted, run the backend
  where it cannot reach anything you would not expose to a stranger.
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
  loopback or behind a TLS reverse proxy, not exposed directly. The admin PIN
  is chosen by a person and sits in clear in the environment file.
- **A share link is a bearer token.** `/api/share/{token}` in
  `backend/main.py` (`get_public_share`) needs no PIN and no session: whoever
  holds the URL reads the graph of that investigation and the sections the
  owner included. The default sections (`SHARE_DEFAULTS` in
  `backend/graph_store.py`) include the report, the agent timeline and the
  evidence. The token is random (`_new_share_token`), expiry is optional, and
  a link stays valid until it expires or is revoked (`revoke_share`). The
  token travels in a URL, so it ends up in browser history, proxy logs and
  chat messages.
- **The admin can act as any user.** `admin_impersonate` in `backend/main.py`
  gives the admin a session of the target user, and with it every
  investigation of that user. Whoever knows the admin PIN has all the data.
- **No encryption at rest, and the PIN key sits next to the database.** The
  SQLite database, the cache of source answers and the per-investigation logs
  are plain files in the data directory. So is the key of the PIN HMAC
  (`SECRET_PATH` in `backend/auth.py`). Someone who copies that directory has
  the key and the HMACs, and a 6-digit PIN space is at most a million tries:
  storing the HMAC protects the PINs against a leak of the database alone, not
  against a leak of the data directory.
- **The evaluation baseline is a different agent.** `eval/baseline.py` runs a
  bare agent with the native `WebSearch` and `WebFetch` tools on purpose, as a
  comparison arm. None of the above applies to it.
