"""Checked citations: a node is a fact only if the source it cites said so.

``add_node`` / ``add_edge`` take a ``source`` the model writes itself. Before
this module, any name was accepted: an indicator invented under
``source="virustotal"`` entered the graph as a fact and reached the blocklist.
The server now checks two things against THIS investigation's event log:

  (a) a tool of the cited source was called in this investigation, and
  (b) the value appears in a response of that tool, as recorded in the log
      (agent_user tool_result blocks), after normalisation: case, defang,
      IDN (punycode and unicode), ``host:port`` → host, URL → host, and the
      dashed form abuse.ch uses in tags (``evil-com``), and the underscored
      form of an IP in a sample's file name (``x_198_51_100_7_443.exe``).

A node that fails is kept, as a lead: tagged ``unverified`` (so
``context_pool.is_actionable`` keeps it out of every export, and the dossiers
and the PDF show it under the leads heading), confidence capped at
``LEAD_CONFIDENCE_CAP``, ``metadata.citation`` saying why. A tag the agent
wrote is not a source: ``tag_promotion`` never verifies.

Only the server may record an origin that is not a source answer. The seeds
of the investigation are ``status: declared``; what the user adds and what an
import brings is written by the server itself (``graph_store.add_node``, no
``citation`` key) and never goes through this check. A ``source`` the agent
writes as "user", "import", "seed"... is no citation: the node is a lead.

Three more ways the agent could make its own value look sourced are closed:

  * an echo: a lookup answers with the query it was given ("not found:
    evil.example"). The value must appear, somewhere in the log, in an answer
    to a call whose input did not hold it (or be a seed, or a node the server
    wrote); the echo alone never verifies.
  * a truncated source name ("c", "web"): a cited name designates a tool only
    whole, or as the prefix before an ``_`` (``virustotal`` → ``virustotal_domain``).
  * an attribution taken from an answer about something else: the answer that
    names the actor must also hold, in its call or its text, the node attributed.
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from . import graph_store as gs
from .refang import refang

VERIFIED = "verified"
UNVERIFIED = "unverified"
DECLARED = "declared"
NOT_CHECKED = "not_checked"

# Provenance that is not a source answer: user input and imports.
DECLARED_SOURCES = frozenset({
    "user", "analyst", "import", "pdf_import", "sample_import", "seed",
})
# Nodes that are not observations (the agent's own report nodes; leads have
# their own tier in context_pool).
NOT_CHECKED_TYPES = frozenset({"report", "lead"})
# Sources whose name never designates a source tool.
NEVER_A_SOURCE = frozenset({
    "agent", "tag_promotion", "edge_autostub", "inference", "llm", "model",
    "manual", "", "unknown",
})
# Free-text names the agent uses → tool-name prefixes (mcp__<pool>__<op>).
_ALIASES = {
    "vt": ("virustotal",), "virus_total": ("virustotal",),
    "mb": ("malwarebazaar",), "bazaar": ("malwarebazaar",),
    "abusech": ("malwarebazaar", "urlhaus", "threatfox"),
    "abuse_ch": ("malwarebazaar", "urlhaus", "threatfox"),
    "crt_sh": ("crtsh",), "crt": ("crtsh",),
    "shodan": ("shodan", "internetdb"), "internetdb": ("internetdb",),
    "whois": ("whois", "rdap"), "dns": ("dns",), "passive_dns": ("dns", "virustotal"),
    "alienvault": ("otx", "alienvault"), "censys": ("censys",),
    "proofpoint_et": ("virustotal",), "snort": ("virustotal",),
}
ATTRIBUTION_RELATIONS = frozenset({
    "attributed_to", "operated_by", "uses_kit", "related_actor",
})
# Source prefix of an edge whose citation failed; with tag_promotion, the
# edges no export may state as a fact.
UNVERIFIED_EDGE_PREFIX = "unverified:"


def is_lead_edge(edge: dict) -> bool:
    src = str(edge.get("source") or "")
    return src == "tag_promotion" or src.startswith(UNVERIFIED_EDGE_PREFIX)


_POOLS = ("mcp__cti__", "mcp__dd__", "mcp__osint__", "mcp__ctx__")
_RESULT_WAIT_S = 2.0


def _norm_source(s: str) -> str:
    s = (s or "").strip().lower()
    for p in _POOLS:
        if s.startswith(p):
            s = s[len(p):]
    return s.replace(".", "_").replace("-", "_").replace(" ", "_")


def cited_sources(source: str) -> list[str]:
    """The source names in ``source`` ("rdap,dns" → ["rdap", "dns"])."""
    out = []
    for part in (source or "").replace("+", ",").replace("/", ",").split(","):
        n = _norm_source(part)
        if n and n not in out:
            out.append(n)
    return out


def _prefixes(name: str) -> tuple[str, ...]:
    return _ALIASES.get(name, (name,))


def _designates(name: str, op: str) -> bool:
    """Whether the cited ``name`` designates the tool ``op`` (whole names only)."""
    return any(op == p or op.startswith(p + "_") for p in _prefixes(name))


def _entry(e) -> tuple[str, str]:
    """``(haystack of the call's input, haystack of its answer)``; a bare
    string is an answer whose input is unknown."""
    if isinstance(e, dict):
        return _haystack(e.get("input") or ""), _haystack(e.get("text") or "")
    return "", _haystack(e)


def needles(type_: str, value: str) -> list[str]:
    """The forms under which ``value`` may appear in a source's answer."""
    v = refang(str(value or "")).strip().lower()
    out = {v}
    host = ""
    if type_ == "url" or "://" in v:
        try:
            host = (urlsplit(v if "://" in v else "http://" + v).hostname or "")
        except ValueError:
            host = ""
    elif type_ in ("domain", "ip") and v.count(":") == 1:
        host = v.split(":", 1)[0]          # host:port (not an IPv6 address)
    if host:
        out.add(host)
    for h in list(out):
        if type_ in ("domain", "url") or h == host:
            try:
                out.add(h.encode("idna").decode("ascii"))
            except UnicodeError:
                pass
            try:
                out.add(h.encode("ascii").decode("idna"))
            except UnicodeError:
                pass
    if type_ in ("domain", "ip") or host:
        for h in list(out):
            if "://" not in h and "/" not in h:
                out.add(h.replace(".", "-"))   # abuse.ch tag form
                if h.count(".") == 3 and h.replace(".", "").isdigit():
                    out.add(h.replace(".", "_"))   # an IP in a sample's file name
    if type_ == "asn":
        digits = v[2:] if v.startswith("as") else v
        if digits.isdigit():
            out |= {f"as{digits}", f"as {digits}", f'"asn": {digits}', f'"asn":{digits}',
                    f'"asn": "{digits}"', f'"as": {digits}'}
    if type_ == "country" and len(v) == 2:
        out.add(f'"{v}"')                    # a code is matched as a JSON token only
    return [n for n in out if len(n) >= 3]


_IP_FORM = re.compile(r"\d+([._-])\d+\1\d+\1\d+")


def _holds(text: str, form: str) -> bool:
    """Whether ``text`` holds ``form``; an IP must not be part of a longer
    number ("1.2.3.4" is not in "11.2.3.45")."""
    if form not in text:
        return False
    if not _IP_FORM.fullmatch(form):
        return True
    return re.search(r"(?<!\d)" + re.escape(form) + r"(?!\d)", text) is not None


def _haystack(text: str) -> str:
    return refang(text.replace("\\/", "/")).lower()


def _tool_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            b.get("text", "") if isinstance(b, dict) else str(b) for b in content)
    return json.dumps(content) if content is not None else ""


def recorded_calls(inv_id: str) -> tuple[dict[str, list[str]], set[str]]:
    """``({op: [response text, …]}, {op with a call still waiting for its result})``
    for the source tools called in this investigation."""
    with gs.conn() as c:
        rows = c.execute(
            "SELECT kind, payload FROM events WHERE investigation_id=?"
            " AND kind IN ('agent_assistant','agent_user') ORDER BY id",
            (inv_id,),
        ).fetchall()
    op_by_id: dict[str, str] = {}
    results: dict[str, list[str]] = {}
    for kind, payload in rows:
        try:
            msg = json.loads(payload).get("msg") or {}
        except (json.JSONDecodeError, TypeError, AttributeError):
            continue
        for b in (msg.get("message") or {}).get("content") or []:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "tool_use":
                name = b.get("name", "")
                for p in _POOLS[:3]:
                    if name.startswith(p):
                        op_by_id[b.get("id", "")] = (
                            name[len(p):], json.dumps(b.get("input"), ensure_ascii=False))
            elif b.get("type") == "tool_result":
                op, args = op_by_id.pop(b.get("tool_use_id", ""), (None, ""))
                if op and not b.get("is_error"):
                    results.setdefault(op, []).append(
                        {"input": args, "text": _tool_text(b.get("content"))})
    return results, {op for op, _ in op_by_id.values()}


def _seed_values(inv_id: str) -> set[str]:
    """What the analyst submitted (investigations.seed_value + seeds)."""
    with gs.conn() as c:
        row = c.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
    if not row:
        return set()
    keys = row.keys()
    out = {str(row["seed_value"] or "").strip().lower()} if "seed_value" in keys else set()
    if "seeds" in keys and row["seeds"]:
        try:
            out |= {str(s.get("value", "")).strip().lower() for s in json.loads(row["seeds"])}
        except (json.JSONDecodeError, TypeError, AttributeError):
            pass
    return out - {""}


def _server_values(inv_id: str) -> set[str]:
    """Values of the nodes the server wrote itself (imports, user additions,
    enrichments): no ``citation`` key, not a lead, not a report, not
    ``unverified``. Every node the agent writes carries a ``citation``."""
    with gs.conn() as c:
        rows = c.execute(
            "SELECT type, value, metadata, tags FROM nodes WHERE investigation_id=?",
            (inv_id,)).fetchall()
    out = set()
    for type_, value, md, tags in rows:
        if type_ in NOT_CHECKED_TYPES:
            continue
        try:
            md = json.loads(md or "{}")
            tags = json.loads(tags or "[]")
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(md, dict) and "citation" not in md and "unverified" not in (tags or []):
            out.add(str(value or "").strip().lower())
    return out - {""}


def check_against(results: dict[str, list], type_: str, value: str,
                  source: str, known: bool = False, about: str = "",
                  about_type: str = "") -> dict:
    """Pure core of :func:`check` (no DB): ``results`` as returned by
    :func:`recorded_calls` (an entry is ``{"input", "text"}`` or a bare answer
    text). ``known``: the value is a seed or a node the server wrote.
    ``about``: for an attribution, the node attributed, which the same call
    must hold (in its input or its answer)."""
    cited = cited_sources(source)
    declared = [s for s in cited if s in DECLARED_SOURCES]
    real = [s for s in cited if s not in NEVER_A_SOURCE and s not in DECLARED_SOURCES]
    if not real:
        return {"status": UNVERIFIED, "cited": cited,
                "reason": ("user / import / seed provenance is recorded by the server, "
                           "the agent cannot cite it") if declared
                else "no source tool cited"}
    forms = needles(type_, value)
    about_forms = needles(about_type, about) if about else []
    # The value exists outside the agent's own queries: a seed, a node the
    # server wrote, or an answer to a call whose input did not hold it.
    attested = known or any(
        any(_holds(text, n) and not _holds(args, n) for n in forms)
        for entries in results.values() for args, text in map(_entry, entries))
    called, verified_by = [], []
    for s in real:
        ops = [op for op in results if _designates(s, op)]
        if ops:
            called.append(s)
        for op in ops:
            if any(any(_holds(text, n) for n in forms)
                   and (not about_forms or any(_holds(text, n) or _holds(args, n) for n in about_forms))
                   for args, text in map(_entry, results[op])):
                verified_by.append(op)
                break
    if verified_by and attested:
        return {"status": VERIFIED, "cited": cited, "verified_by": verified_by}
    if verified_by:
        return {"status": UNVERIFIED, "cited": cited,
                "reason": "the value is only in answers that echo the agent's own query"}
    if not called:
        return {"status": UNVERIFIED, "cited": cited,
                "reason": "the cited source was not queried in this investigation"}
    if about_forms:
        return {"status": UNVERIFIED, "cited": cited,
                "reason": "no recorded answer of the cited source holds both ends"}
    return {"status": UNVERIFIED, "cited": cited,
            "reason": "the value is not in the recorded answer of the cited source"}


def check(inv_id: str, type_: str, value: str, source: str,
          tags: list[str] | None = None, about: str = "",
          about_type: str = "") -> dict:
    """Citation status of a node (or, with ``about``, of an attribution edge
    ``about`` → ``value``) the agent writes (see module docstring)."""
    if type_ in NOT_CHECKED_TYPES:
        return {"status": NOT_CHECKED}
    cited = cited_sources(source)
    seeds = _seed_values(inv_id)
    if str(value or "").strip().lower() in seeds and not about:
        return {"status": DECLARED, "cited": cited, "reason": "seed"}
    known = bool(set(needles(type_, value)) & (seeds | _server_values(inv_id)))
    deadline = time.monotonic() + _RESULT_WAIT_S
    while True:
        results, pending = recorded_calls(inv_id)
        out = check_against(results, type_, value, source, known=known,
                            about=about, about_type=about_type)
        # The agent may write a node a moment before the runner has logged the
        # answer it read it from: wait briefly for a call of the cited source.
        waiting = any(_designates(s, op) for op in pending for s in cited)
        if out["status"] == VERIFIED or not waiting or time.monotonic() > deadline:
            return out
        time.sleep(0.25)
