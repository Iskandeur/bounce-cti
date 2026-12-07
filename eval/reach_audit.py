#!/usr/bin/env python3
"""Reach audit: was what Bounce-CTI missed inside an answer of one of its sources?

    python eval/reach_audit.py <results.json> CASE=INV_ID [CASE=INV_ID ...]
                               [--db data/bounce.db] [--json]

    # the 2026-10-21 bench (ids from runs/2026-10-21_46dc9b0/scorecard.md)
    python eval/reach_audit.py eval/baseline/2026-10-21/results.json \
        2=b898323343ea 3=fb9a9fa590f0 8=e1e251399fb3 9=099e7d56c7d0 12=da273c8f45f0 \
        --db /opt/bounce-cti/data/bounce.db

The baseline comparison (``eval/baseline.py compare --write``) says which
ground-truth nodes each side missed (``nr_missing``). It does not say why
Bounce-CTI missed them. For every node missing from the Bounce-CTI graph, this
script reads that investigation's event log and answers three questions:

* **web arm**: did the bare model with web access find it (it is not in the
  web side's ``nr_missing``)?
* **in a source response**: does the value appear in the logged result of a
  CTI source call (a ``tool_result`` block whose originating ``tool_use`` is a
  ``mcp__cti__*`` tool)? Results of the agent's own graph tools
  (``mcp__graph__*``), of ``ToolSearch`` and context-compaction summaries are
  NOT source responses: they echo what the agent wrote, and are left out.
  If not, no *logged* source response held it.
* **named by the agent**: does the value appear in what the agent wrote
  (``agent_assistant`` events: text and tool-call arguments)?

It also prints, per case, the number of CTI tool calls, the number of source
responses logged, the source responses too large to be logged (see limits),
and whether the agent's tool list (``system/init`` event) held a
general-purpose web tool (``WebSearch``, ``WebFetch``, ``mcp__ctx__*``). That
last check does not look at what the CTI tools themselves can fetch (a
``mcp__cti__website_extract`` would not be listed).

The database is opened read-only (``mode=ro``). Stdlib only.

Limits, read them before quoting a number:

* It is a **case-insensitive substring search** over the raw JSON payloads. A
  short needle such as ``chaos`` can match for an unrelated reason (another
  family, a hostname, a tag): a "yes" means "read the context", not "the agent
  was told". Ground-truth values are often prefixes (``hash:a6df0b49``), which
  is what the scorer matches on too.
* A value absent from every response was not necessarily out of reach: another
  pivot, or another query to the same source, might have returned it. "no"
  means "not in what the sources answered to the queries this run made".
* **Oversized responses are not in the log.** When a tool result exceeds the
  agent's token limit, the log holds only an "Error: result (N characters ...)
  exceeds maximum allowed tokens. Output has been saved to ..." stub, not the
  content. The script counts those stubs per case (``oversized``) and a "no"
  on such a case means "not in the logged responses", never "the sources did
  not return it". Do not quote a "never returned" number while that count is
  not zero.
* A missed node whose value is the investigation's seed (first ``add_node``
  tagged ``seed``) is echoed by nearly every response: it is flagged
  ``seed_echo`` and kept OUT of the "in a source response" total.
* A response the event log lost cannot match. Runs before the 2026-10-15
  stream fix are cut (``eval/stream_audit.py``): do not audit them with this.
* An investigation with no event in the database is reported as such and makes
  the exit code 3: an empty log is never a row of "no".

Exit codes: 0 audited, 2 usage error, 3 at least one case had no events.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

DEFAULT_DB = "data/bounce.db"
WEB_TOOLS = ("WebSearch", "WebFetch")
WEB_TOOL_PREFIX = "mcp__ctx__"
SOURCE_PREFIX = "mcp__cti__"
_OVERSIZED = re.compile(r"Error: result \(([\d,]+) characters[^)]*\) exceeds maximum allowed tokens")


def open_ro(db_path: str | Path) -> sqlite3.Connection:
    """Open the database read-only. Raises sqlite3.OperationalError if absent."""
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)


def needle(missing: str) -> str:
    """``'domain:moonzonet'`` -> ``'moonzonet'``; lower-cased, marker ``*`` dropped."""
    return missing.partition(":")[2].lower().lstrip("*")


def load_events(conn: sqlite3.Connection, inv_id: str) -> list[tuple[str, str]]:
    return [(k, p or "") for k, p in conn.execute(
        "SELECT kind, payload FROM events WHERE investigation_id=? ORDER BY id", (inv_id,))]


def init_tools(events: list[tuple[str, str]]) -> tuple[set[str], set[str]]:
    """Tools and models announced by the agent's ``system/init`` events."""
    tools: set[str] = set()
    models: set[str] = set()
    for kind, payload in events:
        if kind != "agent_system":
            continue
        try:
            msg = json.loads(payload).get("msg") or {}
        except (ValueError, AttributeError):
            continue
        if not isinstance(msg, dict) or msg.get("subtype") != "init":
            continue
        tools.update(t for t in (msg.get("tools") or []) if isinstance(t, str))
        if msg.get("model"):
            models.add(str(msg["model"]))
    return tools, models


def _blocks(payload: str) -> list[dict]:
    """Content blocks of an ``agent_assistant`` / ``agent_user`` event, [] if unreadable."""
    try:
        msg = json.loads(payload).get("msg") or {}
        content = (msg.get("message") or {}).get("content")
    except (ValueError, AttributeError):
        return []
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def split_events(events: list[tuple[str, str]]) -> dict:
    """Sort what the agent received by the tool that produced it.

    Returns ``calls`` (tool_use id -> tool name), ``source`` (texts of the
    results of ``mcp__cti__*`` calls), ``other_results`` (count of every other
    tool result), ``oversized`` (source results replaced by a size stub) and
    ``seeds`` (values of the ``add_node`` calls tagged ``seed``).
    """
    calls: dict[str, str] = {}
    seeds: list[str] = []
    for kind, payload in events:
        if kind != "agent_assistant":
            continue
        for b in _blocks(payload):
            if b.get("type") != "tool_use" or not b.get("id"):
                continue
            calls[b["id"]] = str(b.get("name") or "")
            inp = b.get("input") if isinstance(b.get("input"), dict) else {}
            if calls[b["id"]].endswith("add_node") and "seed" in (inp.get("tags") or []) and inp.get("value"):
                seeds.append(str(inp["value"]).lower())
    source: list[str] = []
    oversized: list[dict] = []
    other = 0
    for kind, payload in events:
        if kind != "agent_user":
            continue
        for b in _blocks(payload):
            if b.get("type") != "tool_result":
                continue
            tool = calls.get(b.get("tool_use_id"), "")
            if not tool.startswith(SOURCE_PREFIX):
                other += 1
                continue
            text = json.dumps(b.get("content"))
            source.append(text)
            m = _OVERSIZED.search(text)
            if m:
                oversized.append({"tool": tool, "characters": int(m.group(1).replace(",", ""))})
    return {"calls": calls, "source": source, "other_results": other, "oversized": oversized, "seeds": seeds}


def audit_case(events: list[tuple[str, str]], bounce_side: dict, web_side: dict | None) -> dict:
    """Audit one case from its events and its two entries of results.json."""
    parts = split_events(events)
    source_text = "\n".join(parts["source"]).lower()
    agent_text = "\n".join(p for k, p in events if k == "agent_assistant").lower()
    tools, models = init_tools(events)
    web_missing = None if web_side is None else set(web_side.get("nr_missing") or [])
    missed = []
    for miss in bounce_side.get("nr_missing") or []:
        val = needle(miss)
        seed_echo = bool(val) and any(val in s for s in parts["seeds"])
        missed.append({
            "node": miss,
            "web_arm_found": None if web_missing is None else miss not in web_missing,
            # an empty needle would match everything: never count it as found;
            # the seed is echoed by every response: it says nothing either
            "in_source_response": bool(val) and not seed_echo and val in source_text,
            "named_by_agent": bool(val) and not seed_echo and val in agent_text,
            "seed_echo": seed_echo,
        })
    return {
        "name": bounce_side.get("name"),
        "nr_bounce": bounce_side.get("nr"),
        "nr_web": None if web_side is None else web_side.get("nr"),
        "events": len(events),
        "source_responses": len(parts["source"]),
        "other_tool_results": parts["other_results"],
        "oversized": parts["oversized"],
        "models": sorted(models),
        "tools": len(tools),
        "web_tools": sorted(t for t in tools if t in WEB_TOOLS or t.startswith(WEB_TOOL_PREFIX)),
        "cti_calls": sum(1 for n in parts["calls"].values() if n.startswith(SOURCE_PREFIX)),
        "missed": missed,
    }


def audit(results: dict, pairs: dict[str, str], conn: sqlite3.Connection) -> dict:
    """Audit every ``case -> investigation id`` pair. KeyError on an unknown case."""
    sides = results["sides"]
    cases = {}
    for case, inv in pairs.items():
        if case not in sides["bounce"]:
            raise KeyError(f"case {case!r} is not in the bounce side of the results file")
        row = audit_case(load_events(conn, inv), sides["bounce"][case], (sides.get("web") or {}).get(case))
        row["investigation"] = inv
        cases[case] = row
    audited = [c for c in cases.values() if c["events"]]
    flat = [m for c in audited for m in c["missed"]]
    return {
        "cases": cases,
        "no_events": sorted(k for k, c in cases.items() if not c["events"]),
        "totals": {
            "cases_audited": len(audited),
            "missed": len(flat),
            "in_source_response": sum(m["in_source_response"] for m in flat),
            "named_by_agent": sum(m["named_by_agent"] for m in flat),
            "seed_echo": sum(m["seed_echo"] for m in flat),
            "oversized_source_responses": sum(len(c["oversized"]) for c in audited),
            "web_arm_found": sum(1 for m in flat if m["web_arm_found"]),
        },
    }


def _yn(value: bool | None) -> str:
    return "n/a" if value is None else ("yes" if value else "no")


def render_text(report: dict) -> str:
    out = []
    for case, c in report["cases"].items():
        out.append(f"== case {case} ({c['name']}) investigation {c['investigation']}: "
                   f"NR bounce {c['nr_bounce']} / web {c['nr_web']}")
        if not c["events"]:
            out.append("   NO EVENTS for this investigation in the database: not audited")
            continue
        out.append(f"   model {c['models']}; {c['tools']} tools, general web tools: {c['web_tools'] or 'none'}; "
                   f"CTI calls {c['cti_calls']}; {c['source_responses']} source responses logged "
                   f"({c['other_tool_results']} other tool results ignored)")
        for o in c["oversized"]:
            out.append(f"   ! NOT SEARCHED: {o['tool']} returned {o['characters']} characters, too large to be logged")
        for m in c["missed"]:
            if m["seed_echo"]:
                out.append(f"   - {m['node']:34} web arm found: {_yn(m['web_arm_found']):3} | "
                           f"value is the seed of the investigation: not counted")
                continue
            out.append(f"   - {m['node']:34} web arm found: {_yn(m['web_arm_found']):3} | "
                       f"in a source response: {_yn(m['in_source_response']):3} | "
                       f"named by the agent: {_yn(m['named_by_agent'])}")
    t = report["totals"]
    out.append("")
    out.append(f"{t['missed']} ground-truth nodes missed by Bounce-CTI over {t['cases_audited']} cases: "
               f"{t['in_source_response']} appear in a logged source response of the run, "
               f"{t['web_arm_found']} were found by the web arm, {t['named_by_agent']} were named by the agent, "
               f"{t['seed_echo']} are the seed itself (not counted).")
    if t["oversized_source_responses"]:
        out.append(f"WARNING: {t['oversized_source_responses']} source responses were too large to be logged and "
                   f"were NOT searched: a 'no' above means 'not in the logged responses'.")
    if report["no_events"]:
        out.append(f"NOT AUDITED (no events): cases {', '.join(report['no_events'])}")
    return "\n".join(out)


def _pair(text: str) -> tuple[str, str]:
    case, sep, inv = text.partition("=")
    if not sep or not case or not inv:
        raise argparse.ArgumentTypeError(f"expected CASE=INVESTIGATION_ID, got {text!r}")
    return case, inv


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("results", help="results.json written by eval/baseline.py compare --write")
    ap.add_argument("pairs", nargs="+", type=_pair, metavar="CASE=INV_ID")
    ap.add_argument("--db", default=DEFAULT_DB, help=f"SQLite database, opened read-only (default {DEFAULT_DB})")
    ap.add_argument("--json", action="store_true", help="print the report as JSON")
    args = ap.parse_args(argv)
    try:
        results = json.loads(Path(args.results).read_text(encoding="utf-8"))
        if not isinstance(results, dict):
            raise ValueError("the results file is not a JSON object")
    except (OSError, ValueError) as e:
        ap.error(f"cannot read results file {args.results}: {e}")
    try:
        conn = open_ro(args.db)
        try:
            report = audit(results, dict(args.pairs), conn)
        finally:
            conn.close()
    except (sqlite3.Error, KeyError) as e:
        ap.error(str(e))
    print(json.dumps(report, indent=2) if args.json else render_text(report))
    return 3 if report["no_events"] else 0


if __name__ == "__main__":
    sys.exit(main())
