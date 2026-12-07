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
* **in a source response**: does the value appear in a tool result the agent
  received during the run (``agent_user`` events)? If not, no source the agent
  queried handed it over: the miss is one of reach, not of reading.
* **named by the agent**: does the value appear in what the agent wrote
  (``agent_assistant`` events: text and tool-call arguments)?

It also prints, per case, the number of CTI tool calls and whether the agent's
tool list (``system/init`` event) held any web tool.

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
_CTI_CALL = re.compile(r'"name":\s*"mcp__cti__')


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


def audit_case(events: list[tuple[str, str]], bounce_side: dict, web_side: dict | None) -> dict:
    """Audit one case from its events and its two entries of results.json."""
    source_text = "\n".join(p for k, p in events if k == "agent_user").lower()
    agent_text = "\n".join(p for k, p in events if k == "agent_assistant").lower()
    tools, models = init_tools(events)
    web_missing = None if web_side is None else set(web_side.get("nr_missing") or [])
    missed = []
    for miss in bounce_side.get("nr_missing") or []:
        val = needle(miss)
        missed.append({
            "node": miss,
            "web_arm_found": None if web_missing is None else miss not in web_missing,
            # an empty needle would match everything: never count it as found
            "in_source_response": bool(val) and val in source_text,
            "named_by_agent": bool(val) and val in agent_text,
        })
    return {
        "name": bounce_side.get("name"),
        "nr_bounce": bounce_side.get("nr"),
        "nr_web": None if web_side is None else web_side.get("nr"),
        "events": len(events),
        "source_responses": sum(1 for k, _ in events if k == "agent_user"),
        "models": sorted(models),
        "tools": len(tools),
        "web_tools": sorted(t for t in tools if t in WEB_TOOLS or t.startswith(WEB_TOOL_PREFIX)),
        "cti_calls": sum(len(_CTI_CALL.findall(p)) for k, p in events if k == "agent_assistant"),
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
        out.append(f"   model {c['models']}; {c['tools']} tools, web tools: {c['web_tools'] or 'none'}; "
                   f"CTI calls {c['cti_calls']}; {c['source_responses']} source responses logged")
        for m in c["missed"]:
            out.append(f"   - {m['node']:34} web arm found: {_yn(m['web_arm_found']):3} | "
                       f"in a source response: {_yn(m['in_source_response']):3} | "
                       f"named by the agent: {_yn(m['named_by_agent'])}")
    t = report["totals"]
    out.append("")
    out.append(f"{t['missed']} ground-truth nodes missed by Bounce-CTI over {t['cases_audited']} cases: "
               f"{t['in_source_response']} appear in a source response of the run, "
               f"{t['web_arm_found']} were found by the web arm, {t['named_by_agent']} were named by the agent.")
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
    results = json.loads(Path(args.results).read_text(encoding="utf-8"))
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
