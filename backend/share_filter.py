"""What a share link may show of a report and of a timeline, given its sections.

``graph_store`` calls this for the public view, the clone and the merge, so an
unticked section is left out the same way everywhere. Pure functions, stdlib
only.

Timeline rules:

* Each event is first cut down to what the viewer reads
  (``demo_snapshot.reduce_event``, an allowlist): a field added to an event
  later stays private until someone lists it there.
* Without ``chats``: the messages of an analyst-prompt run are left out, and
  ``prompt_history`` is removed from every tool input.
* Without ``report``: the calls that touch a report node are left out, with the
  text of the same message and the closing text that follows the summary.

These rules work on the structure of the events. They cannot recognise a chat or
a report paraphrased in the free text of another run, nor in the report itself.
"""
from __future__ import annotations

import json
from typing import Any, Optional

from .demo_snapshot import reduce_event

CHAT_KEY = "prompt_history"
CHAT_PHASE = "custom_prompt"
_NODE_TYPE_KEYS = ("type", "src_type", "dst_type")


def is_report_type(value: Any) -> bool:
    return str(value or "").strip().lower() == "report"


def without_chats(value: Any) -> Any:
    """A copy of `value` with every ``prompt_history`` removed, at any depth and
    inside a JSON object passed as a string."""
    if isinstance(value, dict):
        return {k: without_chats(v) for k, v in value.items() if k != CHAT_KEY}
    if isinstance(value, list):
        return [without_chats(v) for v in value]
    if isinstance(value, str) and CHAT_KEY in value:
        try:
            parsed = json.loads(value)
        except ValueError:
            parsed = None
        # Text that names the key but does not parse cannot be cleaned.
        return json.dumps(without_chats(parsed)) if isinstance(parsed, (dict, list)) else ""
    return value


def visible_nodes(nodes: list[dict], sections: list[str]) -> list[dict]:
    """The nodes a share gives, report left out or cleaned per `sections`."""
    out = []
    for n in nodes:
        if is_report_type(n.get("type")):
            if "report" not in sections:
                continue
            if "chats" not in sections:
                n = {**n, "metadata": without_chats(n.get("metadata") or {})}
        out.append(n)
    return out


def _msg(e: dict) -> dict:
    return e["msg"] if isinstance(e.get("msg"), dict) else {}


def _blocks(e: dict) -> list[dict]:
    message = _msg(e).get("message")
    content = message.get("content") if isinstance(message, dict) else None
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def _message_id(e: dict) -> Optional[str]:
    message = _msg(e).get("message")
    return message.get("id") if isinstance(message, dict) else None


def _touches_report(block: dict) -> bool:
    inp = block.get("input")
    return (block.get("type") == "tool_use" and isinstance(inp, dict)
            and any(is_report_type(inp.get(k)) for k in _NODE_TYPE_KEYS))


def _writes_summary(block: dict) -> bool:
    return (_touches_report(block)
            and str(block["input"].get("value") or "").strip().lower() == "investigation_summary")


def _without_chat_runs(events: list[dict]) -> list[dict]:
    """Drop the assistant messages of the analyst-prompt runs.

    A run is one CLI session. A session first seen while such a run is open
    belongs to it, including a message logged just after a stop. A run ends on
    its own `agent_exit`, or on any final status (a halted run logs no exit);
    after such a halt, an unknown session still counts as the chat's until
    another run starts."""
    out, open_runs, halted = [], 0, False
    owner: dict[str, bool] = {}  # session id → is it a chat session
    for e in events:
        kind = e.get("kind")
        if kind == "agent_starting":
            halted = False
        if kind == "agent_starting" and _msg(e).get("phase") == CHAT_PHASE:
            open_runs += 1
        elif kind == "agent_exit" and _msg(e).get("phase") == CHAT_PHASE:
            open_runs = max(0, open_runs - 1)
        elif kind == "status_change" and (e.get("status") or _msg(e).get("status")) != "running":
            halted = halted or open_runs > 0
            open_runs = 0
        elif kind == "agent_assistant":
            session = _msg(e).get("session_id")
            in_run = open_runs > 0 or halted
            in_chat = owner.setdefault(session, in_run) if session else in_run
            if in_chat:
                continue
        out.append(e)
    return out


def _without_report(events: list[dict], report_ids: set[str]) -> list[dict]:
    # The CLI logs one event per block: the text and the call of one message
    # share its id, and the text comes first.
    report_messages = {_message_id(e) for e in events
                       if any(_touches_report(b) for b in _blocks(e))} - {None}
    out = []
    closed: set = set()  # sessions that already wrote the summary
    for e in events:
        kind = e.get("kind")
        if kind == "agent_starting":
            closed.discard(None)
        elif kind == "node_tagged" and e.get("node_id") in report_ids:
            continue
        elif kind == "agent_assistant":
            blocks = _blocks(e)
            session = _msg(e).get("session_id")
            silent = (session in closed or _message_id(e) in report_messages
                      or any(_touches_report(b) for b in blocks))
            if any(_writes_summary(b) for b in blocks):
                closed.add(session)
            kept = [b for b in blocks
                    if not _touches_report(b) and not (silent and b.get("type") == "text")]
            e = {**e, "msg": {"message": {"content": kept}}}
        out.append(e)
    return out


def visible_events(events: list[dict], sections: list[str], report_ids: set[str]) -> list[dict]:
    """The timeline of a share link. `events` in log order, `report_ids` the ids
    of the investigation's report nodes."""
    if "chats" not in sections:
        events = _without_chat_runs(events)
    if "report" not in sections:
        events = _without_report(events, report_ids)
    out = []
    for e in events:
        reduced = reduce_event(e)
        if reduced is None:
            continue
        if "chats" not in sections:
            reduced = without_chats(reduced)
        if "_id" in e:
            reduced["_id"] = e["_id"]
        out.append(reduced)
    return out
