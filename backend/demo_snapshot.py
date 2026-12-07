"""Demo snapshots: one investigation frozen for a public, static page (roadmap J3).

A snapshot is what a share link with the ``graph``, ``report`` and ``timeline``
sections shows (``graph_store.share_view``), minus what a public page has no
use for: the agent's session and request ids, token usage, the MCP config path
and working directory, and everything but the text and tool calls of an
assistant message. Report chats (``prompt_history``) never go in.

The static viewer (``frontend/demo/``, ``npm run build:demo``) reads these
files with ``SharedView``; ``eval/demo/`` holds the committed ones.

Two ways to make one, same rules:

* ``GET /api/investigations/{id}/demo_snapshot`` (owner only), checked against
  the server's own secrets;
* ``python eval/demo_export.py <inv_id> <name> --db … --dotenv …``, from a
  database file, checked against the ``.env`` of the instance that ran it.

A snapshot that contains a secret value, or a word the caller forbids, is
refused. A credential *shape* is only a warning (threat data carries tokens).

Names of natural persons do not go on a public page either: ``from_view``
replaces the value of every ``person`` node by a placeholder, everywhere the
snapshot repeats it (:func:`redact_people`). A name the sources returned is
often a victim's (a stolen signing identity, a registrant whose details were
reused), and the graph ties it to a threat actor.

Stdlib only, pure except :func:`known_secrets` (reads a file and the
environment).
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Optional

from . import fixtures

SECTIONS = ["graph", "report", "timeline"]
FORMAT = 1
_NODE_KEYS = ("id", "type", "value", "metadata", "tags", "source", "confidence", "created_at")
_EDGE_KEYS = ("id", "src", "dst", "relation", "evidence", "source", "confidence")
_INV_KEYS = ("id", "seed_type", "seed_value", "status", "created_at", "seeds")


def reduce_event(e: dict) -> Optional[dict]:
    """The part of a timeline event that SharedView reads, or None to drop it."""
    kind = e.get("kind")
    out: dict = {"kind": kind, "_ts": e.get("_ts")}
    msg = e.get("msg") if isinstance(e.get("msg"), dict) else {}
    if kind == "agent_assistant":
        kept = []
        for b in (msg.get("message") or {}).get("content") or []:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "text" and b.get("text"):
                kept.append({"type": "text", "text": b["text"]})
            elif b.get("type") == "tool_use":
                kept.append({"type": "tool_use", "name": b.get("name", ""),
                             "input": b.get("input") or {}})
        if not kept:
            return None
        out["msg"] = {"message": {"content": kept}}
    elif kind == "agent_exit":
        out["msg"] = {k: msg[k] for k in ("phase", "rc") if k in msg}
    elif kind == "status_change":
        # Written as {"kind", "status", …} (graph_store, main); older rows may
        # nest it under "msg".
        raw = e.get("msg")
        status = e.get("status") or (raw if isinstance(raw, str) else msg.get("status"))
        out["msg"] = {"status": status}
    elif kind == "node_tagged":
        out["tag"] = e.get("tag")
    elif kind != "agent_starting":
        return None
    return out


PERSON_PLACEHOLDER = "[person name redacted]"
PERSON_EMAIL_PLACEHOLDER = "[person email redacted]"


def is_placeholder(value) -> bool:
    """True for a value already replaced, e.g. ``[registrant name redacted]``."""
    return isinstance(value, str) and value.startswith("[") and value.endswith("redacted]")


def _name_pattern(name: str) -> Optional[re.Pattern]:
    """The name as its words in order, whatever joins them: sources and the
    agent write one name with a space, a hyphen (tags), an underscore or
    nothing. Not inside a longer word."""
    words = [w for w in re.split(r"[\W_]+", name) if w]
    if not words:
        return None
    return re.compile(r"(?<![^\W_])" + r"[\W_]{0,3}".join(re.escape(w) for w in words)
                      + r"(?![^\W_])", re.I)


def _map_strings(obj, fn):
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_map_strings(v, fn) for v in obj]
    if isinstance(obj, dict):
        return {k: _map_strings(v, fn) for k, v in obj.items()}
    return obj


def redact_people(snapshot: dict) -> tuple[dict, int]:
    """(snapshot with every ``person`` node's name replaced, number of names).

    The name is replaced in the node value and in every other string of the
    investigation, graph and timeline that repeats it: tags, metadata, edge
    evidence, report text, tool-call inputs. So are the addresses listed in a
    person node's ``metadata.emails``. Node and edge ids are kept (an id is a
    truncated hash of the value: it does not give the name back). Values that
    are already placeholders are left alone. PURE.
    """
    nodes = (snapshot.get("graph") or {}).get("nodes") or []
    taken = {n.get("value") for n in nodes}
    subs: list[tuple[re.Pattern, str]] = []
    names = sorted({n["value"] for n in nodes if n.get("type") == "person"
                    and isinstance(n.get("value"), str) and not is_placeholder(n["value"])},
                   key=lambda v: (-len(v), v))
    done = 0
    for name in names:
        pattern = _name_pattern(name)
        if pattern is None:
            continue
        label, k = PERSON_PLACEHOLDER, 1
        while label in taken:
            k += 1
            label = f"[person {k} name redacted]"
        taken.add(label)
        subs.append((pattern, label))
        done += 1
    emails = set()
    for n in nodes:
        if n.get("type") != "person" or not isinstance(n.get("metadata"), dict):
            continue
        listed = n["metadata"].get("emails")
        for e in listed if isinstance(listed, list) else []:
            if isinstance(e, str) and "@" in e and not is_placeholder(e):
                emails.add(e)
    # Addresses first: one may contain a name, and must go as a whole.
    subs = [(re.compile(re.escape(e), re.I), PERSON_EMAIL_PLACEHOLDER)
            for e in sorted(emails, key=lambda v: (-len(v), v))] + subs
    if not subs:
        return snapshot, 0

    def clean(text: str) -> str:
        for pattern, label in subs:
            text = pattern.sub(lambda _m, label=label: label, text)
        return text

    out = dict(snapshot)
    for part in ("investigation", "graph", "events"):
        if part in out:
            out[part] = _map_strings(out[part], clean)
    return out, done


def people_problems(snapshot: dict) -> list[str]:
    """What :func:`redact_people` would still have to do. Names a node by its
    id, never by its value. PURE."""
    out = []
    people = [n for n in (snapshot.get("graph") or {}).get("nodes") or []
              if n.get("type") == "person"]
    for n in people:
        if not is_placeholder(n.get("value")):
            out.append(f"person node {n.get('id')} carries a name, not a placeholder")
    if not out and len({n.get("value") for n in people}) != len(people):
        out.append("two person nodes share one placeholder")
    return out


def from_view(view: dict, model: Optional[str], label: Optional[str] = None,
              now: Optional[float] = None, redact: bool = True) -> dict:
    """A snapshot from ``graph_store.share_view(inv_id, SECTIONS)``. PURE.
    ``redact=False`` keeps the names of ``person`` nodes (never for a file
    that gets committed: the committed-snapshot test refuses it)."""
    events = [x for x in (reduce_event(e) for e in view.get("events", [])) if x is not None]
    inv = view["investigation"]
    snapshot = {
        "share": {
            "sections": list(SECTIONS),
            "demo": {
                "format": FORMAT,
                "label": label,
                "model": model,
                "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                             time.gmtime(time.time() if now is None else now)),
            },
        },
        "investigation": {k: inv.get(k) for k in _INV_KEYS},
        "graph": {
            "nodes": [{k: n.get(k) for k in _NODE_KEYS} for n in view["graph"]["nodes"]],
            "edges": [{k: e.get(k) for k in _EDGE_KEYS} for e in view["graph"]["edges"]],
        },
        "events": events,
    }
    return redact_people(snapshot)[0] if redact else snapshot


def serialise(snapshot: dict) -> str:
    return json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))


def known_secrets(dotenv: Optional[Path]) -> list[tuple[str, str]]:
    """(name, value) of every secret to look for: the secret-looking entries of
    ``dotenv``, plus those of this process's environment."""
    out = list(fixtures.dotenv_secrets(dotenv)) if dotenv is not None else []
    out += [(placeholder, value) for value, placeholder in fixtures._secrets()]
    return out


def check(text: str, secrets: list[tuple[str, str]],
          forbid: Optional[list[str]] = None) -> tuple[list[str], list[str]]:
    """(problems, warnings) for a serialised snapshot. A problem blocks it.
    Messages name a secret, never print its value. PURE."""
    problems, warnings = [], []

    def present(value: str) -> bool:
        # `text` is JSON: a secret holding `"` or `\` sits there escaped.
        return value in text or json.dumps(value, ensure_ascii=False)[1:-1] in text

    for name in sorted({name for name, value in secrets if present(value)}):
        problems.append(f"contains the value of the secret {name}")
    low = text.lower()
    for word in forbid or []:
        w = word.strip()
        if w and w.lower() in low:
            problems.append(f"contains the forbidden word {w!r}")
    for shape in fixtures.CREDENTIAL_SHAPES:
        for m in shape.finditer(text):
            # Only the part before the value: a warning may be read by someone
            # who must not see the value itself.
            found = m.group(0)
            cut = min([i for i in (found.find("="), found.find(" ")) if i >= 0] or [0])
            warnings.append(f"credential-shaped text {found[:cut + 1][:16]!r}… ({len(found)} chars, "
                            f"at offset {m.start()}): threat data, or a leak? look before publishing")
    return problems, warnings
