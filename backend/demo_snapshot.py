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
replaces the value of every ``person`` node by a placeholder, and the usual
spellings of that name and the person's addresses wherever the snapshot
repeats them (:func:`redact_people`, which lists what it does not catch:
a surname alone, a name inside a host name, the other data of the person).
A name the sources returned is often a victim's (a stolen signing identity, a
registrant whose details were reused), and the graph ties it to a threat
actor. This masks the name in the file; it does not make the person
unfindable (a certificate serial is public), and ``forbid`` stays the tool
for any word that must not appear at all.

Stdlib only, pure except :func:`known_secrets` (reads a file and the
environment).
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import unicodedata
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
# The only values held for placeholders: `[<whose> [<n>] <what> redacted]`.
# A bracketed value that merely ends in "redacted]" is not one.
_PLACEHOLDER = re.compile(r"\[(?:person|registrant)(?: \d+)? (?:name|email|address|phone) redacted\]")
_MARKS = "̀-ͯ"                      # combining accents, once text is NFD
_SEP = r"[\W_]{0,3}"
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]*[A-Za-z0-9]")
_EMAIL_KEYS = ("email", "emails", "mail", "e-mail")


def is_placeholder(value) -> bool:
    """True for a value already replaced, e.g. ``[registrant name redacted]``."""
    return isinstance(value, str) and _PLACEHOLDER.fullmatch(value) is not None


def _nfd(text: str) -> str:
    return unicodedata.normalize("NFD", text)


def _words(name: str) -> list[str]:
    """The words of a name, accents dropped (:func:`_word` takes them back)."""
    return [w for w in re.split(r"[\W_]+", re.sub(f"[{_MARKS}]", "", _nfd(name))) if w]


def _word(word: str) -> str:
    """One word as a pattern over NFD text, with or without its accents."""
    return "".join(re.escape(c) + f"[{_MARKS}]*" for c in word)


def _name_pattern(name: str) -> Optional[re.Pattern]:
    """The ways one name is written, as a pattern over NFD text, or None for a
    name of fewer than two full words (see :func:`redact_people`).

    The words in order, whatever joins them (space, hyphen in a tag,
    underscore, nothing), with or without accents and a middle initial; the
    same in reverse order ("LAST First", "Last, First"); and the first word as
    an initial ("F. Last"). Never inside a longer word. A surname on its own is
    NOT matched: one common word would be wiped from a whole report.
    """
    words = [w for w in _words(name) if len(w) > 1]
    if len(words) < 2:
        return None
    middle = rf"(?:[\W_]{{1,3}}[^\W_]\.?)?{_SEP}"
    full = [_word(w) for w in words]
    forms = [middle.join(full), _SEP.join(reversed(full)),
             re.escape(words[0][0]) + rf"[{_MARKS}]*(?:\.[\W_]{{0,2}}|[\W_]{{1,3}})" + middle.join(full[1:])]
    return re.compile(rf"(?<![^\W_])(?<![{_MARKS}])(?:" + "|".join(forms) + r")(?![^\W_])", re.I)


def _inside_identifier(text: str, start: int, end: int) -> bool:
    """True when text[start:end] is a piece of a host name, a file name, an
    address or a URL: an indicator that happens to spell a name is kept whole
    rather than cut in two (``ann-lee.example`` stays a domain)."""
    if re.match(r"[.@][^\W_]", text[end:end + 2]) or re.search(r"[^\W_][.@]$", text[max(0, start - 2):start]):
        return True
    left = max(text.rfind(c, 0, start) for c in " \t\n\"'<>()") + 1
    return "://" in text[left:start]


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(k)
            yield from _strings(v)


def _map_strings(obj, fn):
    """`fn` over every string, keys of dictionaries included."""
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_map_strings(v, fn) for v in obj]
    if isinstance(obj, dict):
        return {(fn(k) if isinstance(k, str) else k): _map_strings(v, fn) for k, v in obj.items()}
    return obj


def _person_emails(snapshot: dict, people: list[dict], patterns: list[re.Pattern]) -> set[str]:
    """Addresses that belong to a person node: listed in its metadata, the
    value of an ``email`` node an edge ties to it, or any address in the
    snapshot whose local part spells its name."""
    graph = snapshot.get("graph") or {}
    found: set[str] = set()
    for n in people:
        meta = n.get("metadata") if isinstance(n.get("metadata"), dict) else {}
        for key in _EMAIL_KEYS:
            found.update(_strings(meta.get(key)))
    by_id = {n.get("id"): n for n in graph.get("nodes") or []}
    ids = {n.get("id") for n in people}
    for e in graph.get("edges") or []:
        if e.get("src") in ids or e.get("dst") in ids:
            for end in (by_id.get(e.get("src")), by_id.get(e.get("dst"))):
                if end and end.get("type") == "email" and isinstance(end.get("value"), str):
                    found.add(end["value"])
    if patterns:
        for text in set(_strings(snapshot)):
            for m in _EMAIL.finditer(_nfd(text)):
                local = m.group(0).split("@")[0]
                if any(p.search(local) for p in patterns):
                    found.add(m.group(0))
    return {_nfd(e) for e in found if _EMAIL.fullmatch(_nfd(e))}


def redact_people(snapshot: dict) -> tuple[dict, int]:
    """(snapshot with every ``person`` node's name replaced, number of names).

    What is replaced, in every string of the snapshot (label, investigation,
    graph, timeline; dictionary keys too):

    * the name of each ``person`` node, in the forms :func:`_name_pattern`
      knows. A name of fewer than two full words ("Li", "Example") is only
      replaced where a string IS the name (the node value, a tag, a tool-call
      argument): as a loose word it would be wiped from every sentence.
    * the addresses of a person (:func:`_person_emails`), whole.

    What is not: a name spelled inside a host name, a file name or a URL
    (:func:`_inside_identifier`), a surname or a nickname on its own, and
    whatever else identifies the person (a certificate serial, a phone number).
    ``check(..., forbid=[...])`` is the tool for those.

    Node and edge ids are kept. A node id is a truncated hash of the
    investigation id, the type and the lowercased value: it does not give the
    name back, but lets someone who already suspects a name confirm it. Values
    that are already placeholders are left alone. PURE.
    """
    nodes = (snapshot.get("graph") or {}).get("nodes") or []
    people = [n for n in nodes if n.get("type") == "person" and isinstance(n.get("value"), str)]
    taken = set(_strings(snapshot))

    def label_for(what: str) -> str:
        label, k = f"[person {what} redacted]", 1
        while label in taken:
            k += 1
            label = f"[person {k} {what} redacted]"
        taken.add(label)
        return label

    names = sorted({n["value"] for n in people if n["value"].strip() and not is_placeholder(n["value"])},
                   key=lambda v: (-len(v), v))
    loose: list[tuple[re.Pattern, str]] = []
    exact: dict[str, str] = {}
    for name in names:
        label = label_for("name")
        pattern = _name_pattern(name)
        if pattern is not None:
            loose.append((pattern, label))
        exact[_nfd(name).strip().casefold()] = label
    emails = sorted(_person_emails(snapshot, people, [p for p, _ in loose]), key=lambda v: (-len(v), v))
    # Addresses first: one may contain a name, and must go as a whole.
    whole = [(re.compile(r"(?<![A-Za-z0-9._%+-])" + re.escape(e) + r"(?![A-Za-z0-9-])", re.I), label_for("email"))
             for e in emails]
    if not exact and not whole:
        return snapshot, 0

    def clean(text: str) -> str:
        nfd = _nfd(text)
        if nfd.strip().casefold() in exact:
            return exact[nfd.strip().casefold()]
        new = nfd
        for pattern, label in whole:
            new = pattern.sub(lambda _m, label=label: label, new)
        for pattern, label in loose:
            new = pattern.sub(lambda m, label=label: m.group(0) if _inside_identifier(
                m.string, m.start(), m.end()) else label, new)
        return text if new == nfd else unicodedata.normalize("NFC", new)

    return _map_strings(snapshot, clean), len(names)


def _spelled_by_id(snapshot: dict, people: list[dict]) -> set[str]:
    """Ids of the person nodes whose ORIGINAL value is still written somewhere
    in the snapshot. A node id is a hash of the value the node was created
    with, so a placeholder put on the node by hand does not hide a copy of the
    name left in a tag, an evidence or the report: every run of one to five
    words of the file is hashed the way ``graph_store._node_id`` does and
    compared. Only finds the name written as the node had it (same words, same
    separators, any case)."""
    inv = (snapshot.get("investigation") or {}).get("id")
    ids = {n.get("id") for n in people}
    hit: set[str] = set()
    if not inv or not ids:
        return hit
    seen: set[str] = set()
    for text in set(_strings(snapshot)):
        low = text.lower()
        spans = [m.span() for m in re.finditer(r"[^\W_]+", low)]
        for i, (start, _) in enumerate(spans):
            for _, end in spans[i:i + 5]:
                cand = low[start:end]
                if len(cand) > 80 or cand in seen:
                    continue
                seen.add(cand)
                h = hashlib.sha1(f"{inv}|person|{cand}".encode()).hexdigest()[:16]
                if h in ids:
                    hit.add(h)
    return hit


def people_problems(snapshot: dict) -> list[str]:
    """What is left of the names of ``person`` nodes, as far as the snapshot
    alone can tell. Names a node by its id, never by its value. PURE.

    Seen: a person node whose value is not a placeholder; its name (or an
    address of the person) that :func:`redact_people` would still replace
    somewhere; the original value of a node, placeholder or not, found by its
    id (:func:`_spelled_by_id`). Not seen: other spellings of a name whose node
    already carries a placeholder; nothing in the file says what it was."""
    out = []
    people = [n for n in (snapshot.get("graph") or {}).get("nodes") or []
              if n.get("type") == "person"]
    for n in people:
        if not is_placeholder(n.get("value")):
            out.append(f"person node {n.get('id')} carries a name, not a placeholder")
    if redact_people(snapshot)[0] != snapshot:
        out.append("redact_people would still replace a name or an address of a person node")
    for node_id in sorted(_spelled_by_id(snapshot, people)):
        out.append(f"the original value of person node {node_id} is written in the snapshot")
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
