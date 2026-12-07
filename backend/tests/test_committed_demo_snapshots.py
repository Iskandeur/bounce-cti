"""Every snapshot committed under eval/demo/ is publishable as it stands.

The repository is public and `npm run build:demo` copies these files verbatim
into the static page, so a snapshot edited by hand, written by an older
exporter, or dropped in without going through `eval/demo_export.py` must fail
here rather than on the published page. The rules are those of
`backend/demo_snapshot.py`: the shape `from_view` writes, the events
`reduce_event` keeps, `check` against the secrets of the CI environment, and
no natural person's name as far as the file can tell (`people_problems`):
every `person` node is a placeholder, `redact_people` finds nothing left to
replace, and no run of words of the file hashes to the id of a person node
(which catches a placeholder put on the node by hand while the name stays in
a tag or the report). Other spellings of a name whose node is already a
placeholder cannot be seen from the file. This holds for the files as they
are now; git history keeps earlier versions.

With no snapshot committed, only the validator itself is exercised (on a
snapshot built by `from_view`), so the test stays meaningful either way.
"""
import json
import re
from pathlib import Path

import pytest

from backend import demo_snapshot as ds

DEMO_DIR = Path(__file__).resolve().parents[2] / "eval" / "demo"
# Same filter as frontend/vite.demo.config.js: anything else is silently left
# out of the build.
BUILD_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]*\.json$")
# What from_view and reduce_event strip; finding one back means the file did
# not come from them.
STRIPPED = {"session_id", "request_id", "usage", "prompt_history", "cwd", "mcp_config", "thinking"}


def _keys_everywhere(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _keys_everywhere(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _keys_everywhere(v)


def problems_of(snap: dict) -> list[str]:
    out = []
    if set(snap) != {"share", "investigation", "graph", "events"}:
        out.append(f"top-level keys {sorted(snap)}")
        return out
    share = snap["share"]
    if share.get("sections") != ds.SECTIONS:
        out.append(f"sections {share.get('sections')}")
    if (share.get("demo") or {}).get("format") != ds.FORMAT:
        out.append(f"format {(share.get('demo') or {}).get('format')} (expected {ds.FORMAT})")
    if not set(snap["investigation"]) <= set(ds._INV_KEYS):
        out.append(f"investigation keys {sorted(set(snap['investigation']) - set(ds._INV_KEYS))}")
    nodes, edges = snap["graph"].get("nodes", []), snap["graph"].get("edges", [])
    if not nodes:
        out.append("empty graph")
    ids = set()
    for n in nodes:
        if not set(n) <= set(ds._NODE_KEYS):
            out.append(f"node keys {sorted(set(n) - set(ds._NODE_KEYS))}")
        ids.add(n.get("id"))
    for e in edges:
        if not set(e) <= set(ds._EDGE_KEYS):
            out.append(f"edge keys {sorted(set(e) - set(ds._EDGE_KEYS))}")
        if e.get("src") not in ids or e.get("dst") not in ids:
            out.append(f"edge {e.get('id')} points outside the graph")
    for ev in snap["events"]:
        if ds.reduce_event(ev) != ev:
            out.append(f"event {ev.get('kind')!r} is not in its reduced form")
    leaked = STRIPPED & set(_keys_everywhere(snap))
    if leaked:
        out.append(f"stripped fields present: {sorted(leaked)}")
    problems, _ = ds.check(ds.serialise(snap), ds.known_secrets(None))
    return out + problems + ds.people_problems(snap)


def _sample_snapshot() -> dict:
    view = {
        "investigation": {"id": "inv1", "seed_type": "domain", "seed_value": "example.test",
                          "status": "done", "created_at": 1760000000, "seeds": [],
                          "owner_id": 7},
        "graph": {
            "nodes": [{"id": "a", "type": "domain", "value": "example.test", "metadata": {},
                       "tags": [], "source": "seed", "confidence": 1.0, "created_at": 1},
                      {"id": "b", "type": "ip", "value": "192.0.2.1", "metadata": {},
                       "tags": [], "source": "dns_resolve", "confidence": 0.9, "created_at": 2}],
            "edges": [{"id": "e", "src": "a", "dst": "b", "relation": "resolves_to",
                       "evidence": "", "source": "dns_resolve", "confidence": 0.9}],
        },
        "events": [
            {"kind": "agent_assistant", "_ts": 1, "msg": {"session_id": "s", "message": {
                "usage": {"x": 1},
                "content": [{"type": "thinking", "thinking": "…"}, {"type": "text", "text": "hi"}]}}},
            {"kind": "agent_stdout", "_ts": 2, "msg": "raw"},
        ],
    }
    return ds.from_view(view, model="sonnet", label="Sample", now=0)


def test_validator_accepts_what_from_view_writes():
    assert problems_of(_sample_snapshot()) == []


def test_validator_rejects_a_hand_edited_snapshot():
    snap = _sample_snapshot()
    snap["events"][0]["msg"]["session_id"] = "s"
    snap["graph"]["edges"][0]["dst"] = "nowhere"
    snap["share"]["demo"]["format"] = 0
    found = " | ".join(problems_of(snap))
    assert "session_id" in found and "outside the graph" in found and "format" in found


def _people_view() -> dict:
    """A view with two person nodes, one name repeated the way a run repeats
    it: hyphenated in a tag, in an edge's evidence, in a tool call."""
    name, mail = "Jane Q. Example", "jane@example.test"
    return {
        "investigation": {"id": "inv1", "seed_type": "hash", "seed_value": "00", "status": "done",
                          "created_at": 1, "seeds": []},
        "graph": {
            "nodes": [{"id": "h", "type": "hash", "value": "00", "metadata": {"tags_mb": ["Jane-Q-Example"]},
                       "tags": ["jane_q_example", "signed"], "source": "seed", "confidence": 1.0,
                       "created_at": 1},
                      {"id": "p", "type": "person", "value": name,
                       "metadata": {"emails": [mail], "note": "cert of JANE Q. EXAMPLE"},
                       "tags": [], "source": "virustotal", "confidence": 0.6, "created_at": 2},
                      {"id": "q", "type": "person", "value": "[registrant name redacted]",
                       "metadata": {"emails": ["[registrant email redacted]"]},
                       "tags": [], "source": "rdap", "confidence": 0.8, "created_at": 3},
                      {"id": "r", "type": "person", "value": "Example", "metadata": {},
                       "tags": [], "source": "rdap", "confidence": 0.5, "created_at": 4},
                      {"id": "d", "type": "domain", "value": "counterexamples.test", "metadata": {},
                       "tags": [], "source": "dns", "confidence": 0.5, "created_at": 5}],
            "edges": [{"id": "e", "src": "h", "dst": "p", "relation": "signed_by",
                       "evidence": f"signer {name}, contact {mail}", "source": "virustotal",
                       "confidence": 0.6}],
        },
        "events": [{"kind": "agent_assistant", "_ts": 1, "msg": {"message": {"content": [
            {"type": "text", "text": f"The signer is `{name}`."},
            {"type": "tool_use", "name": "add_node", "input": {"type": "person", "value": name}}]}}}],
    }


def test_from_view_replaces_person_names_everywhere():
    view = _people_view()
    names = [n["value"] for n in view["graph"]["nodes"] if n["type"] == "person"]
    snap = ds.from_view(view, model="sonnet", now=0)
    text = ds.serialise(snap).lower()
    assert "jane" not in text and "@" not in text
    people = [n for n in snap["graph"]["nodes"] if n["type"] == "person"]
    assert all(ds.is_placeholder(n["value"]) for n in people)
    assert len({n["value"] for n in people}) == len(people) == 3
    assert "[registrant name redacted]" in {n["value"] for n in people}
    # A name is not replaced inside a longer word; ids and counts are kept.
    assert snap["graph"]["nodes"][4]["value"] == "counterexamples.test"
    assert [n["id"] for n in snap["graph"]["nodes"]] == ["h", "p", "q", "r", "d"]
    assert snap["graph"]["nodes"][0]["tags"] == [ds.PERSON_PLACEHOLDER, "signed"]
    assert snap["graph"]["edges"][0]["evidence"] == (
        f"signer {ds.PERSON_PLACEHOLDER}, contact {ds.PERSON_EMAIL_PLACEHOLDER}")
    assert snap["events"][0]["msg"]["message"]["content"][1]["input"]["value"] == ds.PERSON_PLACEHOLDER
    assert problems_of(snap) == []
    # Redacting twice changes nothing, and the view itself is left as it was.
    assert ds.redact_people(snap) == (snap, 0)
    assert [n["value"] for n in view["graph"]["nodes"] if n["type"] == "person"] == names


def test_validator_rejects_a_person_name_and_its_copies():
    snap = ds.from_view(_people_view(), model="sonnet", now=0, redact=False)
    found = problems_of(snap)
    assert sum("carries a name, not a placeholder" in p for p in found) == 2
    assert any("would still replace" in p for p in found)
    assert not any("Jane" in p or "Example" in p for p in found)
    # A second node given the first one's placeholder by hand is refused too.
    snap = ds.from_view(_people_view(), model="sonnet", now=0)
    snap["graph"]["nodes"][3]["value"] = snap["graph"]["nodes"][1]["value"]
    assert "two person nodes share one placeholder" in problems_of(snap)


def _view_of(nodes, edges=(), text="", inv_id="inv1") -> dict:
    full = [{"id": ds.hashlib.sha1(f"{inv_id}|{t}|{v.lower()}".encode()).hexdigest()[:16],
             "type": t, "value": v, "metadata": m, "tags": tags, "source": "x",
             "confidence": 0.5, "created_at": 1} for t, v, m, tags in nodes]
    return {
        "investigation": {"id": inv_id, "seed_type": "hash", "seed_value": "00", "status": "done",
                          "created_at": 1, "seeds": []},
        "graph": {"nodes": full,
                  "edges": [{"id": f"e{k}", "src": full[a]["id"], "dst": full[b]["id"], "relation": "linked",
                             "evidence": "", "source": "x", "confidence": 0.5}
                            for k, (a, b) in enumerate(edges)]},
        "events": [{"kind": "agent_assistant", "_ts": 1, "msg": {"message": {"content": [
            {"type": "text", "text": text}]}}}] if text else [],
    }


def _values(snap) -> list[str]:
    return [n["value"] for n in snap["graph"]["nodes"]]


def test_indicators_that_spell_a_name_are_kept_whole():
    """A domain, an address' host, a URL or a file name is threat data: it is
    not cut in two around a name, and two distinct nodes stay distinct."""
    kept = ["ann-lee.test", "annlee.test", "mail.ann-lee.test", "http://ann-lee.test/a", "ann_lee.exe"]
    view = _view_of([("person", "Ann Lee", {}, [])] + [("domain", v, {}, []) for v in kept],
                    text="Signed by Ann Lee. C2 at ann-lee.test and http://ann-lee.test/a.")
    snap = ds.from_view(view, model="m", now=0)
    assert _values(snap) == [ds.PERSON_PLACEHOLDER] + kept
    assert snap["events"][0]["msg"]["message"]["content"][0]["text"] == (
        f"Signed by {ds.PERSON_PLACEHOLDER}. C2 at ann-lee.test and http://ann-lee.test/a.")


@pytest.mark.parametrize("name", ["Li", "Example", "J. Li"])
def test_a_one_word_name_is_only_replaced_where_a_string_is_the_name(name):
    kept = [f"{name.lower()}.example.test", f"C:\\Users\\{name}\\x", f"{name}.exe"]
    view = _view_of([("person", name, {}, [name.upper()])] + [("file", v, {}, []) for v in kept],
                    text=f"For {name}: an example, li-ion, j. li wrote it.")
    view["investigation"]["seed_value"] = kept[0]
    snap = ds.from_view(view, model="m", now=0)
    assert _values(snap) == [ds.PERSON_PLACEHOLDER] + kept
    assert snap["graph"]["nodes"][0]["tags"] == [ds.PERSON_PLACEHOLDER]
    assert snap["investigation"]["seed_value"] == kept[0]
    assert snap["events"][0]["msg"]["message"]["content"][0]["text"].startswith(f"For {name}:")


def test_the_ways_a_name_is_written_are_all_replaced():
    forms = ["José García", "jose-garcia", "Jose Garcia", "GARCIA José", "García, José", "J. García",
             "José M. García", "JoseGarcia", "jose_garcia"]
    view = _view_of([("person", "José García", {}, ["jose-garcia"])],
                    text=" | ".join(forms) + " | Josefina Garciaparra | Mr García")
    snap = ds.from_view(view, model="m", now=0)
    text = snap["events"][0]["msg"]["message"]["content"][0]["text"]
    assert text == " | ".join([ds.PERSON_PLACEHOLDER] * len(forms)) + " | Josefina Garciaparra | Mr García"
    assert snap["graph"]["nodes"][0]["tags"] == [ds.PERSON_PLACEHOLDER]
    # Said in redact_people: a surname on its own stays.


def test_addresses_of_a_person_go_whole_wherever_they_are_listed():
    view = _view_of([("person", "Ann Lee", {"email": "al@x.test", "emails": "al2@x.test", "mail": ["al3@x.test"]}, []),
                     ("email", "boss@corp.test", {}, []),
                     ("email", "ann.lee@corp.test", {}, []),
                     ("email", "other@corp.test", {}, [])],
                    edges=[(1, 0)],
                    text="al@x.test al2@x.test al3@x.test boss@corp.test ANN.LEE@corp.test other@corp.test")
    snap = ds.from_view(view, model="m", now=0)
    text = ds.serialise(snap)
    assert text.count("@") == 2 and text.count("other@corp.test") == 2      # the node value and the text
    values = _values(snap)
    assert values[3] == "other@corp.test"
    assert all(ds.is_placeholder(v) for v in values[:3]) and len(set(values)) == 4
    assert ds.people_problems(snap) == []


def test_keys_and_the_label_are_cleaned_too():
    view = _view_of([("person", "Ann Lee", {}, []),
                     ("hash", "00", {"Ann Lee": "x", "by": {"ann_lee": 1}}, [])])
    snap = ds.from_view(view, model="m", label="Case of Ann Lee", now=0)
    assert "lee" not in ds.serialise(snap).lower()
    assert snap["share"]["demo"]["label"] == f"Case of {ds.PERSON_PLACEHOLDER}"
    assert set(snap["graph"]["nodes"][1]["metadata"]) == {ds.PERSON_PLACEHOLDER, "by"}


@pytest.mark.parametrize("value", ["[Ann Lee, redacted]", "[ann lee redacted]", "[redacted]", "[x] redacted]"])
def test_a_bracketed_name_is_not_a_placeholder(value):
    assert not ds.is_placeholder(value)
    view = _view_of([("person", value, {}, [])])
    assert any("carries a name" in p for p in ds.people_problems(ds.from_view(view, model="m", now=0, redact=False)))
    assert ds.is_placeholder(ds.from_view(view, model="m", now=0)["graph"]["nodes"][0]["value"])


def test_a_placeholder_put_by_hand_does_not_hide_the_copies():
    """The case this gate exists for: the node value replaced by hand, the name
    left in a tag and in the text. Found through the node id."""
    view = _view_of([("person", "Ann Lee", {}, []), ("hash", "00", {}, ["ann-lee"])],
                    text="The signer is Ann Lee, revoked.")
    snap = ds.from_view(view, model="m", now=0, redact=False)
    snap["graph"]["nodes"][0]["value"] = ds.PERSON_PLACEHOLDER
    found = ds.people_problems(snap)
    assert found == [f"the original value of person node {snap['graph']['nodes'][0]['id']} is written in the snapshot"]
    assert problems_of(snap) == found
    # What it cannot see, said in people_problems: only another spelling left.
    snap["events"] = []
    assert ds.people_problems(snap) == []


SNAPSHOTS = sorted(DEMO_DIR.glob("*.json")) if DEMO_DIR.exists() else []


@pytest.mark.parametrize("path", SNAPSHOTS, ids=[p.name for p in SNAPSHOTS])
def test_committed_snapshot_is_publishable(path: Path):
    assert BUILD_NAME.match(path.name), "the demo build skips this file name"
    snap = json.loads(path.read_text(encoding="utf-8"))
    assert problems_of(snap) == []
