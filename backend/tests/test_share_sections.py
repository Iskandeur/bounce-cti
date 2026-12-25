"""A share gives the ticked sections and nothing of the others, in the graph, in
the timeline and in both kinds of import."""
import json

import pytest

CHAT = "CHAT-MARK"
REPORT = "REPORT-MARK"
WORK = "WORK-MARK"
ALL = ["graph", "report", "timeline", "evidence", "chats"]


@pytest.fixture
def gs(tmp_path, monkeypatch):
    from backend import config, graph_store
    path = tmp_path / "test.db"
    monkeypatch.setattr(config, "DB_PATH", path, raising=False)
    monkeypatch.setattr(graph_store, "DB_PATH", path, raising=False)
    graph_store.init_db()
    return graph_store


def _log(gs, inv, kind, **fields):
    with gs.conn() as c:
        c.execute("INSERT INTO events(investigation_id, kind, payload, created_at) VALUES (?,?,?,1)",
                  (inv, kind, json.dumps({"kind": kind, **fields})))


def _say(gs, inv, session, mid, *blocks):
    _log(gs, inv, "agent_assistant",
         msg={"session_id": session, "message": {"id": mid, "content": list(blocks)}})


def _text(t):
    return {"type": "text", "text": t}


def _call(name, **inp):
    return {"type": "tool_use", "name": name, "input": inp}


def _summary(**metadata):
    return _call("mcp__graph__add_node", type="report", value="investigation_summary", metadata=metadata)


@pytest.fixture
def inv(gs):
    """A main run, an analyst prompt, then a pivot that copies the report over."""
    inv = gs.create_investigation("domain", "example.com", user_id=1)
    gs.add_node(inv, "domain", "example.com", {}, tags=["seed"])
    report = gs.add_node(inv, "report", "investigation_summary",
                         {"summary": REPORT, "prompt_history": [{"prompt": CHAT, "response": CHAT}]})
    gs.add_node(inv, "report", "working_hypothesis", {"summary": REPORT})
    gs.add_edge(inv, "report", "investigation_summary", "domain", "example.com", "about", evidence=REPORT)

    _log(gs, inv, "agent_starting", msg={"cwd": "/srv/app"})
    _say(gs, inv, "s1", "m1", _text(f"{WORK} looking at DNS"))
    _say(gs, inv, "s1", "m2", _call("mcp__cti__dns", host="example.com"))
    _say(gs, inv, "s2", "m3", _text(f"{REPORT} writing it up"))
    _say(gs, inv, "s2", "m3", _summary(summary=REPORT))
    _log(gs, inv, "node_tagged", node_id=report["id"], tag=REPORT)
    _say(gs, inv, "s2", "m4", _text(f"{REPORT} done"))
    _log(gs, inv, "agent_exit", msg={"rc": 0})

    _log(gs, inv, "status_change", status="running", custom_prompt=CHAT)
    _log(gs, inv, "agent_starting", msg={"phase": "custom_prompt", "prompt_preview": CHAT})
    _say(gs, inv, "s3", "m5", _text(CHAT), _call("mcp__ctx__web_search", query=CHAT))
    _log(gs, inv, "status_change", status="done", stopped_by_user=True)
    _say(gs, inv, "s3", "m6", _text(f"{CHAT} logged after the stop"))
    _log(gs, inv, "agent_exit", msg={"rc": 0, "phase": "custom_prompt"})

    _log(gs, inv, "agent_starting", msg={"phase": "pivot"})
    _say(gs, inv, "s4", "m7", _text(f"{WORK} pivoting"))
    _say(gs, inv, "s4", "m8", _summary(summary=REPORT, prompt_history=[{"prompt": CHAT}]))
    _say(gs, inv, "s4", "m8", _call("mcp__graph__add_node", type="report", value="investigation_summary",
                                    metadata=json.dumps({"summary": REPORT, "prompt_history": [CHAT]})))
    _log(gs, inv, "agent_exit", msg={"rc": 0, "phase": "pivot"})
    return inv


def _shared(gs, inv, *off):
    sh = gs.create_share(inv, 1, [s for s in ALL if s not in off])
    return gs.get_share_payload(sh["token"])


def test_without_chats_nothing_of_them_is_left(gs, inv):
    p = _shared(gs, inv, "chats")
    text = json.dumps(p)
    assert CHAT not in text and "prompt_history" not in text
    # the rest of the timeline and the report are there
    assert text.count(WORK) == 2 and "mcp__cti__dns" in text
    assert REPORT in json.dumps(p["graph"]) and REPORT in json.dumps(p["events"])


def test_without_report_nothing_of_it_is_left(gs, inv):
    p = _shared(gs, inv, "report", "chats")
    text = json.dumps(p)
    assert REPORT not in text and CHAT not in text
    assert text.count(WORK) == 2 and "mcp__cti__dns" in text
    ids = {n["id"] for n in p["graph"]["nodes"]}
    assert ids and all(e["src"] in ids and e["dst"] in ids for e in p["graph"]["edges"])


def test_with_every_section_all_is_shown(gs, inv):
    p = _shared(gs, inv)
    assert CHAT in json.dumps(p["graph"]) and REPORT in json.dumps(p["graph"])
    events = json.dumps(p["events"])
    assert CHAT in events and REPORT in events and WORK in events
    assert "/srv/app" not in events


def test_without_timeline_there_is_no_event(gs, inv):
    assert "events" not in _shared(gs, inv, "timeline")


@pytest.mark.parametrize("mode", ["clone", "merge"])
@pytest.mark.parametrize("off,absent,present", [(("chats",), [CHAT, "prompt_history"], [REPORT]),
                                                (("report", "chats"), [CHAT, REPORT], []),
                                                ((), [], [CHAT, REPORT])])
def test_an_import_follows_the_sections(gs, inv, mode, off, absent, present):
    from backend import main
    # the nested form too: a report node other than the summary
    gs.add_node(inv, "report", "lessons_learned", {"copy": {"prompt_history": [CHAT]}})
    sh = gs.create_share(inv, 1, [s for s in ALL if s not in off])
    target = gs.create_investigation("domain", "example.net", user_id=2) if mode == "merge" else None
    new = main.import_share(sh["token"], main.ImportShareReq(target_inv_id=target), user_id=2)["id"]
    text = json.dumps([gs.get_graph(new), gs.get_events_since(new)])
    assert "example.com" in text
    assert not [m for m in absent if m in text.replace('"sections"', "")]
    assert all(m in text for m in present)


def test_a_chat_message_logged_after_a_halt_stays_out():
    from backend.share_filter import _without_chat_runs

    def said(session):
        return {"kind": "agent_assistant", "msg": {"session_id": session, "message": {"content": []}}}
    chat = {"kind": "agent_starting", "msg": {"phase": "custom_prompt"}}
    halt = {"kind": "status_change", "status": "stopped"}
    main = {"kind": "agent_starting", "msg": {"phase": "main"}}
    kept = _without_chat_runs([chat, halt, said("late"), main, said("next")])
    assert [e["msg"]["session_id"] for e in kept if e["kind"] == "agent_assistant"] == ["next"]
