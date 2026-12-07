"""eval/reach_audit.py: for each ground-truth node Bounce-CTI missed, was the
value inside a tool result of the run? Synthetic database, no network."""
import importlib.util
import json
import sqlite3
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("reach_audit", ROOT / "eval" / "reach_audit.py")
reach = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(reach)

INV = "aaaaaaaaaaaa"
OTHER = "bbbbbbbbbbbb"

RESULTS = {"sides": {
    "bounce": {
        "1": {"name": "Synthetic", "nr": 25.0,
              "nr_missing": ["domain:evil-one", "ip:203.0.113.7", "malware:*Sharpfamily", "hash:deadbeef"]},
        "2": {"name": "Empty", "nr": 0.0, "nr_missing": ["domain:never-logged"]},
    },
    "web": {
        "1": {"nr": 75.0, "nr_missing": ["hash:deadbeef"]},
    },
}}


def _init(tools):
    return json.dumps({"msg": {"type": "system", "subtype": "init", "model": "model-x", "tools": tools}})


def _call(name, arg, uid, **extra):
    return json.dumps({"msg": {"message": {"content": [
        {"type": "tool_use", "id": uid, "name": name, "input": {"q": arg, **extra}}]}}})


def _result(uid, text):
    return json.dumps({"msg": {"message": {"content": [
        {"type": "tool_result", "tool_use_id": uid, "content": text}]}}})


def _say(text, kind="text"):
    return json.dumps({"msg": {"message": {"content": [{"type": kind, "text": text}]}}})


OVERSIZED = ("Error: result (1,515,827 characters across 6,939 lines) exceeds maximum allowed tokens. "
             "Output has been saved to /somewhere/mcp-cti-big_search.txt.")


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "bounce.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, investigation_id TEXT, kind TEXT, payload TEXT)")
    rows = [
        (INV, "agent_system", _init(["Read", "mcp__cti__vt_domain", "mcp__cti__otx_pulses"])),
        (INV, "agent_system", "not json"),
        (INV, "agent_assistant", _call("mcp__cti__vt_domain", "seed.example", "t1")),
        # the source hands over evil-one (upper-cased) and the sharpfamily tag
        (INV, "agent_user", _result("t1", "resolutions: EVIL-ONE.example; tag SharpFamily")),
        (INV, "agent_assistant", _call("mcp__cti__otx_pulses", "evil-one.example", "t2")),
        (INV, "agent_user", _result("t2", "no pulse")),
        (INV, "agent_assistant", _say("Pivot on 203.0.113.7?")),
        # the agent's own graph echoes a value no source returned: not a source response
        (INV, "agent_assistant", _call("mcp__graph__add_node", "x", "t3", value="203.0.113.7")),
        (INV, "agent_user", _result("t3", "node added: 203.0.113.7 deadbeef")),
        # a context-compaction summary is not a tool result at all
        (INV, "agent_user", _say("This session is being continued... deadbeef")),
        # another investigation holds a missed value: it must not leak into INV
        (OTHER, "agent_assistant", _call("mcp__cti__vt_domain", "x", "t9")),
        (OTHER, "agent_user", _result("t9", "deadbeef0000 and 203.0.113.7")),
    ]
    conn.executemany("INSERT INTO events (investigation_id, kind, payload) VALUES (?,?,?)", rows)
    conn.commit()
    conn.close()
    return path


def test_needle_strips_kind_case_and_marker():
    assert reach.needle("domain:MoonZonet") == "moonzonet"
    assert reach.needle("malware:*Chaos") == "chaos"
    assert reach.needle("ip:172.86.126.208") == "172.86.126.208"
    assert reach.needle("no-colon") == ""


def test_audit_tells_reach_from_reading(db):
    conn = reach.open_ro(db)
    report = reach.audit(RESULTS, {"1": INV}, conn)
    conn.close()
    case = report["cases"]["1"]
    by_node = {m["node"]: m for m in case["missed"]}

    # in a source response, and the agent then used it
    assert by_node["domain:evil-one"] == {"node": "domain:evil-one", "web_arm_found": True,
                                          "in_source_response": True, "named_by_agent": True,
                                          "seed_echo": False}
    # named by the agent, echoed by its graph tool, but never returned by a source
    assert by_node["ip:203.0.113.7"]["in_source_response"] is False
    assert by_node["ip:203.0.113.7"]["named_by_agent"] is True
    # marker '*' dropped, case-insensitive
    assert by_node["malware:*Sharpfamily"]["in_source_response"] is True
    assert by_node["malware:*Sharpfamily"]["named_by_agent"] is False
    # only in ANOTHER investigation's events, a graph echo and a compaction
    # summary; the web arm missed it too
    assert by_node["hash:deadbeef"] == {"node": "hash:deadbeef", "web_arm_found": False,
                                        "in_source_response": False, "named_by_agent": False,
                                        "seed_echo": False}

    assert case["cti_calls"] == 2
    assert case["source_responses"] == 2
    assert case["other_tool_results"] == 1
    assert case["oversized"] == []
    assert case["models"] == ["model-x"]
    assert case["tools"] == 3 and case["web_tools"] == []
    assert case["investigation"] == INV
    assert report["totals"] == {"cases_audited": 1, "missed": 4, "in_source_response": 2,
                                "named_by_agent": 2, "web_arm_found": 3,
                                "seed_echo": 0, "oversized_source_responses": 0}
    assert report["no_events"] == []


def test_web_tools_are_reported():
    events = [("agent_system", _init(["WebSearch", "mcp__ctx__fetch", "mcp__cti__vt_domain", "Read"]))]
    row = reach.audit_case(events, {"nr_missing": []}, None)
    assert row["web_tools"] == ["WebSearch", "mcp__ctx__fetch"]
    assert row["nr_web"] is None


def test_missing_web_side_is_not_a_find(db):
    conn = reach.open_ro(db)
    results = {"sides": {"bounce": RESULTS["sides"]["bounce"]}}
    report = reach.audit(results, {"1": INV}, conn)
    conn.close()
    assert all(m["web_arm_found"] is None for m in report["cases"]["1"]["missed"])
    assert report["totals"]["web_arm_found"] == 0
    assert "web arm found: n/a" in reach.render_text(report)


def test_empty_needle_never_matches():
    events = [("agent_assistant", _call("mcp__cti__vt_domain", "anything", "t1")),
              ("agent_user", _result("t1", "anything"))]
    row = reach.audit_case(events, {"nr_missing": ["malformed", "actor:*"]}, None)
    assert [m["in_source_response"] for m in row["missed"]] == [False, False]
    assert [m["named_by_agent"] for m in row["missed"]] == [False, False]


def test_oversized_source_response_is_counted_not_searched(capsys):
    events = [("agent_assistant", _call("mcp__cti__big_search", "j", "t1")),
              ("agent_user", _result("t1", OVERSIZED)),
              ("agent_assistant", _call("mcp__graph__get_report", "j", "t2")),
              ("agent_user", _result("t2", OVERSIZED))]            # not a source: not counted
    row = reach.audit_case(events, {"nr_missing": ["domain:hidden"]}, None)
    assert row["oversized"] == [{"tool": "mcp__cti__big_search", "characters": 1515827}]
    assert row["missed"][0]["in_source_response"] is False
    row["investigation"] = INV
    report = {"cases": {"1": row}, "no_events": [],
              "totals": {"cases_audited": 1, "missed": 1, "in_source_response": 0, "named_by_agent": 0,
                         "web_arm_found": 0, "seed_echo": 0, "oversized_source_responses": 1}}
    text = reach.render_text(report)
    assert "NOT SEARCHED: mcp__cti__big_search returned 1515827 characters" in text
    assert "WARNING: 1 source responses were too large to be logged" in text


def test_seed_value_is_flagged_not_counted():
    events = [("agent_assistant", _call("mcp__graph__add_node", "s", "t1", value="Seed.example", tags=["seed"])),
              ("agent_user", _result("t1", "added seed.example")),
              ("agent_assistant", _call("mcp__cti__vt_domain", "seed.example", "t2")),
              ("agent_user", _result("t2", "id: seed.example, sibling: other.example"))]
    row = reach.audit_case(events, {"nr_missing": ["cert_cn:seed.example", "domain:other.example"]}, None)
    assert row["missed"][0] == {"node": "cert_cn:seed.example", "web_arm_found": None,
                                "in_source_response": False, "named_by_agent": False, "seed_echo": True}
    assert row["missed"][1]["in_source_response"] is True and row["missed"][1]["seed_echo"] is False
    row["investigation"] = INV
    assert "value is the seed of the investigation: not counted" in reach.render_text(
        {"cases": {"1": row}, "no_events": [],
         "totals": {"cases_audited": 1, "missed": 2, "in_source_response": 1, "named_by_agent": 0,
                    "web_arm_found": 0, "seed_echo": 1, "oversized_source_responses": 0}})


def test_investigation_without_events_is_not_a_row_of_no(db, capsys):
    rc = reach.main([_results_file(db), "1=" + INV, "2=cccccccccccc", "--db", str(db)])
    out = capsys.readouterr().out
    assert rc == 3
    assert "NO EVENTS" in out and "NOT AUDITED (no events): cases 2" in out
    # the unaudited case's missed node is not in the total
    assert "4 ground-truth nodes missed by Bounce-CTI over 1 cases" in out


def _results_file(db):
    path = db.parent / "results.json"
    path.write_text(json.dumps(RESULTS), encoding="utf-8")
    return str(path)


def test_cli_text_and_json(db, capsys):
    assert reach.main([_results_file(db), "1=" + INV, "--db", str(db)]) == 0
    text = capsys.readouterr().out
    assert "== case 1 (Synthetic) investigation aaaaaaaaaaaa: NR bounce 25.0 / web 75.0" in text
    assert "2 appear in a logged source response of the run" in text

    assert reach.main([_results_file(db), "1=" + INV, "--db", str(db), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["totals"]["in_source_response"] == 2


def _bad_json(db):
    path = db.parent / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    return str(path)


def test_cli_usage_errors(db):
    for argv in (
        [_results_file(db), "1", "--db", str(db)],                      # not CASE=INV
        [_results_file(db), "99=" + INV, "--db", str(db)],              # unknown case
        [_results_file(db), "1=" + INV, "--db", str(db.parent / "absent.db")],
        [str(db.parent / "absent.json"), "1=" + INV, "--db", str(db)],  # no results file
        [_bad_json(db), "1=" + INV, "--db", str(db)],                   # invalid JSON
    ):
        with pytest.raises(SystemExit) as e:
            reach.main(argv)
        assert e.value.code == 2


def test_database_is_opened_read_only(db):
    conn = reach.open_ro(db)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("DELETE FROM events")
    conn.close()
    assert not (db.parent / "absent.db").exists()   # mode=ro never creates a file
