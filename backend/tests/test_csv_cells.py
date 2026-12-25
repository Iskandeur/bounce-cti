"""CSV exports: every cell is text for a spreadsheet, whatever the graph holds."""
import csv
import io

import pytest


@pytest.fixture
def gs(tmp_path, monkeypatch):
    from backend import config, graph_store
    path = tmp_path / "test.db"
    monkeypatch.setattr(config, "DB_PATH", path, raising=False)
    monkeypatch.setattr(graph_store, "DB_PATH", path, raising=False)
    graph_store.init_db()
    return graph_store


STARTS = ("=", "+", "-", "@", "\t", "\r", "\n")


def test_observables_csv(gs):
    from backend.stix_export import generate_csv
    inv = gs.create_investigation("domain", "example.com", user_id=1)
    for start in STARTS:
        gs.add_node(inv, "domain", f"{start}1+1", {}, source="rdap", tags=["@tag", "plain"])
    gs.add_node(inv, "domain", "example.com", {"country": "FR"}, source="rdap")
    rows = list(csv.DictReader(io.StringIO(generate_csv(inv), newline="")))
    assert len(rows) == len(STARTS) + 1
    assert not [v for r in rows for v in r.values() if v.startswith(STARTS)]
    assert {r["value"] for r in rows} == {f"'{s}1+1" for s in STARTS} | {"example.com"}
    plain = next(r for r in rows if r["value"] == "example.com")
    assert plain["description"] == "country=FR" and plain["confidence"] == "80"
    assert "'@tag;plain" in {r["labels"] for r in rows}


def test_blocklist_csv():
    from backend.action_exports import render_blocklist
    nodes = [{"type": t, "value": v, "tags": []} for t, v in (
        ("ip", "192.0.2.1"), ("domain", "=1+1"), ("url", "http://example.com/a,=1+1"),
        ("url", 'http://example.com/"b"'))]
    rows = list(csv.reader(io.StringIO(render_blocklist(nodes, "csv"), newline="")))
    assert rows == [["type", "value"], ["ip", "192.0.2.1"], ["domain", "'=1+1"], ["domain", "example.com"],
                    ["url", 'http://example.com/"b"'], ["url", "http://example.com/a,=1+1"]]
