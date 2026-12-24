"""A cited source must have been queried in this investigation and its recorded
answer must contain the value (backend/citation.py); else the node is a lead.

Regression: an indicator invented under ``source="virustotal"`` (the
``bank.example`` case) used to enter the graph as a fact and reach the blocklist.
"""
import importlib
import json

import pytest

from backend import citation

INV = "inv-citation"


@pytest.fixture
def gm(tmp_path, monkeypatch):
    """graph_mcp bound to a throwaway DB, with a hash seed."""
    monkeypatch.setenv("BOUNCE_INV_ID", INV)
    db = tmp_path / "test.db"
    monkeypatch.setenv("BOUNCE_DB_PATH", str(db))
    from backend import config, graph_store
    monkeypatch.setattr(config, "DB_PATH", db, raising=False)
    monkeypatch.setattr(graph_store, "DB_PATH", db, raising=False)
    graph_store.init_db()
    with graph_store.conn() as c:
        c.execute(
            "INSERT INTO investigations(id, seed_type, seed_value, status, created_at, vertical) "
            "VALUES (?,?,?,?,?,?)", (INV, "domain", "bank.example", "running", 0.0, "cti"))
    from backend.mcp_servers import graph_mcp
    importlib.reload(graph_mcp)
    monkeypatch.setattr(graph_mcp, "INV_ID", INV)
    monkeypatch.setattr(citation, "_RESULT_WAIT_S", 0.0)
    return graph_mcp


def _tool_call(tool, args, answer, call_id):
    """Log a source call and its answer the way agent_runner does."""
    from backend import graph_store
    with graph_store.conn() as c:
        for kind, msg in (
            ("agent_assistant", {"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": call_id, "name": tool, "input": args}]}}),
            ("agent_user", {"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": call_id,
                 "content": [{"type": "text", "text": json.dumps(answer)}]}]}}),
        ):
            c.execute("INSERT INTO events(investigation_id, kind, payload, created_at) "
                      "VALUES (?,?,?,0)", (INV, kind, json.dumps({"kind": kind, "msg": msg})))


def _node(type_, value):
    from backend import graph_store
    for n in graph_store.list_nodes_of_type(INV, type_):
        if n["value"] == value:
            return n
    return None


def _exports():
    from backend import action_exports, graph_store, stix_export
    g = graph_store.get_graph(INV)
    for n in g["nodes"]:
        for k in ("metadata", "tags"):
            if isinstance(n.get(k), str):
                n[k] = json.loads(n[k] or ("{}" if k == "metadata" else "[]"))
    blocklist = action_exports.render_blocklist(g["nodes"], "plain")
    bundle = stix_export.build_stix_bundle(
        g["nodes"], g["edges"], {"seed_type": "domain", "seed_value": "bank.example"}, INV)
    return blocklist, json.dumps(bundle)


# ── The bank.example regression ────────────────────────────────────────────

def test_invented_virustotal_indicator_is_a_lead_and_never_exported(gm):
    _tool_call("mcp__cti__virustotal_domain", {"domain": "bank.example"},
               {"data": {"attributes": {"last_dns_records": [
                   {"type": "A", "value": "198.51.100.10"}]}}}, "t1")
    gm._add_node_impl(type="ip", value="198.51.100.10", source="virustotal", confidence=0.9)
    gm._add_node_impl(type="domain", value="secure-bank.example", source="virustotal",
                      confidence=0.9, tags=["phishing", "malicious"])

    real = _node("ip", "198.51.100.10")
    fake = _node("domain", "secure-bank.example")
    assert real["metadata"]["citation"]["status"] == "verified"
    assert "unverified" not in real["tags"]
    assert fake["metadata"]["citation"]["status"] == "unverified"
    assert "not in the recorded answer" in fake["metadata"]["citation"]["reason"]
    assert "unverified" in fake["tags"] and fake["confidence"] <= 0.35

    blocklist, stix = _exports()
    assert "198.51.100.10" in blocklist
    assert "secure-bank.example" not in blocklist
    # Only in the report's list of excluded leads, never as an object or pattern.
    objs = [o for o in json.loads(stix)["objects"] if o.get("type") != "report"]
    assert "secure-bank.example" not in json.dumps(objs)
    assert "198.51.100.10" in json.dumps(objs)


def test_a_source_never_queried_does_not_verify(gm):
    gm._add_node_impl(type="domain", value="pay-bank.example", source="urlscan")
    n = _node("domain", "pay-bank.example")
    assert n["metadata"]["citation"]["reason"].startswith("the cited source was not queried")
    assert "unverified" in n["tags"]


def test_the_agent_cannot_write_its_own_citation(gm):
    gm._add_node_impl(type="domain", value="x-bank.example", source="virustotal",
                      metadata={"citation": {"status": "verified"}})
    assert _node("domain", "x-bank.example")["metadata"]["citation"]["status"] == "unverified"


def test_the_seed_is_declared_not_checked(gm):
    gm._add_node_impl(type="domain", value="bank.example", source="agent", tags=["seed"])
    n = _node("domain", "bank.example")
    assert n["metadata"]["citation"]["status"] == "declared"
    assert "unverified" not in n["tags"]


# ── Bypasses: what the agent writes may not make its own value look sourced ──

@pytest.mark.parametrize("source", [
    "user", "User", "analyst", "import", "pdf_import", "sample_import", "seed",
    "mcp__cti__user", "analyst+import", "user, seed",
])
def test_the_agent_cannot_declare_its_node_user_input(gm, source):
    """Only the server may record a user / import / seed origin: from the
    agent, such a `source` is no citation, the node is a lead."""
    gm._add_node_impl(type="ip", value="192.0.2.1", source=source, confidence=0.9)
    n = _node("ip", "192.0.2.1")
    assert n["metadata"]["citation"]["status"] == "unverified"
    assert "server" in n["metadata"]["citation"]["reason"]
    assert "unverified" in n["tags"] and n["confidence"] <= 0.35
    assert "192.0.2.1" not in _exports()[0]


def test_the_agent_cannot_declare_an_attribution(gm):
    gm.add_edge("domain", "bank.example", "threat_actor", "FIN7", "attributed_to",
                evidence="the analyst said so", source="analyst")
    from backend import graph_store
    e = graph_store.get_graph(INV)["edges"][0]
    assert citation.is_lead_edge(e) and e["confidence"] <= 0.35


def test_a_node_the_server_wrote_is_not_downgraded_by_the_check(gm):
    """What an import or the user adds is written by the server (no citation):
    the agent then looking it up and citing the lookup verifies it."""
    from backend import graph_store
    graph_store.add_node(INV, "domain", "imported.example", source="pdf_import")
    _tool_call("mcp__cti__virustotal_domain", {"domain": "imported.example"},
               {"data": {"id": "imported.example"}}, "s1")
    gm._add_node_impl(type="domain", value="imported.example", source="virustotal")
    assert _node("domain", "imported.example")["metadata"]["citation"]["status"] == "verified"


def test_an_unsourced_rewrite_does_not_downgrade_a_server_node(gm):
    from backend import graph_store
    graph_store.add_node(INV, "domain", "imported.example", source="pdf_import")
    gm._add_node_impl(type="domain", value="imported.example", source="agent")
    n = _node("domain", "imported.example")
    assert "unverified" not in n["tags"] and "citation" not in n["metadata"]
    assert "imported.example" in _exports()[0]


def test_a_tag_promotion_does_not_downgrade_an_imported_actor(gm):
    from backend import graph_store
    from backend.mcp_servers.graph_mcp import actor_handle_for_tag
    actor = actor_handle_for_tag("muddywater")
    assert actor
    graph_store.add_node(INV, "threat_actor", actor, source="import")
    gm._add_node_impl(type="domain", value="bank.example", source="agent", tags=["muddywater"])
    assert "unverified" not in _node("threat_actor", actor)["tags"]


@pytest.mark.parametrize("then_add", [False, True])
def test_an_edge_written_before_the_seed_does_not_hide_the_seed(gm, then_add):
    gm.add_edge("domain", "bank.example", "ip", "198.51.100.77", "resolves_to", source="dns")
    if then_add:
        gm._add_node_impl(type="domain", value="bank.example", source="agent", tags=["seed"])
    n = _node("domain", "bank.example")
    assert "unverified" not in n["tags"]
    assert n["metadata"]["citation"]["status"] == "declared"


def test_an_ip_inside_a_longer_number_is_not_that_ip():
    answers = {"dns_resolve": [{"input": "", "text": "11.2.3.45, x_11_2_3_45.exe"}]}
    assert citation.check_against(answers, "ip", "1.2.3.4", "dns")["status"] == "unverified"
    assert citation.check_against(answers, "ip", "11.2.3.45", "dns")["status"] == "verified"


def test_an_echo_of_the_agents_own_query_does_not_verify(gm):
    """A lookup that answers with its own query ("not found: x") proves
    nothing about x: an invented value queried once is still a lead."""
    _tool_call("mcp__cti__virustotal_domain", {"domain": "invented-bank.example"},
               {"error": "NotFoundError", "message": "Domain invented-bank.example not found"},
               "e1")
    _tool_call("mcp__cti__urlscan_search", {"q": "domain:invented-bank.example"},
               {"query": "domain:invented-bank.example", "results": []}, "e2")
    gm._add_node_impl(type="domain", value="invented-bank.example",
                      source="virustotal,urlscan", confidence=0.9)
    n = _node("domain", "invented-bank.example")
    assert n["metadata"]["citation"]["status"] == "unverified"
    assert "echo" in n["metadata"]["citation"]["reason"]
    assert "invented-bank.example" not in _exports()[0]
    # Once an answer to another query names it, the echo may cite it.
    _tool_call("mcp__cti__crtsh_subdomains", {"domain": "bank.example"},
               {"subdomains": ["invented-bank.example"]}, "e3")
    gm._add_node_impl(type="domain", value="invented-bank.example", source="virustotal")
    n = _node("domain", "invented-bank.example")
    assert n["metadata"]["citation"]["status"] == "verified"
    assert "unverified" not in n["tags"]


@pytest.mark.parametrize("source", ["c", "cr", "web", "virus", "s"])
def test_a_truncated_source_name_does_not_designate_a_tool(source):
    res = {"crtsh_subdomains": ["a.bank.example"], "censys_search": ["a.bank.example"],
           "website_extract": ["a.bank.example"], "virustotal_domain": ["a.bank.example"],
           "shodan_host": ["a.bank.example"]}
    out = citation.check_against(res, "domain", "a.bank.example", source)
    assert out["status"] == "unverified", out
    for whole in ("crtsh", "crtsh_subdomains", "website_extract", "VirusTotal", "shodan"):
        assert citation.check_against(res, "domain", "a.bank.example", whole)["status"] == "verified"


def test_an_attribution_read_in_an_answer_about_something_else_is_a_lead(gm):
    """The answer that names the actor must hold the attributed node too: a
    MalwareBazaar answer about one sample does not attribute the seed domain."""
    h = "ef" * 32
    _tool_call("mcp__cti__malwarebazaar_hash", {"hash": h},
               {"sha256_hash": h, "signature": "MuddyWater"}, "a1")
    gm.add_edge("domain", "bank.example", "threat_actor", "MuddyWater", "attributed_to",
                evidence="MalwareBazaar signature", source="malwarebazaar")
    from backend import graph_store
    e = graph_store.get_graph(INV)["edges"][0]
    assert citation.is_lead_edge(e) and "both ends" in e["evidence"]
    gm.add_edge("hash", h, "threat_actor", "MuddyWater", "attributed_to",
                evidence="MalwareBazaar signature", source="malwarebazaar")
    edges = [x for x in graph_store.get_graph(INV)["edges"] if x["src"] != e["src"]]
    assert edges and not citation.is_lead_edge(edges[0])


def test_a_later_checked_write_lifts_the_lead_and_a_weak_one_does_not_downgrade(gm):
    gm._add_node_impl(type="ip", value="203.0.113.5", source="agent")
    assert "unverified" in _node("ip", "203.0.113.5")["tags"]
    _tool_call("mcp__cti__dns_resolve", {"name": "bank.example"}, {"A": ["203.0.113.5"]}, "t2a")
    _tool_call("mcp__cti__shodan_host", {"ip": "203.0.113.5"}, {"ip_str": "203.0.113.5"}, "t2")
    gm._add_node_impl(type="ip", value="203.0.113.5", source="shodan")
    assert "unverified" not in _node("ip", "203.0.113.5")["tags"]
    gm._add_node_impl(type="ip", value="203.0.113.5", source="agent")
    n = _node("ip", "203.0.113.5")
    assert "unverified" not in n["tags"]
    assert n["metadata"]["citation"]["status"] == "verified"


def test_a_tag_is_not_an_attribution(gm):
    _tool_call("mcp__cti__malwarebazaar_hash", {"hash": "ab" * 32},
               {"sha256_hash": "ab" * 32}, "t3")
    gm._add_node_impl(type="hash", value="ab" * 32, source="malwarebazaar",
                      tags=["muddywater"])
    actor = _node("threat_actor", "MuddyWater")
    assert actor is not None and "unverified" in actor["tags"]
    from backend import graph_store
    edges = graph_store.get_graph(INV)["edges"]
    att = [e for e in edges if e["relation"] == "attributed_to"]
    assert att and all(citation.is_lead_edge(e) and e["confidence"] <= 0.35 for e in att)
    assert "attributed-to" not in _exports()[1]


def test_an_attribution_the_source_states_is_kept_and_replaces_the_tag_edge(gm):
    h = "cd" * 32
    _tool_call("mcp__cti__malwarebazaar_hash", {"hash": h},
               {"sha256_hash": h, "signature": "MuddyWater"}, "t4")
    gm._add_node_impl(type="hash", value=h, source="malwarebazaar", tags=["muddywater"])
    gm.add_edge("hash", h, "threat_actor", "MuddyWater", "attributed_to",
                evidence="MalwareBazaar signature", source="malwarebazaar")
    from backend import graph_store
    e = [e for e in graph_store.get_graph(INV)["edges"] if e["relation"] == "attributed_to"][0]
    assert e["source"] == "malwarebazaar" and not citation.is_lead_edge(e)


def test_an_attribution_the_source_does_not_state_is_a_lead_edge(gm):
    _tool_call("mcp__cti__otx_domain", {"domain": "bank.example"}, {"pulses": []}, "t5")
    gm.add_edge("domain", "bank.example", "threat_actor", "FIN7", "attributed_to",
                evidence="looks like FIN7", source="otx")
    from backend import graph_store
    e = graph_store.get_graph(INV)["edges"][0]
    assert citation.is_lead_edge(e) and e["confidence"] <= 0.35


def test_an_edge_stub_is_a_lead_until_a_source_has_it(gm):
    gm.add_edge("domain", "bank.example", "ip", "198.51.100.77", "resolves_to", source="dns")
    assert "unverified" in _node("ip", "198.51.100.77")["tags"]
    _tool_call("mcp__cti__dns_resolve", {"name": "bank.example"}, {"A": ["198.51.100.77"]}, "t6")
    gm._add_node_impl(type="ip", value="198.51.100.77", source="dns")
    assert "unverified" not in _node("ip", "198.51.100.77")["tags"]


def test_an_edge_stub_the_cited_source_returned_is_a_fact(gm):
    _tool_call("mcp__cti__dns_resolve", {"name": "bank.example"}, {"A": ["198.51.100.77"]}, "s1")
    gm.add_edge("domain", "bank.example", "ip", "198.51.100.77", "resolves_to", source="dns")
    n = _node("ip", "198.51.100.77")
    assert "unverified" not in n["tags"]
    assert n["metadata"]["citation"]["status"] == "verified"


@pytest.mark.parametrize("source", ["agent", "virustotal", "user"])
def test_an_edge_stub_its_cited_source_did_not_return_stays_a_lead(gm, source):
    _tool_call("mcp__cti__dns_resolve", {"name": "bank.example"}, {"A": ["198.51.100.77"]}, "s2")
    gm.add_edge("domain", "bank.example", "ip", "198.51.100.77", "resolves_to", source=source)
    assert "unverified" in _node("ip", "198.51.100.77")["tags"]


def test_an_edge_stub_only_echoed_stays_a_lead(gm):
    _tool_call("mcp__cti__dns_resolve", {"name": "made-up.example"},
               {"error": "not found: made-up.example"}, "s3")
    gm.add_edge("domain", "bank.example", "domain", "made-up.example", "related", source="dns")
    assert "unverified" in _node("domain", "made-up.example")["tags"]


def test_a_failed_attribution_does_not_lift_the_actor_stub(gm):
    # The answer names the actor, but not the node attributed.
    _tool_call("mcp__cti__threatfox_search", {"q": "other.example"}, {"actor": "Some Group"}, "s4")
    gm.add_edge("domain", "c2.example", "threat_actor", "Some Group", "attributed_to",
                source="virustotal,threatfox")
    assert "unverified" in _node("threat_actor", "Some Group")["tags"]
    assert "unverified" in _node("domain", "c2.example")["tags"]


# ── The normalisations (pure) ─────────────────────────────────────────────

@pytest.mark.parametrize("type_,value,answer", [
    ("domain", "Bank.Example", "seen: bank.example"),          # case
    ("domain", "bank[.]example", "bank.example"),              # defang in the value
    ("domain", "bank.example", "hxxp://bank[.]example/"),      # defang in the answer
    ("domain", "bücher.example", "xn--bcher-kva.example"),     # IDN → punycode
    ("domain", "xn--bcher-kva.example", "bücher.example"),     # punycode → IDN
    ("ip", "198.51.100.9:8443", '{"ip": "198.51.100.9"}'),     # port
    ("url", "https://bank.example/login", "host bank.example"),  # URL → host
    ("domain", "bank.example", '"tags": ["bank-example"]'),    # abuse.ch tag form
    ("ip", "198.51.100.9", '"file_name": "x_198_51_100_9_8443_w32.exe"'),  # IP in a file name
    ("url", "http://bank.example/a/b", '"url": "http:\\/\\/bank.example\\/a\\/b"'),
    ("asn", "AS64500", '{"asn": 64500}'),                      # AS prefix
    ("country", "NL", '{"country": "NL"}'),                    # 2-letter code, as a token
])
def test_normalised_forms_match(type_, value, answer):
    out = citation.check_against({"virustotal_domain": [answer]}, type_, value, "VirusTotal")
    assert out["status"] == "verified", out


def test_aliases_and_lists_of_sources():
    res = {"rdap_domain": ["bank.example registrant"], "dns_resolve": ["nothing"]}
    assert citation.check_against(res, "domain", "bank.example", "rdap,dns")["status"] == "verified"
    assert citation.check_against(res, "domain", "bank.example", "whois")["status"] == "verified"
    assert citation.check_against(res, "domain", "bank.example", "agent")["status"] == "unverified"
    assert citation.check_against(res, "domain", "bank.example", "tag_promotion")["status"] == "unverified"
    assert citation.check_against(res, "domain", "other.example", "rdap")["status"] == "unverified"
