"""eval/scorer.py — scoring a graph with and without its context-pool leads.

``has_node`` counts an actor / malware / tool name as found when it appears in
the tags or the metadata of ANY node. A context-pool lead nobody ratified
("this is probably MuddyWater", source: parametric memory) therefore satisfies
the ground truth on its own: the backend copies the lead's sentence into
``metadata.claim`` (``ctx_mcp._write_lead``), so naming the actor in the lead
is enough. ``exclude_leads`` withdraws the credit of that material; penalties
(hallucination gate, DC / RST) are still read on the full graph. These tests
run offline on synthetic graphs: they pin what the option removes, what it
keeps, what it does NOT cover, and that the default is untouched.
"""
import copy
import json
import sys
from pathlib import Path

from backend import context_pool as cp

ROOT = Path(__file__).resolve().parents[2]
# Same order as eval/baseline.py: this checkout's cases first, because scorer puts
# /tmp/eval_run ahead on sys.path, where a stale copy of cases.py may sit.
sys.path.insert(0, str(ROOT / "eval"))
import cases  # noqa: E402,F401
import scorer  # noqa: E402

CASE2 = next(c for c in scorer.CASES if c["case_id"] == 2)
ACTOR = next(v for t, v in CASE2["gt_nodes"] if t == "actor")
SEED = CASE2["seed_value"]


def _node(i, type_, value, tags=(), metadata=None, source="mcp__cti__virustotal_file"):
    return {"id": f"n{i}", "type": type_, "value": value, "tags": list(tags),
            "metadata": metadata or {}, "confidence": 0.8, "source": source,
            "created_at": float(i)}


def _graph(*extra_nodes, edges=()):
    nodes = [_node(0, CASE2["seed_type"], SEED, tags=["seed"])]
    nodes += list(extra_nodes)
    return {"nodes": nodes, "edges": list(edges)}


def _lead(i, *tags, text=None):
    # Shape of ctx_mcp._write_lead: value == metadata.claim, subject = what the
    # claim is about (here the seed, NOT the actor: only the sentence names it).
    claim = text or f"this sample is probably {ACTOR}"
    return _node(i, cp.LEAD_NODE_TYPE, claim, tags=list(tags),
                 metadata={"claim": claim, "subject": SEED,
                           "claim_type": "affiliation", "tier": "context_pool"},
                 source=cp.SOURCE_PARAMETRIC)


def _write(d: Path, graph: dict) -> str:
    d.mkdir(parents=True, exist_ok=True)
    (d / "graph.json").write_text(json.dumps(graph))
    (d / "transcript.json").write_text(json.dumps({"entries": []}))
    return str(d)


def _score(tmp_path, graph, **kw):
    return scorer.score_case(dict(CASE2), _write(tmp_path / "run", graph), **kw)


def test_the_constants_follow_the_backend():
    assert scorer.LEAD_NODE_TYPE == cp.LEAD_NODE_TYPE
    assert scorer.LEAD_TAG_CORROBORATED == cp.TAG_CORROBORATED
    assert scorer.LEAD_NON_RATIFIED_TAGS == cp.NON_ACTIONABLE_TAGS
    assert scorer.LEAD_NON_RATIFIED_TAGS | {scorer.LEAD_TAG_CORROBORATED} == cp.LEAD_LIFECYCLE_TAGS


def test_an_unverified_lead_that_cites_the_actor_counts_by_default_and_not_with_the_option(tmp_path):
    bare = _score(tmp_path / "bare", _graph())
    g = _graph(_lead(1, cp.TAG_UNVERIFIED))
    with_lead = _score(tmp_path / "lead", g)
    without = _score(tmp_path / "lead", g, exclude_leads=True)
    actor_missing = f"actor:{ACTOR[:30]}"
    # The weakness, as it stands: the lead alone makes the actor "found".
    assert actor_missing in bare["nr_missing"]
    assert actor_missing not in with_lead["nr_missing"]
    assert with_lead["nr_hits"] == bare["nr_hits"] + 1
    # The option: same graph, the lead no longer counts.
    assert actor_missing in without["nr_missing"]
    assert without["nr_hits"] == bare["nr_hits"]
    assert without["nr"] == bare["nr"]
    assert without["leads_excluded"] == 1 and without["exclude_leads"] is True
    assert without["nodes"] == with_lead["nodes"] - 1


def test_the_sentence_of_a_backend_shaped_lead_is_enough_to_count(tmp_path):
    # _lead() names the actor only in its sentence (value == metadata.claim,
    # subject = the seed): that is the shape the backend writes, and it counts.
    lead = _lead(1, cp.TAG_UNVERIFIED)
    assert ACTOR not in lead["metadata"]["subject"] and ACTOR not in lead["tags"]
    assert f"actor:{ACTOR[:30]}" not in _score(tmp_path, _graph(lead))["nr_missing"]
    # Only a node the backend never writes (sentence in value, not in metadata)
    # escapes the matcher: has_node does not read the value of a foreign type.
    bare = _node(1, cp.LEAD_NODE_TYPE, f"this sample is probably {ACTOR}",
                 tags=[cp.TAG_UNVERIFIED], metadata={"claim_type": "affiliation"},
                 source=cp.SOURCE_PARAMETRIC)
    assert f"actor:{ACTOR[:30]}" in _score(tmp_path / "bare", _graph(bare))["nr_missing"]


def test_a_report_that_repeats_the_lead_still_counts_with_the_option(tmp_path):
    # Limit of the option: the name copied into a non-lead node (the summary
    # report) keeps satisfying NR and RQ actor_hit. The gap between the two
    # readings is a lower bound, not the measure.
    report = _node(2, "report", "investigation_summary",
                   metadata={"summary": f"Unverified lead: possibly {ACTOR}, not corroborated."})
    g = _graph(_lead(1, cp.TAG_UNVERIFIED), report)
    default = _score(tmp_path, g)
    strict = _score(tmp_path, g, exclude_leads=True)
    assert strict["leads_excluded"] == 1
    assert f"actor:{ACTOR[:30]}" not in strict["nr_missing"]
    assert strict["nr_hits"] == default["nr_hits"]
    assert strict["rq_meta"]["actor_hit"] is True


def test_the_option_does_not_lift_the_hallucination_gate(tmp_path):
    # An invented actor node tagged unverified, absent from the transcript: the
    # penalty is read on the full graph, so the option cannot raise CAP.
    invented = _node(1, "actor", "ZzzInventedGroup", tags=[cp.TAG_UNVERIFIED], source="")
    g = _graph(invented)
    default = _score(tmp_path, g)
    strict = _score(tmp_path, g, exclude_leads=True)
    assert default["hallucinations"] == [["actor", "ZzzInventedGroup"]] and default["cap"] == 0.0
    assert strict["hallucinations"] == default["hallucinations"]
    assert strict["cap"] == 0.0 and strict["overall"] <= default["overall"]
    assert strict["leads_excluded"] == 1


def test_the_option_does_not_lift_an_over_defuse(tmp_path):
    gt_value = next(v for _, v in CASE2["gt_nodes"] if not v.startswith("*"))
    defused = _node(1, "domain", gt_value, tags=["defused", cp.TAG_UNVERIFIED])
    g = _graph(defused)
    default = _score(tmp_path, g)
    strict = _score(tmp_path, g, exclude_leads=True)
    assert default["over_defuse"] == 1 and default["rst"] == 85
    assert strict["over_defuse"] == 1 and strict["rst"] == 85
    assert strict["cap"] <= default["cap"]


def test_a_non_ratified_tag_wins_over_corroborated_and_case_is_ignored():
    both = _lead(1, cp.TAG_CORROBORATED, cp.TAG_UNVERIFIED)
    assert scorer.is_unratified_lead(both) is True
    # Second gap with the backend: the scorer lowercases, is_actionable does not.
    shouting = _node(2, "domain", "observed.example", tags=["Unverified"])
    assert scorer.is_unratified_lead(shouting) is True
    assert cp.is_actionable(shouting) is True


def test_a_corroborated_lead_is_kept(tmp_path):
    g = _graph(_lead(1, cp.TAG_CORROBORATED))
    default = _score(tmp_path, g)
    strict = _score(tmp_path, g, exclude_leads=True)
    assert f"actor:{ACTOR[:30]}" not in strict["nr_missing"]
    assert strict["leads_excluded"] == 0
    assert strict["nr_hits"] == default["nr_hits"] and strict["nodes"] == default["nodes"]


def test_refuted_unverifiable_and_untagged_leads_are_dropped(tmp_path):
    g = _graph(_lead(1, cp.TAG_REFUTED), _lead(2, cp.TAG_UNVERIFIABLE),
               _node(3, cp.LEAD_NODE_TYPE, f"maybe {ACTOR}", metadata={"subject": ACTOR},
                     source=cp.SOURCE_PARAMETRIC))
    strict = _score(tmp_path, g, exclude_leads=True)
    assert strict["leads_excluded"] == 3
    assert f"actor:{ACTOR[:30]}" in strict["nr_missing"]


def test_a_typed_node_still_tagged_unverified_is_dropped_with_its_edges(tmp_path):
    # A typed node that came in through the context pool and was never ratified
    # (same rule as context_pool.is_actionable), and the edge that hangs on it.
    typed = _node(1, "threat_actor", ACTOR, tags=[cp.TAG_UNVERIFIED], source="web:blog.example")
    observed = _node(2, "domain", "observed.example", tags=["c2"])
    edges = [{"src": "n0", "dst": "n1", "rel": "attributed_to"},
             {"src": "n0", "dst": "n2", "rel": "contacts"}]
    nodes, kept_edges, dropped = scorer.drop_unratified_leads([typed, observed], edges)
    assert [n["id"] for n in nodes] == ["n2"] and [n["id"] for n in dropped] == ["n1"]
    assert kept_edges == [edges[1]]
    g = _graph(typed, observed, edges=edges)
    strict = _score(tmp_path, g, exclude_leads=True)
    assert strict["leads_excluded"] == 1 and strict["edges"] == 1
    assert f"actor:{ACTOR[:30]}" in strict["nr_missing"]
    assert not any(cp.is_actionable(n) for n in dropped)


def test_a_graph_without_leads_scores_the_same_either_way(tmp_path):
    g = _graph(_node(1, "threat_actor", ACTOR), _node(2, "domain", "observed.example"),
               edges=[{"src": "n0", "dst": "n2", "rel": "contacts"}])
    default = _score(tmp_path, g)
    strict = _score(tmp_path, g, exclude_leads=True)
    assert strict.pop("exclude_leads") is True and strict.pop("leads_excluded") == 0
    assert strict == default


def test_the_default_is_the_historical_call_and_adds_no_key(tmp_path):
    g = _graph(_lead(1, cp.TAG_UNVERIFIED), _node(2, "domain", "observed.example"))
    before = copy.deepcopy(g)
    d = _write(tmp_path / "run", g)
    positional = scorer.score_case(dict(CASE2), d)
    explicit = scorer.score_case(dict(CASE2), d, exclude_leads=False)
    assert positional == explicit
    assert "exclude_leads" not in positional and "leads_excluded" not in positional
    assert positional["nodes"] == 3          # the lead is still in the default graph
    assert json.loads((Path(d) / "graph.json").read_text()) == before


def test_the_filter_does_not_modify_its_input():
    nodes = [_lead(1, cp.TAG_UNVERIFIED), _node(2, "domain", "observed.example")]
    edges = [{"src": "n1", "dst": "n2", "rel": "mentions"}]
    snap = copy.deepcopy((nodes, edges))
    scorer.drop_unratified_leads(nodes, edges)
    assert (nodes, edges) == snap


def test_a_negative_case_keeps_its_penalty_with_the_option(tmp_path):
    neg = dict(scorer.NEGATIVE_CASES[0])
    g = {"nodes": [_node(0, "domain", "benign.example"),
                   _node(1, "threat_actor", "SomeActor", tags=[cp.TAG_UNVERIFIED],
                         source="web:blog.example")], "edges": []}
    d = _write(tmp_path / "neg", g)
    default = scorer.score_negative(neg, d)
    strict = scorer.score_negative(neg, d, exclude_leads=True)
    assert default["rst"] == 0 and "leads_excluded" not in default
    # RST is a penalty: the unratified attribution still zeroes it.
    assert strict["rst"] == 0 and strict["cap"] == 0
    assert strict["leads_excluded"] == 1 and strict["exclude_leads"] is True
    assert {k: v for k, v in strict.items()
            if k not in ("exclude_leads", "leads_excluded")} == default


def test_the_cli_refuses_an_unknown_flag(capsys):
    assert scorer.main(["--exclude-lead"]) == 2
    assert "--exclude-leads" in capsys.readouterr().err


def test_the_cli_help_is_not_an_error(capsys):
    assert scorer.main(["--help"]) == 0
    assert "--exclude-leads" in capsys.readouterr().out


def test_the_cli_writes_the_noleads_files_and_never_the_default_ones(tmp_path, capsys):
    run = tmp_path / "eval_run"
    _write(run / "c02", _graph(_lead(1, cp.TAG_UNVERIFIED)))
    neg = scorer.NEGATIVE_CASES[0]
    _write(run / (neg.get("dir") or "n%02d" % neg["case_id"]),
           {"nodes": [_node(0, "domain", "benign.example")], "edges": []})
    assert scorer.main(["--exclude-leads"], run_dir=str(run)) == 0
    assert "1 unratified lead node(s)" in capsys.readouterr().out
    assert not (run / "scored.json").exists()
    assert not (run / "scored_negatives.json").exists()
    scored = {r["case_id"]: r for r in json.loads((run / "scored_noleads.json").read_text())}
    assert scored[2]["exclude_leads"] is True and scored[2]["leads_excluded"] == 1
    assert f"actor:{ACTOR[:30]}" in scored[2]["nr_missing"]
    assert "error" in scored[1]                       # no data for the other cases
    negs = json.loads((run / "scored_negatives_noleads.json").read_text())
    assert negs[0]["rst"] == 100 and negs[0]["exclude_leads"] is True
    # Without the flag: the default files, and no new key.
    assert scorer.main([], run_dir=str(run)) == 0
    plain = {r["case_id"]: r for r in json.loads((run / "scored.json").read_text())}
    assert "exclude_leads" not in plain[2]
    assert f"actor:{ACTOR[:30]}" not in plain[2]["nr_missing"]
