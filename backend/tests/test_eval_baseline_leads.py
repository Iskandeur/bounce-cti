"""eval/baseline.py compare --exclude-leads: the comparison's second reading.

eval/scorer.py can score a graph without the credit of unratified context-pool
leads (test_eval_scorer_leads.py). The comparison against the bare model is the
figure the README leads with, so it must be readable the same way. These tests
run offline on synthetic directories and pin three things: the default call is
byte-for-byte what it was, the option reaches the scorer on every side, and its
files never overwrite the default ones.
"""
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("eval_baseline", ROOT / "eval" / "baseline.py")
bl = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = bl
_spec.loader.exec_module(bl)

scorer = bl.scorer
CASE2 = next(c for c in bl.CASES if c["case_id"] == 2)
ACTOR = next(v for t, v in CASE2["gt_nodes"] if t == "actor")
ACTOR_MISSING = f"actor:{ACTOR[:30]}"
NEG_LABEL = "N1"


def _lead_graph(case: dict) -> dict:
    """The seed and one unverified lead whose sentence names the actor: the
    shape ctx_mcp._write_lead leaves in a Bounce-CTI graph."""
    claim = f"this sample is probably {ACTOR}"
    non_ratified = sorted(scorer.LEAD_NON_RATIFIED_TAGS)[0]
    return {"nodes": [
        {"id": "n0", "type": case["seed_type"], "value": case["seed_value"], "tags": ["seed"],
         "metadata": {}, "confidence": 1.0, "source": "seed", "created_at": 0.0},
        {"id": "n1", "type": scorer.LEAD_NODE_TYPE, "value": claim, "tags": [non_ratified],
         "metadata": {"claim": claim, "subject": case["seed_value"],
                      "claim_type": "affiliation", "tier": "context_pool"},
         "confidence": 0.5, "source": "context_pool", "created_at": 1.0},
    ], "edges": []}


def _write(d: Path, graph: dict) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    (d / "graph.json").write_text(json.dumps(graph))
    (d / "transcript.json").write_text(json.dumps({"entries": []}))
    return d


def _run_tree(tmp_path: Path) -> tuple[Path, Path]:
    """One bare arm with a fresh brief, and a Bounce-CTI side holding a lead."""
    out = tmp_path / "run"
    d = _write(out / "memory" / "c02", bl.to_graph(CASE2, {
        "verdict": "malicious", "summary": "s", "attribution": [],
        "indicators": []}))
    (d / "run.json").write_text(json.dumps(
        {"prompt_sha": bl.prompt_sha(bl.build_prompt(CASE2, "memory")), "model": "m"}))
    neg, _, dname = bl.case_for(NEG_LABEL)
    d = _write(out / "memory" / dname, bl.to_graph(neg, {"verdict": "benign", "summary": "s"}))
    (d / "run.json").write_text(json.dumps(
        {"prompt_sha": bl.prompt_sha(bl.build_prompt(neg, "memory")), "model": "m"}))
    bounce = tmp_path / "bounce"
    _write(bounce / "c02", _lead_graph(CASE2))
    _write(bounce / dname, _lead_graph(neg))
    return out, bounce


def test_the_default_reading_is_what_it_was(tmp_path, monkeypatch):
    # Equality with the behaviour before the option: score_dir must call the
    # scorer exactly as it did (no extra keyword), and return what the scorer
    # plus the baseline's own fields gave.
    out, bounce = _run_tree(tmp_path)
    calls = []
    real_case, real_neg = scorer.score_case, scorer.score_negative

    def spy_case(*a, **kw):
        calls.append(("case", len(a), dict(kw)))
        return real_case(*a, **kw)

    def spy_neg(*a, **kw):
        calls.append(("neg", len(a), dict(kw)))
        return real_neg(*a, **kw)

    monkeypatch.setattr(scorer, "score_case", spy_case)
    monkeypatch.setattr(scorer, "score_negative", spy_neg)
    positional = bl.score_dir("2", bounce / "c02")
    explicit = bl.score_dir("2", bounce / "c02", None, exclude_leads=False)
    bl.score_dir(NEG_LABEL, bounce / bl.case_for(NEG_LABEL)[2])
    assert calls == [("case", 2, {}), ("case", 2, {}), ("neg", 2, {})]
    assert positional == explicit
    assert "exclude_leads" not in positional and "leads_excluded" not in positional
    # Same numbers as the scorer called directly, the old way.
    direct = real_case(dict(CASE2), str(bounce / "c02"))
    assert {k: positional[k] for k in direct} == direct
    assert bl.compare(out, bounce, ["2", NEG_LABEL]) == \
        bl.compare(out, bounce, ["2", NEG_LABEL], exclude_leads=False)


def test_the_option_withdraws_the_lead_credit_on_the_bounce_side(tmp_path):
    out, bounce = _run_tree(tmp_path)
    full = bl.compare(out, bounce, ["2", NEG_LABEL])
    strict = bl.compare(out, bounce, ["2", NEG_LABEL], exclude_leads=True)
    # The lead alone made the actor "found"; without its credit it is missing.
    assert ACTOR_MISSING not in full["bounce"]["2"]["nr_missing"]
    assert ACTOR_MISSING in strict["bounce"]["2"]["nr_missing"]
    assert strict["bounce"]["2"]["nr_hits"] == full["bounce"]["2"]["nr_hits"] - 1
    assert strict["bounce"]["2"]["leads_excluded"] == 1
    assert strict["bounce"]["2"]["exclude_leads"] is True
    # The baseline's own derived field follows the stricter scores.
    assert strict["bounce"]["2"]["rec_ungated"] == bl._rec_ungated(strict["bounce"]["2"])
    assert strict["bounce"]["2"]["rec_ungated"] <= full["bounce"]["2"]["rec_ungated"]
    # Restraint is a penalty: the option does not move it.
    assert strict["bounce"][NEG_LABEL]["rst"] == full["bounce"][NEG_LABEL]["rst"]
    assert strict["bounce"][NEG_LABEL]["leads_excluded"] == 1


def test_a_bare_run_has_no_lead_so_its_scores_do_not_move(tmp_path):
    out, bounce = _run_tree(tmp_path)
    full = bl.compare(out, bounce, ["2", NEG_LABEL])["memory"]
    strict = bl.compare(out, bounce, ["2", NEG_LABEL], exclude_leads=True)["memory"]
    for label in ("2", NEG_LABEL):
        s = dict(strict[label])
        assert s.pop("exclude_leads") is True and s.pop("leads_excluded") == 0
        assert s == full[label]


def test_an_off_schema_bare_answer_can_still_carry_a_lead_node(tmp_path):
    """"A bare run writes no lead" holds under the brief's schema, not by
    construction: to_graph copies the model's type / kind as written. Pinned so
    that the docs do not claim more than the code guarantees."""
    for answer in ({"attribution": [{"name": ACTOR, "kind": scorer.LEAD_NODE_TYPE}]},
                   {"indicators": [{"type": scorer.LEAD_NODE_TYPE, "value": ACTOR}]}):
        d = _write(tmp_path / str(len(answer)) / next(iter(answer)),
                   bl.to_graph(CASE2, {"verdict": "malicious", "summary": "s", **answer}))
        assert bl.score_dir("2", d, "memory", exclude_leads=True)["leads_excluded"] == 1


def test_the_noleads_markdown_names_itself_and_its_own_json(tmp_path):
    out, bounce = _run_tree(tmp_path)
    row = bl.compare(out, bounce, ["2"])["memory"]["2"]
    row["run"] = dict(row.get("run") or {}, hosts_read=[],
                      hosts_seen=[f"h{i}.example" for i in range(14)])
    sides = {"web": {"2": row}}
    assert "(+2 more in results.json)" in bl.render_md(sides, ["2"], "t", [])
    md = bl.render_md(sides, ["2"], "t", [], results_name="results_noleads.json")
    assert "(+2 more in results_noleads.json)" in md and "in results.json" not in md


def test_the_cli_writes_the_noleads_files_and_never_the_default_ones(tmp_path, capsys):
    out, bounce = _run_tree(tmp_path)
    argv = ["compare", "--out", str(out), "--bounce", str(bounce), "--write", "2", NEG_LABEL]
    assert bl.main(argv + ["--exclude-leads"]) == 0
    assert not (out / "results.json").exists() and not (out / "results.md").exists()
    doc = json.loads((out / "results_noleads.json").read_text())
    assert doc["meta"]["exclude_leads"] is True
    assert doc["sides"]["bounce"]["2"]["leads_excluded"] == 1
    assert ACTOR_MISSING in doc["sides"]["bounce"]["2"]["nr_missing"]
    md = (out / "results_noleads.md").read_text()
    assert "--exclude-leads" in md and "2 lead node(s) set aside" in md
    assert md.splitlines()[0].endswith(bl.NOLEADS_TITLE_SUFFIX)
    assert "\n\n\n" not in md.split("## ")[0]
    assert "gap between the two readings is a lower bound" in md
    assert md in capsys.readouterr().out
    # Then the default reading: its files appear, the noleads ones are untouched.
    before = {n: (out / n).read_bytes() for n in ("results_noleads.json", "results_noleads.md")}
    assert bl.main(argv) == 0
    plain = json.loads((out / "results.json").read_text())
    assert "exclude_leads" not in plain["meta"]
    assert "exclude_leads" not in plain["sides"]["bounce"]["2"]
    assert ACTOR_MISSING not in plain["sides"]["bounce"]["2"]["nr_missing"]
    assert "--exclude-leads" not in (out / "results.md").read_text()
    assert bl.NOLEADS_TITLE_SUFFIX not in (out / "results.md").read_text()
    assert before == {n: (out / n).read_bytes() for n in before}
    # And back: a second noleads pass leaves the default files as they are.
    default = {n: (out / n).read_bytes() for n in ("results.json", "results.md")}
    assert bl.main(argv + ["--exclude-leads"]) == 0
    assert default == {n: (out / n).read_bytes() for n in default}


def test_the_default_cli_output_is_the_render_of_the_default_comparison(tmp_path, capsys):
    out, bounce = _run_tree(tmp_path)
    labels = ["2", NEG_LABEL]
    assert bl.main(["compare", "--out", str(out), "--bounce", str(bounce), "--note", "n"] + labels) == 0
    expected = bl.render_md(bl.compare(out, bounce, labels), labels,
                            "Bounce-CTI against the same model without it", ["n"])
    assert capsys.readouterr().out == expected + "\n"
    assert not list(out.glob("results*"))


def test_a_stale_brief_still_blocks_the_noleads_files(tmp_path):
    out, bounce = _run_tree(tmp_path)
    (out / "memory" / "c02" / "run.json").write_text(json.dumps({"prompt_sha": "000000000000"}))
    assert bl.main(["compare", "--out", str(out), "--bounce", str(bounce), "--write",
                    "--exclude-leads", "2"]) == 1
    assert not list(out.glob("results*"))
