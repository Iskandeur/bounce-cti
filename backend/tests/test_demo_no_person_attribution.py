"""A published demo snapshot (eval/demo/*.json) never attributes a person.

The repository is public and every snapshot under eval/demo/ is published on
the static demo. A `person` node in an investigation is an RDAP registrant, a
code-signing subject or an officer: a name that may be stolen, forged or simply
wrong. A demo must not tie one to a threat actor, nor show an attribution whose
only basis is a tag the agent wrote itself (`tag_promotion`).
"""
import json
from pathlib import Path

import pytest

from backend.pivot_mapping import ACTOR_HANDLES

DEMO_DIR = Path(__file__).resolve().parents[2] / "eval" / "demo"
SNAPSHOTS = sorted(DEMO_DIR.glob("*.json"))

_PERSONA_TAGS = {"operator_persona", "false_persona", "operator"}
_ATTRIBUTION_RELATIONS = {"attributed_to", "operated_by", "uses_kit"}


def _graph(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    g = data.get("graph") or {}
    return g.get("nodes") or [], g.get("edges") or []


def person_attribution_problems(nodes, edges):
    by_id = {n["id"]: n for n in nodes}
    problems = []
    for n in nodes:
        if n.get("type") != "person":
            continue
        tags = {str(t).lower() for t in n.get("tags") or []}
        hit = (tags & set(ACTOR_HANDLES)) | (tags & _PERSONA_TAGS)
        if hit:
            problems.append(f"person node {n['id']} tagged {sorted(hit)}")
    for e in edges:
        ends = [by_id.get(e.get("src")), by_id.get(e.get("dst"))]
        types = {x.get("type") for x in ends if x}
        if "person" in types and "threat_actor" in types:
            problems.append(f"edge {e.get('id')} ties a person to a threat_actor")
    return problems


def tag_only_attributions(nodes, edges):
    return [
        e.get("id") for e in edges
        if e.get("relation") in _ATTRIBUTION_RELATIONS
        and (e.get("source") == "tag_promotion"
             or str(e.get("evidence") or "").startswith("tag '"))
    ]


def test_there_is_a_demo_to_check():
    assert SNAPSHOTS, "eval/demo/ holds no snapshot: the checks below would pass on nothing"


@pytest.mark.parametrize("path", SNAPSHOTS, ids=lambda p: p.name)
def test_no_person_is_attributed(path):
    nodes, edges = _graph(path)
    assert person_attribution_problems(nodes, edges) == []


@pytest.mark.parametrize("path", SNAPSHOTS, ids=lambda p: p.name)
def test_no_attribution_rests_on_a_tag_alone(path):
    nodes, edges = _graph(path)
    assert tag_only_attributions(nodes, edges) == []


def test_the_checks_catch_what_they_are_for():
    nodes = [
        {"id": "p", "type": "person", "value": "x", "tags": ["muddywater"]},
        {"id": "a", "type": "threat_actor", "value": "MuddyWater", "tags": []},
        {"id": "h", "type": "hash", "value": "y", "tags": []},
    ]
    edges = [
        {"id": "e1", "src": "p", "dst": "a", "relation": "attributed_to",
         "evidence": "tag 'muddywater'", "source": "tag_promotion"},
        {"id": "e2", "src": "h", "dst": "a", "relation": "attributed_to",
         "evidence": "tag 'muddywater'", "source": "tag_promotion"},
    ]
    assert len(person_attribution_problems(nodes, edges)) == 2
    assert tag_only_attributions(nodes, edges) == ["e1", "e2"]
