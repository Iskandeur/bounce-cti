"""eval/demo/WALKTHROUGH.md says only what eval/demo/case02.json holds.

The walkthrough is a public reading guide for a committed snapshot. A guide
that names a node the graph does not have, or a count the file does not give,
sends a reader looking for something that is not on the page. So every
backticked token must be a value of the snapshot (node value, tag, relation,
node type or source), and every count, offset and tag claim is recomputed
from the JSON here.
"""
import json
import re
from collections import Counter
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parents[2] / "eval" / "demo"
DOC = (DEMO_DIR / "WALKTHROUGH.md").read_text(encoding="utf-8")
SNAP = json.loads((DEMO_DIR / "case02.json").read_text(encoding="utf-8"))

NODES = SNAP["graph"]["nodes"]
EDGES = SNAP["graph"]["edges"]
EVENTS = SNAP["events"]
BY_VALUE = {n["value"]: n for n in NODES}
BY_ID = {n["id"]: n for n in NODES}
T0 = EVENTS[0]["_ts"]

# Prose with fenced blocks removed and line breaks folded, so a sentence
# wrapped by the editor still matches.
PROSE = " ".join(re.sub(r"```.*?```", "", DOC, flags=re.S).split())
TICKS = re.findall(r"`([^`]+)`", PROSE)


def _summary() -> dict:
    return BY_VALUE["investigation_summary"]["metadata"]


def _edges(src=None, relation=None, dst=None):
    return [e for e in EDGES
            if (src is None or BY_ID[e["src"]]["value"] == src)
            and (relation is None or e["relation"] == relation)
            and (dst is None or BY_ID[e["dst"]]["value"] == dst)]


def test_values_are_unique_so_a_name_points_at_one_node():
    assert len(BY_VALUE) == len(NODES)


def test_every_backticked_token_is_in_the_snapshot():
    known = set(BY_VALUE)
    known |= {t for n in NODES for t in n.get("tags") or []}
    known |= {e["relation"] for e in EDGES}
    known |= {n["type"] for n in NODES}
    known |= {n["source"] for n in NODES} | {e["source"] for e in EDGES}
    assert TICKS, "the walkthrough names no value at all"
    assert [t for t in TICKS if t not in known] == []


def test_the_guide_names_enough_nodes_to_be_a_visit():
    assert len({t for t in TICKS if t in BY_VALUE}) >= 10


def test_header_facts():
    inv, demo = SNAP["investigation"], SNAP["share"]["demo"]
    assert f"`{inv['seed_value']}`" in PROSE
    assert f'"{demo["label"]}"' in PROSE
    assert f'model "{demo["model"]}"' in PROSE
    # The page shows the run date as the UTC day of created_at.
    from datetime import datetime, timezone
    day = datetime.fromtimestamp(inv["created_at"], timezone.utc).strftime("%Y-%m-%d")
    assert f"run {day}" in PROSE
    minutes = round((EVENTS[-1]["_ts"] - T0) / 60)
    assert f"about {minutes} minutes" in PROSE
    assert EVENTS[0]["kind"] == "agent_starting" and EVENTS[-1]["kind"] == "agent_exit"


def test_counts_table():
    rows = dict(re.findall(r"^\| (nodes|edges|events) \| (\d+) \|$", DOC, flags=re.M))
    assert rows == {"nodes": str(len(NODES)), "edges": str(len(EDGES)),
                    "events": str(len(EVENTS))}
    assert f"Of the {len(NODES)} nodes" in PROSE


def test_nodes_kept_off_the_canvas():
    # Same rule as isAuxReportNode in frontend/src/SharedView.jsx.
    aux = [n["value"] for n in NODES if n["type"] == "report" and (
        n["value"].lower().startswith(("working_hypothesis", "budget_extension"))
        or n["value"].lower() == "lessons_learned")]
    m = re.search(r"Of the \d+ nodes, (\d+) are the agent's working notes \(([^)]*)\)", PROSE)
    assert m and int(m.group(1)) == len(aux)
    assert sorted(re.findall(r"`([^`]+)`", m.group(2))) == sorted(aux)
    assert f"the canvas shows {len(NODES) - len(aux)}." in PROSE


def test_type_counts():
    types = Counter(n["type"] for n in NODES)
    cited = re.search(r"Node types, largest first: ([^.]*)\.", PROSE).group(1)
    pairs = [(int(c), t) for c, t in re.findall(r"(\d+) `([a-z_]+)`", cited)]
    assert len(pairs) >= 3
    assert all(types[t] == c for c, t in pairs)
    # "largest first", and nothing larger left out.
    assert [c for c, _ in pairs] == sorted((c for c, _ in pairs), reverse=True)
    assert max(c for t, c in types.items() if t not in {t for _, t in pairs}) <= pairs[-1][0]
    seed = BY_VALUE[SNAP["investigation"]["seed_value"]]
    assert f"the seed appears as {seed['metadata']['file_name']}." in PROSE


def test_stops_table_offsets():
    rows = re.findall(r"^\| (\d) \| `([^`]+)` \| \+(\d+):(\d\d) \|$", DOC, flags=re.M)
    assert 5 <= len(rows) <= 7
    assert [int(r[0]) for r in rows] == list(range(1, len(rows) + 1))
    for _, value, m, s in rows:
        assert int(BY_VALUE[value]["created_at"] - T0) == int(m) * 60 + int(s), value
    assert rows[0][1] == SNAP["investigation"]["seed_value"]


def test_tag_claims():
    claims = {
        SNAP["investigation"]["seed_value"]: ["seed"],
        "162.0.230.185": ["shared_hosting"],
        "brendysubs.com": ["candidate_c2", "shared_ip_cotenant_unverified", "benign_cleared",
                           "shared_ip_cotenant_resolved", "muddywater"],
        "a4c7b861f9e2e20e5e3bbe867997ef7d97e087ab9e1721fcd0c58375c1d004d3": ["candidate_muddywater"],
    }
    for value, tags in claims.items():
        for tag in tags:
            assert tag in BY_VALUE[value]["tags"], (value, tag)
            assert f"`{tag}`" in PROSE


def test_edge_claims():
    seed = SNAP["investigation"]["seed_value"]
    assert _edges(seed, "communicates_with", "moonzonet.com")
    assert _edges("moonzonet.com", "known_ioc", "threatfox_moonzonet_1832450")
    assert _edges("162.0.230.185", "has_cert", "brendysubs.com")
    assert _edges("brendysubs.com", "registered_at")
    assert _edges("brendysubs.com", "attributed_to", "MuddyWater")
    for lead in ("a4c7b861f9e2e20e5e3bbe867997ef7d97e087ab9e1721fcd0c58375c1d004d3",
                 "05d23916b141418016ecfed520a7d29f5badb94f07de63df984f9f4cd4391228"):
        out = _edges(lead)
        assert [(e["relation"], BY_ID[e["dst"]]["value"]) for e in out] == \
            [("communicates_with", "149.33.7.161")]
        assert not _edges(dst=lead)
    assert BY_VALUE["a4c7b861f9e2e20e5e3bbe867997ef7d97e087ab9e1721fcd0c58375c1d004d3"][
        "metadata"]["names"][0] == "main.py"
    assert {e["source"] for e in _edges(relation="operated_by", dst="MOIS")} == {"otx"}


def test_attribution_figures():
    att = _edges(relation="attributed_to")
    promoted = [e for e in att if e["source"] == "tag_promotion"]
    assert f"Of the {len(att)} `attributed_to` edges, {len(promoted)} come from `tag_promotion`" in PROSE
    assert f"all {len(promoted)} point at this node" in PROSE
    assert {BY_ID[e["dst"]]["value"] for e in promoted} == {"MuddyWater"}
    assert BY_VALUE["MuddyWater"]["source"] == "tag_promotion"
    others = [e for e in att if e["source"] != "tag_promotion"]
    assert len(others) == 1 and BY_ID[others[0]["dst"]]["value"] == "UNC1549"
    assert "no_api_key" in _summary()["gaps_summary"]


def test_report_figures():
    s = _summary()
    assert f"{len(s['key_findings'])} key findings" in PROSE
    assert all(f.get("sources") for f in s["key_findings"])
    assert f"IOC list of {len(s['ioc_list'])} entries" in PROSE
    assert f"{len(s['pivot_suggestions'])} suggested next pivots" in PROSE
    assert s.get("pivots_not_attempted")
    assert any("a4c7b861" in p and "05d23916" in p for p in s["pivot_suggestions"])


def test_no_score_in_the_guide():
    assert "%" not in DOC
    assert not re.search(r"\b(recall|precision|f1|accuracy)\b", DOC, flags=re.I)
    # Outside the quoted values (an IP address is not a figure).
    bare = re.sub(r"`[^`]+`", "", PROSE)
    assert not re.search(r"\b\d+[.,]\d+\b", bare), "a decimal figure reads as a score"


def test_readme_points_to_the_guide():
    assert "WALKTHROUGH.md" in (DEMO_DIR / "README.md").read_text(encoding="utf-8")
