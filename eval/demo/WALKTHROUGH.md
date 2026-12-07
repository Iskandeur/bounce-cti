# Case 2 in two minutes

A reading guide for the static demo (the case02 snapshot in this folder). The
page opens on a graph with no instructions; this says where to click and what
each stop shows. Every value, count and offset below is read from
case02.json, and backend/tests/test_demo_walkthrough.py fails if one of them
stops matching the file. No score is given here: the evaluation figures live
in the README and in EVAL_RESULTS.md, not in a snapshot.

## What you are looking at

One investigation, frozen. The only input was a file hash:

`3df9dcc45d2a3b1f639e40d47eceeafb229f6d9e7f0adcd8f1731af1563ffb90`

The header reads "Eval case 2", run 2026-10-20, model "opus". From the first
timeline line to the agent's exit the run lasted about 23 minutes.

| In the snapshot | Count |
| --- | --- |
| nodes | 51 |
| edges | 73 |
| events | 286 |

Of the 51 nodes, 3 are the agent's working notes (`working_hypothesis`,
`budget_extension_65`, `lessons_learned`) and are not drawn, so the canvas
shows 48. Node types, largest first: 13 `hash`, 8 `report`, 5 `ip`, 4 `jarm`,
4 `threat_actor`. On the canvas a hash is labelled by its file name when the
sources gave one: the seed appears as WebView2.exe.

The right-hand panel has three tabs: Report, Node (click a node first) and
Timeline. Offsets below are counted from the "agent started" line of the
timeline to the moment the node was added to the graph.

## Six stops, in the order of the run

| Stop | Node to click | Added at |
| --- | --- | --- |
| 1 | `3df9dcc45d2a3b1f639e40d47eceeafb229f6d9e7f0adcd8f1731af1563ffb90` | +0:19 |
| 2 | `moonzonet.com` | +1:53 |
| 3 | `brendysubs.com` | +4:08 |
| 4 | `MuddyWater` | +1:13 |
| 5 | `a4c7b861f9e2e20e5e3bbe867997ef7d97e087ab9e1721fcd0c58375c1d004d3` | +18:59 |
| 6 | `investigation_summary` | +9:19 |

**1. The seed.** Click the node tagged `seed`. The Metadata block is what
the first lookups returned: file names, detection labels, and the tag that
gives the first pivot. Nothing else was given to the agent.

**2. The first pivot.** `moonzonet.com` comes from a sample tag on the seed,
and the seed is tied to it by a `communicates_with` edge. The domain is then
checked against a second source: the `known_ioc` edge to
`threatfox_moonzonet_1832450`. This is the pattern to look for across the
graph: a value is added when a source names it, and its Node tab says which
source.

**3. A node that was defused.** Start from `162.0.230.185`, an address named
by a sample tag. It is tagged `shared_hosting`, so what sits next to it is
not evidence by itself. Its TLS certificate named `brendysubs.com`, which
entered the graph as `candidate_c2` and was tagged
`shared_ip_cotenant_unverified`. The agent then read its registration record
(the `registered_at` edge: the domain was registered long before the
campaign) and tagged it `benign_cleared` and `shared_ip_cotenant_resolved`.
The earlier tags are still there, so the node shows the whole decision, not
only its end. One wart to see for yourself: the node also still carries the
`muddywater` tag and its automatic `attributed_to` edge, both left over from
before it was cleared.

**4. The attribution, and what carries it.** `MuddyWater` has source
`tag_promotion`: it was created because the sources tag the samples with that
name, not because an analyst wrote it. Of the 27 `attributed_to` edges, 26
come from `tag_promotion` and all 26 point at this node. They are a consequence of
the tags, not 26 independent pieces of evidence. The one other
`attributed_to` edge goes to `UNC1549` and rests on a single antivirus label
on a single sample. `MOIS` is tied in by `operated_by` edges whose source is
`otx`. The summary node says in its own metadata that the knowledge base
which would normally give a named-actor attribution had no key during this
run (see the gaps summary there), so read the attribution as "what the public
tags and reports say", at the confidence each node shows.

**5. A lead left open.** The node in the table (shown as main.py) is tagged
`candidate_muddywater`. Its only edge is `communicates_with` to
`149.33.7.161`; it has no `attributed_to` edge. The same holds for
`05d23916b141418016ecfed520a7d29f5badb94f07de63df984f9f4cd4391228`. The
report says that address is shared with unrelated samples and lists
confirming or dropping these two as a next step. The run stopped there: the
lead is neither confirmed nor refuted in this snapshot.

**6. The report.** Open the Report tab (or click `investigation_summary`):
the summary, 14 key findings each with the sources it leans on, and an IOC
list of 25 entries. The Node tab of the same node holds what the Report tab
leaves out: the gaps summary, the pivots not attempted, and 8 suggested next
pivots.

Then open Timeline and scroll: tool calls in order, with the agent's short
notes between them.

## What this demo does not show

- It is read-only. Nothing runs when you click; no source is queried from
  the page.
- It is one run. Another run on the same hash would not produce the same
  graph, and one run says nothing about how often the agent is right.
- The model is whatever the snapshot records ("opus" as a label, no version).
- The timeline is reduced: tool results and the model's private reasoning
  are stripped when a snapshot is made (see backend/demo_snapshot.py). The
  registrant's name and email appear only as a placeholder in this file.
- The agent's own retrospective (`lessons_learned`) is in the file but not on
  the canvas.
- Nothing here was re-checked against the sources after the run. Values are
  as the public sources returned them on the run date.
