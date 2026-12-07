# Demo snapshots

Each `<name>.json` here is one investigation frozen for the static demo
(`cd frontend && npm run build:demo` → `frontend/dist-demo/`, `?case=<name>`
picks one, otherwise the first by name). What a snapshot holds and leaves out:
`backend/demo_snapshot.py`. To look at it, serve the build:
`python3 -m http.server 8000 --bind 127.0.0.1 --directory frontend/dist-demo`,
then http://127.0.0.1:8000/. A double-clicked `index.html` stays on a hint:
browsers refuse its scripts and the snapshot fetch on `file://`.
What to look at once it is open, in two minutes: [WALKTHROUGH.md](WALKTHROUGH.md) (case 2).

## Making one

From the running app, as the investigation's owner (checked against the
server's own secrets):

```bash
curl -s -b cookies.txt \
  "https://<host>/api/investigations/<inv_id>/demo_snapshot?label=Eval%20case%202&forbid=<name>" \
  | python3 -c 'import json,sys; json.dump(json.load(sys.stdin)["snapshot"], sys.stdout, ensure_ascii=False)' \
  > eval/demo/case02.json
```

Or from a database file, with the `.env` of the instance that ran the
investigation (on the production host, as the user that can read it):

```bash
python3 eval/demo_export.py <inv_id> case02 --db data/bounce.db --dotenv .env \
  --label "Eval case 2: one malware hash, no other input" --forbid <name>
```

Both ways replace the name of every `person` node by a placeholder
(`redact_people` in `backend/demo_snapshot.py`), in the node and where the
snapshot repeats it (label, tags, metadata and its keys, edge evidence,
report, timeline): the words in order whatever joins them, with or without
accents or a middle initial, in reverse order, or with the first name as an
initial. The person's addresses go whole: those in its `metadata`
(`email`, `emails`, `mail`), an `email` node an edge ties to it, any address
whose local part spells the name.

What it does not do, so read the file before committing:

- a name the agent only wrote in prose, with no `person` node, is not known
  to it;
- a surname or a nickname on its own stays; a one-word name is only replaced
  where a whole string is that name;
- a name spelled inside a host name, a file name or a URL stays (an
  indicator is not cut in two);
- the rest of what identifies the person stays (certificate serial, sample
  hash, phone, address): the name is masked in this file, the person is not
  made unfindable. Node ids stay too: an id is a hash of the original value,
  which lets someone who already suspects a name confirm it;
- git history keeps any earlier, unredacted version of a committed file.

`--forbid` (repeatable, case-insensitive) is for all of these: any word that
must never appear on a public page. Read every warning before committing: a credential shape in
threat data is usually a phishing URL's own token, but look.

## Which investigation

A run made after 2026-10-15 21:45 UTC (#63): before that, the event log lost
the rest of a phase after the first tool result over 64 KiB, so the timeline of
an older run has holes. `python3 eval/stream_audit.py --db data/bounce.db
--since <run start>` must exit 0 on it.

## Publishing

This repository is public: a committed snapshot is readable by anyone, so run
the checks above before committing, not after. CI re-checks every committed
file (`backend/tests/test_committed_demo_snapshots.py`): a name the demo build
would skip, a field `from_view` strips, an event not in its reduced form, an
edge pointing outside the graph, a `person` node that is not a placeholder, a name `redact_people` would
still replace, the original value of a `person` node found back by its id
(a placeholder put by hand with the name left elsewhere), or a secret of the
CI environment fails the gate. The gate cannot see another spelling of a name
whose node already carries a placeholder. With several snapshots, the page shows a case picker. The page itself goes up only
when `.github/workflows/demo-pages.yml` is run by hand (GitHub Pages).
