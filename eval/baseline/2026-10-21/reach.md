# Reach audit of the 2026-10-21 bench

What Bounce-CTI missed on the five fresh cases: was it in an answer of one of
its sources during the run?

Produced by `eval/reach_audit.py` on 2026-12-07, read-only, against the
production event log of the five scored investigations (ids from
[`runs/2026-10-21_46dc9b0/scorecard.md`](../../../runs/2026-10-21_46dc9b0/scorecard.md)):

```bash
python3 eval/reach_audit.py eval/baseline/2026-10-21/results.json \
    2=b898323343ea 3=fb9a9fa590f0 8=e1e251399fb3 9=099e7d56c7d0 12=da273c8f45f0 \
    --db /opt/bounce-cti/data/bounce.db
```

## Result

**23 ground-truth nodes missed by Bounce-CTI over 5 cases: 3 appear in a source
response of the run, 17 were found by the web arm, 2 were named by the agent.**

| Case | Missed | In a source response | Found by the web arm | Named by the agent | CTI calls | Source responses logged | Web tools |
|---|---:|---:|---:|---:|---:|---:|---|
| 2 MuddyWater | 4 | 1 | 4 | 0 | 71 | 269 | none |
| 3 Bumblebee→Akira | 9 | 1 | 9 | 1 | 55 | 248 | none |
| 8 Amadey/StealC GitLab | 4 | 0 | 0 | 0 | 63 | 253 | none |
| 9 Tycoon 2FA | 2 | 0 | 1 | 0 | 62 | 216 | none |
| 12 ClearFake | 4 | 1 | 3 | 1 | 51 | 202 | none |
| **Total** | **23** | **3** | **17** | **2** | 302 | 1188 | |

In all five runs the agent's tool list (131 tools, model `claude-opus-5`) held
no web tool.

## Node by node

Values are the ground-truth keys of `results.json` (`sides.bounce.<case>.nr_missing`).

| Case | Missed node | Web arm found | In a source response | Named by the agent |
|---|---|:---:|:---:|:---:|
| 2 | `domain:uploadfiler` | yes | no | no |
| 2 | `ip:172.86.126.208` | yes | no | no |
| 2 | `ip:116.203.208.186` | yes | no | no |
| 2 | `malware:chaos` | yes | **yes** | no |
| 3 | `domain:opmanager` | yes | **yes** | yes |
| 3 | `domain:ev2sirbd269o5j` | yes | no | no |
| 3 | `domain:angryipscanner` | yes | no | no |
| 3 | `domain:axiscamerastation` | yes | no | no |
| 3 | `domain:ip-scanner` | yes | no | no |
| 3 | `ip:188.40.187.145` | yes | no | no |
| 3 | `ip:172.96.137.160` | yes | no | no |
| 3 | `ip:193.242.184.150` | yes | no | no |
| 3 | `ip:185.174.100.203` | yes | no | no |
| 8 | `ip:185.215.113` | no | no | no |
| 8 | `asn:as51381` | no | no | no |
| 8 | `domain:gitlab.bzctoons.net` | no | no | no |
| 8 | `domain:bzctoons.net` | no | no | no |
| 9 | `kit_fingerprint:turnstile` | no | no | no |
| 9 | `actor:storm-1747` | yes | no | no |
| 12 | `cert_cn:921hapudyqwdvy.com` | no | **yes** | yes |
| 12 | `ip:*yacolo` | yes | no | no |
| 12 | `asn:as203493` | yes | no | no |
| 12 | `tool:keitaro` | yes | no | no |

## What this says, and what it does not

- **20 of the 23 misses never appeared in any tool result of the run.** On this
  bench the gap to the bare model with web access (NR 55.5 against 83.0) is
  mostly one of *reach*: the sources, as queried, did not return those values.
  The web arm found 17 of the 23.
- **3 misses were in a response** (`malware:chaos`, `domain:opmanager`,
  `cert_cn:921hapudyqwdvy.com`). Those are the candidates for a *reading* miss.
  They have not been read in context here: see the first limit below.
- Case 8 is the one where neither arm found the four nodes (NR 50.0 on both sides).

Limits (the same as in the script's docstring):

1. The check is a case-insensitive **substring search** over the logged tool
   results. A short needle such as `chaos` or `opmanager` can match for an
   unrelated reason. The 3 is therefore an upper bound on "the agent was handed
   the node and did not keep it", not a count of it.
2. "Not in a source response" means not in what the sources answered to the
   queries *this run* made. Another pivot or another query might have returned
   it: 20 is not a count of nodes unreachable through these sources.
3. One run per case, five cases. No raw source response is reproduced here.
