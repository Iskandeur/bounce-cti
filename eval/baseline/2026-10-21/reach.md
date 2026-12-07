# Reach audit of the 2026-10-21 bench

What Bounce-CTI missed on the five fresh cases: was it in a logged answer of one
of its sources during the run?

Produced by `eval/reach_audit.py` on 2026-12-07, read-only, against the
production event log of the five scored investigations (ids from
[`runs/2026-10-21_46dc9b0/scorecard.md`](../../../runs/2026-10-21_46dc9b0/scorecard.md)):

```bash
python3 eval/reach_audit.py eval/baseline/2026-10-21/results.json \
    2=b898323343ea 3=fb9a9fa590f0 8=e1e251399fb3 9=099e7d56c7d0 12=da273c8f45f0 \
    --db /opt/bounce-cti/data/bounce.db
```

## Result

**23 ground-truth nodes missed by Bounce-CTI over 5 cases: 2 appear in a logged
source response of the run, 17 were found by the web arm, 1 was named by the
agent, 1 is the seed of its investigation (not counted). 9 source responses
were too large to be logged and were not searched.**

Read in context, only one of the 2 is a real candidate (see below). And the
remaining 20 are *absent from the logged responses*, which is weaker than
"never returned by the sources": see "Not searched".

| Case | Missed | In a logged source response | Found by the web arm | Named by the agent | Seed echo | CTI calls | Source responses logged | Of which too large, not searched |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 MuddyWater | 4 | 1 | 4 | 0 | 0 | 71 | 71 | 2 |
| 3 Bumblebee→Akira | 9 | 1 | 9 | 1 | 0 | 55 | 55 | 3 |
| 8 Amadey/StealC GitLab | 4 | 0 | 0 | 0 | 0 | 63 | 63 | 2 |
| 9 Tycoon 2FA | 2 | 0 | 1 | 0 | 0 | 62 | 62 | 1 |
| 12 ClearFake | 4 | 0 | 3 | 0 | 1 | 51 | 51 | 1 |
| **Total** | **23** | **2** | **17** | **1** | **1** | 302 | 302 | 9 |

A "source response" is the result of a `mcp__cti__*` call. The 881 other tool
results of these runs (the agent's own graph tools `mcp__graph__*`, and
`ToolSearch`) are left out: they echo what the agent itself wrote.

In all five runs the agent's tool list (131 tools, model `claude-opus-5`) held
no general-purpose web search tool (`WebSearch`, `WebFetch`, `mcp__ctx__*`).
The CTI tool list does include tools that fetch from the web
(`mcp__cti__website_extract`, `mcp__cti__urlscan_search`, `urlscan_result`):
`website_extract` was called 0 times in the five runs, the urlscan tools 5 times
(cases 8, 9 and 12).

## Not searched

When a source returns more than the agent's token limit, the event log keeps
only a size notice, not the content. Nine source responses are in that state,
about 5.3 million characters in total, and this audit could not look inside:

| Case | Tool | Characters returned |
|---|---|---:|
| 2 | `netlas_jarm` | 1,515,827 |
| 2 | `criminalip_ip` | 82,983 |
| 3 | `netlas_jarm` | 178,787 |
| 3 | `netlas_jarm` | 178,787 |
| 3 | `onyphe_ip` | 96,750 |
| 8 | `virustotal_file` | 61,389 |
| 8 | `netlas_jarm` | 1,333,802 |
| 9 | `netlas_jarm` | 1,514,088 |
| 12 | `netlas_jarm` | 368,353 |

No `Read` tool result exists in these runs, so that content never reached the
log by another way either. Whether a missed node was inside one of those nine
responses is unknown.

## Node by node

Values are the ground-truth keys of `results.json` (`sides.bounce.<case>.nr_missing`).

| Case | Missed node | Web arm found | In a source response | Named by the agent |
|---|---|:---:|:---:|:---:|
| 2 | `domain:uploadfiler` | yes | no | no |
| 2 | `ip:172.86.126.208` | yes | no | no |
| 2 | `ip:116.203.208.186` | yes | no | no |
| 2 | `malware:chaos` | yes | **yes** | no |
| 3 | `domain:opmanager` | yes | **yes** (false positive, see below) | yes |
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
| 12 | `cert_cn:921hapudyqwdvy.com` | no | seed, not counted | seed, not counted |
| 12 | `ip:*yacolo` | yes | no | no |
| 12 | `asn:as203493` | yes | no | no |
| 12 | `tool:keitaro` | yes | no | no |

## What this says, and what it does not

- **20 of the 23 misses are absent from every logged source response.** That is
  consistent with the gap to the bare model with web access (NR 55.5 against
  83.0) being mostly one of *reach*, and the web arm found 17 of the 23. It
  does not establish it: every case has one to three source responses that
  could not be searched.
- **One miss is a real candidate for a *reading* miss:** `malware:chaos`
  (case 2). The logged `otx_file` responses name "Chaos Ransomware" and
  "chaos raas" explicitly, and the agent never wrote the word.
- **`domain:opmanager` (case 3) is a false positive of the substring search.**
  Every occurrence in the source responses is the lure file name
  `ManageEngine-OpManager.msi` or the product name, never a domain. It stays
  "yes" in the table because that is what the tool prints.
- **`cert_cn:921hapudyqwdvy.com` (case 12) says nothing either way.** The value
  is the seed domain of that investigation, so every response echoes it; the
  scorecard records the actual miss as the certificate-CN pivot. The tool flags
  it and keeps it out of the counts.
- Case 8 is the one where neither arm found the four nodes (NR 50.0 on both sides).

Limits (the same as in the script's docstring):

1. The check is a case-insensitive **substring search** over the logged source
   responses, on the node's value without its type. A "yes" means "read the
   context" (done above for the two of this bench), not "the agent was handed
   the node".
2. **Oversized responses are not in the log** (previous section). "No" means
   "not in the logged responses".
3. "Not in a source response" also means not in what the sources answered to
   the queries *this run* made. Another pivot or another query might have
   returned it: 20 is not a count of nodes unreachable through these sources.
4. One run per case, five cases. No raw source response is reproduced here
   beyond the few words quoted above.
