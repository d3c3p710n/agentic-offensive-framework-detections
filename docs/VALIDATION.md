# Validation

| What | How | Result |
|---|---|---|
| Source references | every cited line re-read from the pinned commit | 163 references, 0 mismatches |
| Generated app | lint: no dollar signs or backslashes in SPL, every macro defined and used, every lookup shipped, schedules tile without gap or overlap | pass |
| Self-test reports 90 to 95 | run with the offline SPL model on the shipped test rows | 6 of 6 `PASS` |
| Detection searches | row-level logic run on positive rows and look-alikes (documentation addresses only) | pass |
| Synthetic logs | two days of logs of a fictional company written with EvidenceForge, with framework traffic modelled from the records and benign look-alikes; the shipped search text run on them with the offline model, tuned on day 1 and reported on day 2 | see [EFFICACY.md](EFFICACY.md) |
| Reports with no offline run | 41 and 42: they rest on `fit` and `apply`, which the model cannot run | open until run in Splunk |
| Rule sources | every rule cites file-and-line references of recorded indicators; for client-string and `Accept` rules the cited string must satisfy the rule's own condition | 71 lines cited, 42 strings matched |
| Manual hunts | same rows as the app searches | 9 of 9 agree |
| Deliberate faults | 70 single changes planted in the macros; the shipped self-tests must fail | 70 of 70 caught |
| All of the above | `python3 tests/test_app.py` | 77 checks, 0 failed |
| Splunk | not executed in any Splunk instance | open |
| Splunk AppInspect | not run | open |
| Real traffic of any framework | none captured, none generated | open |

## The offline model

`tools/splmini.py` and `tools/splx.py` implement a subset of SPL in Python, written from the Splunk documentation: `eval`,
`where`, `stats`, `eventstats`, `streamstats`, `sort`, `dedup`, `lookup`, `inputlookup`, `rename`, `table`, `fields`, `head`,
`addinfo`, `convert` and the eval functions the app uses. It exists to catch logic errors early. It is not Splunk, and a
difference between the two is possible. That is why the app ships self-test reports: they run the real macros on the same
test rows inside Splunk and compare with the same expected results.

## Not executed anywhere

Commands the offline model does not implement: `ai`, `append`, `apply`, `bin`, `collect`, `fit`, `foreach`, `join`, `search`, `tstats`. Per report:

| Report | Not executed |
|---|---|
| AOF - 00 - Check - Data readiness (run this first) | `tstats` |
| AOF - 10 - Detect - Client string hard-coded by a framework | `collect`, `tstats` |
| AOF - 11 - Detect - Fixed probe constants in requests | `collect`, `tstats` |
| AOF - 12 - Detect - Machine-written client strings and non-browser Accept values | `collect`, `tstats` |
| AOF - 20 - Detect - Several vulnerability classes probed from one source | `collect`, `tstats` |
| AOF - 21 - Detect - One scan spread over many sources | `collect`, `tstats` |
| AOF - 22 - Detect - Probing followed by a connection back from the probed server | `collect`, `join`, `search`, `tstats` |
| AOF - 23 - Detect - Out-of-band callback names resolved by servers | `collect`, `tstats` |
| AOF - 30 - Detect - Implant with default profile on the egress proxy | `collect`, `tstats` |
| AOF - 31 - Detect - Framework client strings leaving your own network | `collect`, `tstats` |
| AOF - 32 - Detect - Host artefacts of generated post-exploitation scripts | `collect`, `search` |
| AOF - 40 - Build - Site KPIs (every 15 min) | `collect`, `tstats` |
| AOF - 41 - Train - Site KPI density by hour of day (weekly) | `bin`, `collect`, `fit`, `search` |
| AOF - 42 - Detect - Site KPI outliers (AI Toolkit) | `apply`, `bin`, `foreach`, `search` |
| AOF - 50 - Alert - Source rollup (route this one to the SOC) | `append`, `search` |
| AOF - 51 - Triage - LLM summary of flagged sources (ai command, manual) | `ai`, `append`, `search` |

For `join` and `append` the test runs both sides with the model and combines them in Python.

## What would close the open rows

1. Install the app in a Splunk instance and run reports 90 to 95.
2. Run report 00 and the detections on real web logs for a week and review what they flag.
3. Run one framework at a time against a lab target you own and compare its traffic with its dossier.
4. Run AppInspect on the package.
