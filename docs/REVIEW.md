# Review of version 0.2.0 from the attacker's side, and what 0.3.0 changes

The searches of version 0.2.0 were read twice more: once as someone who wants to stay unseen or to mislead the analyst, and once as a reviewer who looks for places where a search fails without saying so. A suspected weakness counted only when it could be shown on rows: on constructed requests, or on the two days of synthetic logs described in [EFFICACY.md](EFFICACY.md). Each one that could be shown was changed in version 0.3.0 and shown again.

> **Read this with the same reservations as the rest.** Nothing was executed in Splunk and no framework was run. The two days of synthetic logs are the ones version 0.2.0 was already measured on, so the second run of those measurements shows that nothing got worse on them. It is not a new measurement of how well the searches find a real run.

## What was shown, and what changed

| Search | Shown on 0.2.0 | Change in 0.3.0 |
| --- | --- | --- |
| 20, several vulnerability classes | Counted in quarter hours that follow each other. Probing that lay across a quarter-hour mark was split over two windows and could stay below the threshold in both. On the synthetic days this decided one run with default settings: PentAGI's probing lasts six to seven minutes, and its finding appeared with 13 of 15 positions of the clock on day 1 and 12 of 15 positions of the clock on day 2. Where it did not appear, that run had no finding at all, because the callback search needs an earlier finding for the address. | Counts in five-minute bins and puts each bin into the three 15-minute windows that hold it. Windows start every five minutes, so probing of up to ten minutes is always counted whole, wherever it falls on the clock. |
| 20 | Counted per source and destination. Four classes spread over two applications of one site stayed below the threshold on each (constructed case). | Counts a source over all destinations. The finding says how many there were. |
| 30, implant with default profile | Counted in clock hours. An implant that called once a minute for 16 minutes across a full hour was not reported (constructed case). | One-hour windows that start every half hour; the report runs every half hour. Only requests with the cut-off client string are kept before anything is counted. |
| 21, scan spread over many sources | Every source that sent the same client string in the same five minutes counted as a source of the scan, and its requests counted towards the scan's shares. Three things followed. On the synthetic days a scan from one address, together with four to six ordinary visitors who sent the same browser string, was reported 4 times as a scan from five to seven sources, at 2 of 10 positions of the clock each. A scan through eight proxies that used a browser string which ordinary visitors of that day also sent was reported at 6 of 10 positions only, in part as a scan from nine sources. And in constructed cases visitors with the same string hid a spread scan, as did sending every request twice. | Two steps. A source takes part when it draws at least five not-found answers and they are at least four fifths of its own requests. The thresholds then apply to those sources only: at least five of them, at least 80 not-found requests, different paths for at least two in five of those requests, and no single source with more than three fifths of them. |
| 22, connection back from a probed server | The flagged sources of the last 24 hours were the subsearch of a join, and Splunk keeps 50,000 results of such a subsearch. With more flagged sources than that, a callback to one that was not among the 50,000 kept was not reported (constructed case that applies the documented limit). | The flagged sources are the main search, which has no such limit. The connections of the 15 minutes are the subsearch, and the reader asks the data model only for the callback ports. |
| 51, triage note from a language model | Sent the first ten flagged sources in the order of their addresses, so that a host with an implant finding could be left out, and put the source field into the text for the model. Where a site fills that field from a client header, the client writes that text. | Sends the ten sources with the most evidence, the high tier and inside-network evidence first, and no source field. |
| 10, 12 and 31, client strings | IIS writes the client string into its W3C logs with a plus sign for every space. The client-string rules compare whole strings and matched none of them in that form. | A client string with plus signs and no space is read with a space for every plus sign. |
| Reader for raw logs | Read the path without the query string where a log keeps the two apart, and no status. A search that sees only the path cannot find a probe constant or a payload. | Puts path and query string together and reads the status, also under the field names of IIS. |
| 00, data check, and stored text | Nothing checked that `src` is an address. Stored samples kept angle brackets. | Report 00 says so when `src` is not an IP address in more than 1 in 100 requests. Angle brackets are replaced like quotes and backslashes. |

Three of these change what an installation has to do: the macro with the callback ports has a new name and syntax, and reports 20 and 30 have a new time range or schedule. The version table of the [app README](../splunk/aof_detections/README.md) says how.

## The constructed cases

Each case is a handful of authored rows on documentation addresses, run through the shipped search text with the offline model.

| Search | Case | 0.2.0 | 0.3.0 |
| --- | --- | --- | --- |
| 20 | Four vulnerability classes, 24 probing requests in six minutes that lie across a quarter-hour mark | wrong | right |
| 20 | Four classes from one source, two on each of two applications, inside one quarter hour | wrong | right |
| 30 | Implant with the default profile, one request a minute for 16 minutes across a full hour | wrong | right |
| 21 | One address scans 300 missing paths while five visitors send the same browser string (not a spread scan) | wrong | right: no finding |
| 21 | Eight addresses share a scan of 800 missing paths while visitors send 300 ordinary requests with the same browser string | wrong | right |
| 21 | Eight addresses share a scan of 800 missing paths and send every request twice | wrong | right |
| 21 | Twenty clients keep asking for the same three removed paths (not a scan) | right: no finding | right: no finding |
| 22 | A server connects back to an address that probed it, while more than 50,000 other addresses, which sort before it, have findings | wrong | right |
| 51 | Twelve flagged sources whose addresses sort first, a host with an implant finding, and a source field that holds a sentence | wrong | right |
| 10, 12 | Hard-coded client strings as IIS writes them, with a plus sign for every space | wrong | right |
| raw reader | A log that keeps path and query string in two fields, with the field names of IIS | wrong | right |

Version 0.2.0 was wrong in 10 of 11 cases, version 0.3.0 in 0. The same cases are now part of the repository's tests and of the app's self-test reports 90, 94, 96 and 97, so that a later change which brings one of them back fails the build (105 checks; 94 deliberate faults planted in the macros, all caught by the self-tests).

## Positions of the clock

A search that counts in time windows should give the same answer wherever a burst falls on the clock. To test that, every row of a day was moved by the same number of seconds, for each of a set of shifts that covers one window, and the unchanged searches were run on the moved rows. Counted is what was found with every shift and what was found with some shifts only.

| Search | Day | Shifts | 0.2.0: every shift | 0.2.0: some shifts only | 0.3.0: every shift | 0.3.0: some shifts only |
| --- | --- | --- | --- | --- | --- | --- |
| 12, the two weakest artefacts | 1 | 15 | 4 | 0 | 4 | 0 |
| 12, the two weakest artefacts | 2 | 15 | 6 | 0 | 6 | 0 |
| 20 | 1 | 15 | 7 | 1 | 8 | 0 |
| 20 | 2 | 15 | 13 | 1 | 14 | 0 |
| 21 | 1 | 10 | 1 | 2 | 1 | 0 |
| 21 | 2 | 10 | 1 | 4 | 2 | 0 |
| 30 | 1 | 12 | 1 | 0 | 1 | 0 |
| 30 | 2 | 12 | 2 | 0 | 2 | 0 |

For searches 12, 20 and 30 a row of the table counts sources; for search 21 it counts scans as they were reported, so one scan that is reported as eight sources with some shifts and as nine with others stands in the column "some shifts only" twice. With version 0.3.0 nothing on these two days depends on the clock.

## Second run of the day measurements

Both days of [EFFICACY.md](EFFICACY.md) were scored again with version 0.3.0, in the same three ways: with the site settings, with the shipped defaults, and on the copy of the logs with clock errors.

| Day | Settings | Modelled runs whose tier or rules changed | Other sources whose findings changed | Alerts 0.2.0 | Alerts 0.3.0 | Stored findings 0.2.0 | Stored findings 0.3.0 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | site settings | 0 of 25 | 0 | 16 | 16 | 162 | 181 |
| 1 | shipped defaults | 0 of 25 | 0 | 18 | 18 | 168 | 192 |
| 1 | site settings, copy with clock errors | 0 of 25 | 0 | 16 | 16 | 162 | 181 |
| 2 | site settings | 0 of 45 | 0 | 26 | 26 | 204 | 239 |
| 2 | shipped defaults | 0 of 45 | 0 | 28 | 28 | 211 | 250 |
| 2 | site settings, copy with clock errors | 0 of 45 | 0 | 26 | 26 | 204 | 239 |

No run and no other source changed its tier or its set of rules, and the alerts are the same. More findings are stored, for two rules only: the windows of searches 20 and 30 now overlap, so one burst or session is stored for every window that holds it (day 2 with the site settings: class spread 15 to 47, implant 3 to 6). The tiers count rules and not windows.

The three days of ordinary traffic without any framework (552,584 web requests) give 0 findings and 0 alerts, as before.

## What stays as it is

- **Thresholds and windows.** The behaviour searches report what reaches their thresholds inside one window. The review changed how windows are laid and what is counted, not that. Activity below a threshold, or spread over more time than a window, is not reported by these searches.
- **Counting per address.** Findings, thresholds and tiers are per `src`. The app cannot tell that two addresses are one actor, and it relies on `src` being the address your own edge saw. The app README says what follows from that.
- **Defaults.** The client-string, constant, implant and callback rules describe what the frameworks do when nobody changes them. That is their purpose, and it is their limit.
- **Splunk.** Three things the offline model assumes about Splunk carry these changes: `mvexpand` gives one result per value of a field built with `mvappend`; `values()` and `dc()` over a field that holds several values count each value; and `inputlookup append=true` adds the rows of a lookup file to the results so far. Self-test reports 94, 96 and 97 fail in a Splunk where one of these does not hold. The port condition of search 22 is now part of a `tstats` call, which nothing here executes; the Splunk documentation shows a numeric comparison in that place, and the tests apply the same condition to their rows.
- **The subsearch of search 22.** It now holds the connections of 15 minutes to the callback ports instead of the flagged sources of a day. Splunk's limits for a subsearch (60 seconds, 50,000 results by default) apply to it; on a large network without an accelerated Network Traffic data model the time limit is the one to watch.

## How to repeat it

The constructed cases are in `tests/test_app.py` and in the app's lookup files `aof_selftest_bursts.csv`, `aof_selftest_scans.csv` and `aof_selftest_proxy.csv`; `python3 tests/test_app.py` runs them. The two synthetic days are not in the repository; [EFFICACY.md](EFFICACY.md) says what they hold.
