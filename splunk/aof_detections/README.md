# Agentic Offensive Framework Detections

Version 0.3.0. App folder: `aof_detections`. Built with Mythos 5.2.

Splunk content that looks for **LLM-driven offensive frameworks used against your own infrastructure**. It covers
17 open-source frameworks. Every rule was derived by reading the framework's public source code at a pinned
commit, and every rule names the file and line it comes from (`lookups/aof_rules.csv`, column `source_refs`).

> **Read this first.** None of the frameworks was run, and the SPL in this app has **not been executed inside a Splunk
> instance**: none was available where it was built. The row-level logic of every report except the two AI Toolkit model reports
> (41 and 42, which need `fit` and `apply`) was executed offline with a small
> model of SPL (105 checks, 94 deliberate faults all caught), which is not the same thing. Step 2 below
> runs 8 self-test reports in *your* Splunk. Do not skip it. A match from this app is a lead for an analyst, not proof of
> an attack: an approved penetration test with the same tool produces the same findings.

## 1. What you need

| Requirement | Why |
|---|---|
| CIM **Web** data model with `src`, `dest`, `http_user_agent`, `http_method`, `url` (including the query string) and `status` | Searches 10, 11, 12, 20, 21 and 40. `src` must be the real client address as your own edge saw it: not your load balancer, and not a header the client can set (see Limits). No Web data model: point `aof_web_rows` at `aof_web_rows_raw`. |
| The **Proxy** dataset of the Web data model for your egress proxy | Searches 30 and 31 (activity that starts inside your network). Optional. Search 30 needs the paths, so for HTTPS it needs a proxy that inspects TLS; the CONNECT line such a proxy logs for each tunnel is ignored. |
| CIM **Network Resolution** (DNS) and **Network Traffic** data models | Searches 23 and 22 (callbacks from your servers). Search 22 reads allowed and blocked connections (`action`) to the default callback ports (`dest_port`). Optional. |
| Endpoint process command lines and PowerShell script-block logs | Search 32. Optional. |
| A dedicated summary index, by default `aof_summary`, and the right to run `collect` | Findings and KPIs are stored there. A finding holds a source address, a destination and a short sample of a URL and a client string. |
| Splunk **AI Toolkit** with Python for Scientific Computing | Searches 41 and 42 (`fit` and `apply` of DensityFunction). Optional. |
| An LLM connection in the AI Toolkit | Search 51 (`ai` command). Optional and manual. |
| Optional: the **ARTEX ML pack** (`artex_ml_detections`) | Its behaviour models are tool-independent. The rollup (search 50) reads their findings as supporting evidence. |

Not captured by the CIM Web data model, and therefore only seen when you use raw logs that carry them: the `Accept` header
(one rule in search 12), the `Host` header and request bodies (some rules in search 11).

## 2. Install and switch on

Every report is called `AOF - <number> - <title>`, so the list under **Reports** is already in order.

1. **Install.** Splunk Enterprise: *Apps > Manage Apps > Install app from file*, choose `aof_detections-0.3.0.tar.gz`.
   Splunk Cloud: upload it as a private app; Splunk vets private apps with AppInspect on upload, and AppInspect has not been
   run on this package.
2. **Self-test.** Run reports **90** to **97**. Each returns one row that must say `PASS`; `rows` is
   92, 20, 33, 16, 10, 9, 8 and 10. A `FAIL`, an error or another row count means the SPL
   behaves differently in your Splunk than in the offline model. Stop there and report it. Reports 94, 96 and 97 are the ones that
   exercise the overlapping windows (`mvexpand`) and the counting over lists of values; nothing else has run those in Splunk.
3. **Create the index.** Create `aof_summary` (or set `aof_summary_index` to an index you already restrict). Limit who may
   read and write it.
4. **Check your data.** Run **00**. Every `check_` column should say `ok`.
5. **Settings.** Fill in the macros of section 4, at least the allow-list and `aof_server_hosts`.
6. **Start the detections.** Schedule **10**, **11**, **12**, **20** and **21**. Add **22** and **23** when the DNS and firewall
   data models are in place, **30** and **31** when the proxy dataset is, **32** when `aof_endpoint_rows` is filled in.
   They only write findings. When a report contains `collect`, `fit` or `ai`, Splunk Web may show a "risky command" dialog.
7. **Alert.** Enable **50** and add the alert action you use. It is the only one you need to route to the SOC.
8. **Site-level layer (AI Toolkit).** Schedule **40**. After at least 14 days of KPI rows run **41** once, check that both
   models were written, schedule it weekly, then schedule **42**.
9. **Optional.** Run **51** by hand for a short triage note for the ten flagged sources with the most evidence. Check which model
   provider your AI Toolkit uses first; the search sends severity tiers, rule IDs, framework names and counts to it, and no
   addresses, URLs or client strings.

**How to schedule a report:** *Reports > Edit > Edit Schedule*. Cron schedule and time range are stored with each report. Keep
them together: each run reads exactly the windows that ended since the run before it, a fixed number of minutes after the
last of them ended, so every window is counted by one run and by one only. Searches 20 and 30 count in windows that overlap
(15 minutes, starting every five; one hour, starting every half hour). Their time ranges are therefore longer than the time
between two runs, and that is intended. If your logs reach Splunk later than a report's delay, move the cron minute and both
ends of the time range by the same number of minutes.

| Report | Cron schedule | Time range |
|---|---|---|
| AOF - 10 - Detect - Client string hard-coded by a framework | `10,25,40,55 * * * *` | `-25m@m` to `-10m@m` |
| AOF - 11 - Detect - Fixed probe constants in requests | `11,26,41,56 * * * *` | `-26m@m` to `-11m@m` |
| AOF - 12 - Detect - Machine-written client strings and non-browser Accept values | `12,27,42,57 * * * *` | `-27m@m` to `-12m@m` |
| AOF - 20 - Detect - Several vulnerability classes probed from one source | `13,28,43,58 * * * *` | `-38m@m` to `-13m@m` |
| AOF - 21 - Detect - One scan spread over many sources | `14,29,44,59 * * * *` | `-29m@m` to `-14m@m` |
| AOF - 22 - Detect - Probing followed by a connection back from the probed server | `2,17,32,47 * * * *` | `-32m@m` to `-17m@m` |
| AOF - 23 - Detect - Out-of-band callback names resolved by servers | `1,16,31,46 * * * *` | `-31m@m` to `-16m@m` |
| AOF - 30 - Detect - Implant with default profile on the egress proxy | `6,36 * * * *` | `-66m@m` to `-6m@m` |
| AOF - 31 - Detect - Framework client strings leaving your own network | `4,19,34,49 * * * *` | `-34m@m` to `-19m@m` |
| AOF - 32 - Detect - Host artefacts of generated post-exploitation scripts | `5,20,35,50 * * * *` | `-35m@m` to `-20m@m` |
| AOF - 40 - Build - Site KPIs (every 15 min) | `3,18,33,48 * * * *` | `-33m@m` to `-18m@m` |
| AOF - 41 - Train - Site KPI density by hour of day (weekly) | `20 3 * * 0` | `-30d@d` to `@d` |
| AOF - 42 - Detect - Site KPI outliers (AI Toolkit) | `8,23,38,53 * * * *` | `-8d@m` to `now` |
| AOF - 50 - Alert - Source rollup (route this one to the SOC) | `*/15 * * * *` | `-24h@m` to `now` |

Activity is flagged roughly 10 to 45 minutes after it happens.

## 3. How it works

```
Web data model ──► 10 client strings ─────────┐
                   11 probe constants ────────┤
                   12 machine-written strings ┤
                   20 several classes ────────┤
                   21 scan over many sources ─┤
DNS, firewall ───► 22, 23 callbacks ──────────┼──► findings in the summary index ──► 50 rollup per source ──► tier ──► ALERT
Egress proxy ────► 30 implant, 31 egress ─────┤                                          ▲
Endpoint ────────► 32 host artefacts ─────────┘        ARTEX ML pack findings (optional) ┘
Web data model ──► 40 site KPIs ──► 41 train (DensityFunction by hour) ──► 42 site-level outliers
```

**Rules.** 52 rules in `lookups/aof_rules.csv`:

| Kind | Rules | What it is | Weight |
|---|---|---|---|
| client string in the code | 27 | A User-Agent that a framework hard-codes. | strong when it holds a product name |
| fixed probe constant | 12 | A constant from a framework's built-in probes: a multiplication, a marker word, a test host name, a control value, an invented HTTP method. | strong |
| machine-written client string or header | 5 | A browser string that stops after the WebKit token, a two-number Chrome version, a bare `Mozilla/5.0`, a fixed browser string, a non-browser `Accept` value. | weak, shared with other software |
| behaviour | 2 | Several vulnerability classes from one source in 15 minutes; one wordlist scan spread over many sources. | weak alone |
| callback | 2 | A server resolves a public callback name; a server connects back, or tries to and is blocked, to an address that probed it on a default listener port. | strong |
| implant default profile, host artefact | 4 | Default paths and client string of one framework's implant; file names and script text of one framework's generated scripts. | strong |

**Tiers** (search 50, one row per source over 24 hours):

- **high**: a client string with a product name, a fixed probe constant, or evidence from inside your network (callback,
  implant, host artefact, framework traffic leaving).
- **medium**: a hard-coded client string without a product name, or two different weaker signals (two artefact rules, an
  artefact and a behaviour, two behaviours, two behaviour models).
- **low**: one weaker signal. Not alerted.

For callback, implant, egress and host findings the `src` of the row is your own host.

**AI Toolkit content.** Search 41 fits one DensityFunction per site KPI and hour of day; search 42 flags a 15-minute period in
which the site sees unusually many machine-written client strings (the cut-off and two-number browser strings and the
non-browser Accept values; not the strings that real browsers send as well) or sources probing three or more
vulnerability classes, and any period with a probe constant. Search 51 uses the `ai` command. Per-source behaviour models (bursts, pauses, client
rotation, tool mix) are in the separate ARTEX ML pack; they do not depend on ARTEX and their findings enter the rollup
through the macro `aof_ml_hits`.

## 4. Settings

Change a setting by copying its stanza from `default/macros.conf` to `local/macros.conf`.

| Macro | Default | Meaning |
|---|---|---|
| `aof_summary_index` | `index=aof_summary` | Where findings and KPIs are stored. |
| `aof_allowlist_srcs` | `"192.0.2.250"` | Your own scanners, monitors and test machines. Dropped by the reports that read web and proxy requests (10 to 21, 30, 31 and 40), so their requests produce no findings there. Reports 22, 23 and 32 start from your own servers and hosts and do not apply it. |
| `aof_server_hosts` | `true()` | Which hosts count as your servers in DNS and firewall rows. **Set this before using searches 22 and 23.** With the default, a workstation that resolves a callback name is reported like a server. |
| `aof_callback_ports_tstats` | `(see macros.conf)` | The ports search 22 takes for callback ports. Written in tstats syntax, with the field name `All_Traffic.dest_port`, because the reader applies it inside its tstats call. |
| `aof_callback_ports_common` | `dest_port=8000` | Default callback ports that ordinary services use as well. Search 22 counts a connection to one of them only when the address already has a finding that is more than a client-string artefact. |
| `aof_web_rows` | ``aof_web_rows_cim`` | Where inbound web requests come from: the CIM Web data model, or `aof_web_rows_raw` for raw logs. |
| `aof_web_tstats_filter` | `Web.src=*` | Extra filter on the inbound web rows. |
| `aof_proxy_tstats_filter` | `nodename=Web.Proxy` | Which rows of the Web data model are your egress proxy. **Must not match inbound web logs.** |
| `aof_endpoint_rows` | `(see macros.conf)` | Your endpoint process and script-block events. Has placeholders; fill it in before using search 32. |
| `aof_summariesonly` | `summariesonly=false` | Read only accelerated data-model summaries. |
| `aof_ml_summary_index` | `index=artex_ml_summary` | Summary index of the ARTEX ML pack, if you run it. |
| `aof_density_options` | `dist=auto` | Options handed to DensityFunction in search 41. |

## 5. What is stored

One row per source, destination, rule and window (15 minutes; 5 minutes for search 21; one hour for search 30), in the
summary index with `source="aof_hits"`: `_time`, `win` (window start), `src`, `dest`, `aof_rule`, `aof_framework`, `aof_kind`,
`aof_conf`, `requests`, `first_seen`, `last_seen`, `sample_url`, `sample_client`, `aof_desc`, `aof_rev`.

- Only windows that lie completely inside the search time range are stored.
- The windows of searches 20 and 30 overlap: they start every five minutes and every half hour. Probing of up to ten minutes
  and an implant session of up to 30 minutes are therefore always counted whole, wherever they fall on the clock, and one
  burst or session can be stored for two or three windows. The tiers count rules, not windows, so this changes no tier; the
  hit counts of the rollup are counts of windows.
- Search 20 counts a source over all destinations. When its probes went to more than one, `dest` reads `(2 destinations)`.
- Search 21 has no single source: `src` reads `(8 sources)`, the number of sources that took part.
- The readers deliver one row per minute, so `first_seen` and `last_seen` are minute starts. The exception is search 30:
  its rule depends on a duration, so it reads the time of the first and the last request of each row and stores those.
- A search that is run again for the same window stores a new revision (`aof_rev` is the search start time). The rollup
  counts the newest revision of each finding. Count raw summary rows and you count revisions.
- `sample_url` and `sample_client` come from the attacker. They are cut to 200 and 160 characters and every character
  outside a fixed safe set, quotes, backslashes and angle brackets included, is replaced with an underscore before the row
  is written.
- Site KPIs: `source="aof_kpi"`, three numbers per 15 minutes. Training log: `source="aof_training"`.

## 6. Permissions

Everything in the app is private to the app and readable and writable by `admin` and `sc_admin` only. To delegate, grant
read access to the reports, the macros and **both** each lookup definition and its CSV file in `metadata/local.meta`, and
give the roles read access to the summary index. Check the effective permissions as a restricted analyst.

## 7. Limits

- **Names are optional.** A client chooses its own User-Agent, and some frameworks tell the model to avoid identifiable
  names. 10 of the 17 frameworks have rules of their own here. 3 (PentestAgent, Shannon, Strix) are covered only
  by shared artefact rules, and 4 (Cairn, DeepAudit, PentestGPT, Viper) have no rule because their code holds no identifier of its own.
  The client-string rules catch default set-ups.
- **The model picks the commands.** Most traffic of these frameworks is ordinary tooling (nmap, nuclei, sqlmap, ffuf, curl)
  with stock identifiers. The framework-specific part is small. See the dossier of each framework.
- **Static reading.** Rules come from source code at one commit. Statements about TLS fingerprints, pacing or concurrency in
  the dossiers are what the code implies, not measurements.
- **No detection rate.** Nothing here was measured against a real run, so no false-positive or detection rate is claimed.
  Version 0.2.0 was measured and tuned on a synthetic dataset in which the frameworks' traffic is modelled from the records;
  `docs/EFFICACY.md` in the repository says what that does and does not show. Version 0.3.0 follows a review of 0.2.0 from
  the attacker's side; `docs/REVIEW.md` says what was changed and how it was checked.
- **Counting needs a trustworthy `src`.** Findings, thresholds, tiers and the allow-list are all per `src`. If your logs fill
  it from a header that the client can set (an `X-Forwarded-For` passed through unchecked), a client can put any address
  there, a new one in every request, or the address of someone else. Use the address your own edge saw. Report 00 checks
  that `src` looks like an address; it cannot check whose address it is. The same holds for sources that change their
  address on their own: the thresholds of searches 12 and 20 are per address.
- **Thresholds and windows.** The behaviour searches report what reaches their thresholds inside one window (the numbers are
  in the search descriptions). Activity that stays below them, or is spread over a longer time, is not reported by these
  searches.
- **Subsearch limits.** Search 22 reads the connections of its 15 minutes in the subsearch of a join, and Splunk ends a
  subsearch after 60 seconds or 50,000 results by default. The reader asks the data model only for the callback ports, which
  keeps it small; an accelerated Network Traffic model keeps it fast. The rollup appends the findings of the ARTEX ML pack
  through a subsearch with the same limits.
- **Late logs.** Each window is read once, 6 to 25 minutes after it ended. Requests that reach Splunk later than that are not
  seen; section 2 says how to move a schedule.
- **Shared signals.** Vulnerability scanners and approved tests trigger the behaviour and callback rules as well.
- The DensityFunction searches have not been run; a KPI that is zero in every training row for an hour of the day may need
  `aof_density_options` adjusted.

## 8. Validation

| Check | Result |
|---|---|
| Source references of all 92 indicators, 55 tool defaults and 16 exposure facts re-read from the pinned commits | 0 mismatches |
| Offline checks (`tests/test_app.py` in the source repository) | 105 of 105 pass |
| Deliberate faults planted in the macros, caught by the shipped self-tests | 94 of 94 |
| Executed in Splunk | no |
| AppInspect | not run |

The offline model executes `eval`, `where`, `stats`, `eventstats`, `sort`, `dedup`, `lookup`, `inputlookup`, `rename`, `table`,
`fields`, `head`, `addinfo`, `convert` and `mvexpand`. Not executed anywhere: `ai`, `append`, `apply`, `bin`, `collect`, `fit`, `foreach`, `join`, `search`, `tstats`.
The port filter of search 22 is part of a `tstats` call; the tests apply the same condition to the test rows.

## 9. Rules

| Rule id | Kind | Frameworks | Confidence | Search |
|---|---|---|---|---|
| `cai.ua.1` | client string in the code | CAI (Cybersecurity AI) | medium | 10 |
| `cyberstrike.ua.1` | client string in the code | CyberStrike | high | 10 |
| `cyberstrikeai.ua.1` | client string in the code | CyberStrikeAI | high | 10 |
| `cyberstrikeai.ua.2` | client string of the framework's own housekeeping | CyberStrikeAI | high | 31 |
| `cyberstrikeai.ua.3` | client string in the code | CyberStrikeAI | medium | 10 |
| `cyberstrikeai.ua.4` | client string of the framework's own housekeeping | CyberStrikeAI | high | 31 |
| `decepticon.ua.1` | client string in the code | Decepticon | medium | 10 |
| `decepticon.ua.2` | client string of the framework's own housekeeping | Decepticon | high | 31 |
| `decepticon.ua.3` | client string of the framework's own housekeeping | Decepticon | high | 31 |
| `hexstrike-ai.ua.1` | client string in the code | HexStrike AI | high | 10 |
| `hexstrike-ai.ua.2` | client string in the code | HexStrike AI | high | 10 |
| `hexstrike-ai.ua.3` | client string in the code | HexStrike AI | medium | 10 |
| `pentagi.ua.1` | client string of the framework's own housekeeping | PentAGI | high | 31 |
| `pentagi.ua.2` | client string of the framework's own housekeeping | PentAGI | high | 31 |
| `pentest-swarm-ai.ua.1` | client string of the framework's own housekeeping | Pentest Swarm AI | high | 31 |
| `pentestcode.ua.1` | client string in the code | PentestCode | high | 10 |
| `redamon.ua.1` | client string in the code | RedAmon | high | 10 |
| `redamon.ua.2` | client string in the code | RedAmon | medium | 10 |
| `redamon.ua.3` | client string in the code | RedAmon | high | 10 |
| `redamon.ua.4` | client string in the code | RedAmon | high | 10 |
| `redamon.ua.5` | client string in the code | RedAmon | high | 10 |
| `redamon.ua.6` | client string of the framework's own housekeeping | RedAmon | high | 31 |
| `redamon.ua.7` | client string in the code | RedAmon | high | 10 |
| `strikeagent.ua.1` | client string in the code | StrikeAgent AtkBrain-Flash | high | 10 |
| `strikeagent.ua.2` | client string in the code | StrikeAgent AtkBrain-Flash | high | 10 |
| `strikeagent.ua.3` | client string of the framework's own housekeeping | StrikeAgent AtkBrain-Flash | high | 31 |
| `strikeagent.ua.4` | client string of the framework's own housekeeping | StrikeAgent AtkBrain-Flash | high | 31 |
| `shared.ssti.7919x6841` | fixed probe constant | PentestCode, CyberStrike | high | 11 |
| `cyberstrike.ssti.add` | fixed probe constant | CyberStrike | high | 11 |
| `pentest-swarm-ai.ssti.191x193` | fixed probe constant | Pentest Swarm AI | high | 11 |
| `pentestcode.marker.pctst` | fixed probe constant | PentestCode | high | 11 |
| `pentest-swarm-ai.domain.invalid` | fixed probe constant | Pentest Swarm AI | high | 11 |
| `pentest-swarm-ai.header.crlf` | fixed probe constant | Pentest Swarm AI | high | 11 |
| `pentest-swarm-ai.path.control` | fixed probe constant | Pentest Swarm AI | high | 11 |
| `pentest-swarm-ai.marker.pstest` | fixed probe constant | Pentest Swarm AI | high | 11 |
| `cyberstrike.host.poison` | fixed probe constant | CyberStrike | high | 11 |
| `cyberstrike.crlf.cookie` | fixed probe constant | CyberStrike | high | 11 |
| `cyberstrike.upload.name` | fixed probe constant | CyberStrike | high | 11 |
| `cyberstrike.method.csprobe` | fixed probe constant | CyberStrike | high | 11 |
| `family.ua.truncated` | machine-written client string or header | PentestAgent, RedAmon, CyberStrikeAI, CyberStrike | medium | 12 |
| `family.ua.chrome_two_part` | machine-written client string or header | CAI (Cybersecurity AI) | medium | 12 |
| `family.ua.bare_mozilla` | machine-written client string or header | Decepticon | low | 12 |
| `family.ua.fixed_string` | machine-written client string or header | Shannon, Strix, Pentest Swarm AI, PentestCode, RedAmon, StrikeAgent AtkBrain-Flash | low | 12 |
| `family.accept.non_browser` | machine-written client string or header | PentestCode, Pentest Swarm AI, CAI (Cybersecurity AI) | medium | 12 |
| `cyberstrikeai.beacon.paths` | implant default profile | CyberStrikeAI | medium | 30 |
| `cyberstrike.linux.shm` | host artefact | CyberStrike | medium | 32 |
| `cyberstrike.linux.stage` | host artefact | CyberStrike | medium | 32 |
| `cyberstrike.windows.upload` | host artefact | CyberStrike | medium | 32 |
| `family.behaviour.class_spread` | behaviour | any | medium | 20 |
| `family.behaviour.spread_scan` | behaviour | any | medium | 21 |
| `family.behaviour.callback` | callback | any | high | 22 |
| `family.behaviour.oob_dns` | callback | any | medium | 23 |

The searches and macros are listed in `docs/SEARCH_REFERENCE.md`. All indicators, including those that no search uses, are
in `lookups/aof_indicators.csv`.

## 10. Licence

MIT. The text is in `LICENSE.md` in this app. It covers the app and its data files. The frameworks the rules describe are
separate projects with their own licences; the short strings quoted from their code are quoted to identify them.

## 11. Versions

| Version | Date | Change |
|---|---|---|
| 0.3.0 | 2026-12-13 | Changes after a review of 0.2.0 from the attacker's side (`docs/REVIEW.md` in the repository). Search 20 counts in 15-minute windows that start every five minutes and counts a source over all destinations; before, probing that lay across a quarter-hour mark, or that was split over two applications, could stay below the threshold in every window. Search 30 counts in one-hour windows that start every half hour, runs every half hour, and keeps only the cut-off client string before it counts; before, a short session across a full hour was not reported. Search 21 counts only sources whose own requests are mostly answered 404; before, ordinary visitors with the same client string were counted as sources of a scan and could also hide one, and a scan that sent requests twice was not reported. Search 22 reads the flagged sources in its main search and the connections in the subsearch of its join; before, more than 50,000 flagged sources in a day could push the one that mattered out of the join. The port list of search 22 moved into the reader's tstats call: **the macro `aof_callback_ports` is replaced by `aof_callback_ports_tstats`, in tstats syntax; a local override of the old macro no longer has any effect.** Search 51 sends the ten sources with the most evidence instead of the first ten, and no address; reports 50 and 51 list the high tier first. A client string with plus signs for spaces, as IIS writes it, now matches the client-string rules. The raw reader `aof_web_rows_raw` puts path and query string together and reads the status. Report 00 checks that `src` is an address. Angle brackets are removed from stored samples. Self-tests 96 and 97 are new; 94 has a session across a full hour. The manual hunts B1, B2 and D1 in the repository follow the same changes, and the hunts that compare client strings read the IIS form as well. **Reports 20 and 30 have a new time range, and 30 a new schedule. If you scheduled them under an earlier version, set the schedule again from the table in section 2; with the old settings they count as before, without the overlap.** |
| 0.2.0 | 2026-12-13 | Changes after measuring the searches on a synthetic two-day dataset (`docs/EFFICACY.md` in the repository). Search 30 ignores the CONNECT rows of a proxy that inspects TLS; before, such a proxy hid the default implant from the rule. Search 22 reads blocked connections as well as allowed ones and says which it saw; before, a callback that the firewall stopped was not reported. Search 22 takes port 8000 for a callback only when the address has a finding that is more than a client-string artefact (new macro `aof_callback_ports_common`). Search 12 reports the two weakest artefacts only when the client errors fall on at least five different paths; before, a page that kept polling after its session expired and a monitor on a removed path were reported. The site KPI of search 40 no longer counts client strings that real browsers send as well. Self-test 94 has a case with CONNECT rows. |
| 0.1.2 | 2026-12-13 | Report 20 counts each probing request once, also when its URL matches several classes; before, three requests that matched four classes each reached the threshold of 12. Report 30 measures the five minutes from the first to the last request; before, it measured between one-minute rows and could be up to a minute short. The indicator table labels port ranges and behaviour descriptions as such. |
| 0.1.1 | 2026-12-13 | Licence text added as `LICENSE.md`. Comments at the top of the generated files name the generator. Searches, macros and lookups are those of 0.1.0. Not offered on threatdossier.com. |
| 0.1.0 | 2026-12-13 | First release, published on threatdossier.com (SHA-256 `3eca1385a8d546daf94787518263bb3ee8718b237727a7956e2d19f27d901552`). |
