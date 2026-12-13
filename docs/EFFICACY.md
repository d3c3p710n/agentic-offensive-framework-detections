# Efficacy on synthetic data

Version 0.1.2 of the app was measured on a synthetic dataset, and version 0.2.0 holds the changes that followed. This page says what was measured, how, what changed, and what the numbers do and do not show.

## Read this first

- **Nothing was run in Splunk and no framework was run.** The dataset is synthetic: two days of logs of a fictional company written with Cisco Talos EvidenceForge, with framework traffic added as authored events modelled on the records in `data/frameworks.json`. The app's shipped search text was executed with the small SPL model in `tools/` (written from the Splunk documentation; see `docs/VALIDATION.md`).
- **Signature rules match by construction.** A run that is built to send a framework's client string is found by the rule for that string. That confirms that rule, log fields and windows fit together. It does not say how often real operators keep the defaults.
- **The informative results** are the false positives on ordinary traffic and on look-alikes, the behaviour thresholds, what survives the logging pipeline (a proxy that inspects TLS, a firewall that blocks), and what is left when an operator changes the defaults.
- **Day 1 was used for tuning, day 2 for reporting.** The changes in 0.2.0 were decided on day 1 and on short pilot runs. Day 2 was scored after the changes were fixed (commit `661ad51` holds the app's searches as they were scored; the commits after it add this report and tests, and change no search, macro or lookup of the app). It has other source addresses, other random seeds, the other target application for 13 of the 16 frameworks with traffic, runs with changed defaults that day 1 does not have, another firewall policy, and its look-alikes are arranged differently. The kinds of look-alike are the same on both days, so day 2 shows that the changes were not fitted to day 1's addresses and timing. It cannot show how the searches behave on kinds of traffic nobody thought of.
- **The numbers are counts of constructed cases, not rates.** Every case occurs once a day. "12 of 16" means twelve of sixteen runs that were built for this test.
- The dataset and its generator are not part of this repository: the generator is a traffic model of offensive tools.

## The dataset

| | Day 1 (tuning) | Day 2 (evaluation) |
| --- | ---: | ---: |
| Web requests | 274,901 | 285,141 |
| Proxy requests | 4,474 | 6,307 |
| Framework runs, default settings | 16 | 16 |
| Framework runs, changed defaults | 0 | 16 |
| Inside the network | 3 | 7 |
| Scanners that are not frameworks | 4 | 4 |
| Approved activity from allow-listed addresses | 2 | 2 |

Sources: web access logs of two public applications, an egress proxy that inspects TLS, an edge firewall, a DNS sensor, Windows Security and Sysmon, Linux syslog and endpoint agent records. Ordinary traffic runs all day: offices, integrations, monitors, a crawler, a developer, and the generator's own background visitors. Three further days of the same company without any framework run, generated earlier for the ARTEX pack, serve as extra background.

Benign traffic that shares something with a framework is included on purpose: approved scans from allow-listed addresses, internet scanners that are not frameworks, a monitor that sends only `Mozilla/5.0`, an old monitor with that string on a removed path, a script with a cut-off browser string, an office whose browsers send the strings some frameworks hard-code, a browser tab that keeps polling after its session expired, a developer who tries many wrong paths, a reporting integration whose URLs look like three kinds of probe, a partner at one address that browses, reads the API and receives calls on port 8000, a workstation that resolves names which look like callback pools, and a developer who resolves a real callback name from a workstation. These cases were constructed; they are plausible, not sampled from real traffic.

The generator models an imperfect pipeline. About nine in ten requests of a bulk scan reach the web log and a small share of single requests is lost, and 4 of the 20 hosts have a clock error of up to 1.1 seconds for part of a day. The numbers below are from the logs with true clocks. The evaluation with 0.2.0 was repeated on the copy that carries the clock errors: every run and every benign source came out the same on both days.

Settings used for the numbers below, as the app's README asks for: the allow-list holds the three approved addresses, and `aof_server_hosts` names the server networks. A later section shows what happens with the shipped defaults.

## Result on day 2 (evaluation day)

The source rollup of search 50 gives every source with findings a tier. A run counts as **alerted** when a source that holds findings of that run is at tier high or medium. For most runs that source is the address the run came from (for the cases inside the network: the host it ran on). For some it is only the server the run probed, because that server resolved a callback name; the rollup then names the server, and an analyst has to find the prober from there. The second pair of columns counts the runs alerted on their own address. In the tables further down, "(server only)" marks the others.

| | Runs | Alerted, 0.1.2 | Alerted, 0.2.0 | On own address, 0.1.2 | On own address, 0.2.0 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Framework runs, default settings | 16 | 11 | 12 | 11 | 11 |
| Framework runs, changed defaults | 16 | 10 | 10 | 9 | 9 |
| Inside the network | 7 | 2 | 4 | 2 | 4 |
| Scanners that are not frameworks | 4 | 0 | 0 | 0 | 0 |
| Benign sources that raise an alert | - | 1 | 0 | | |
| Benign sources with a low-tier finding (no alert) | - | 3 | 2 | | |
| Findings written, all searches | - | 301 | 204 | | |
| Three days without any run: findings / alerts | - | 0 / 0 | 0 / 0 | | |

Between the two versions on day 2: newly alerted on their own address with 0.2.0: CyberStrikeAI implant, default profile, 40 minutes; CyberStrikeAI implant, default profile, one call a minute for 50 minutes; PentAGI (default settings). No longer alerted on their own address: Strix (default settings). That is a cost of change 4 below; the run still alerts through the server that resolved its callback name.

The runs of day 2 were built to show 83 signature and artefact rule hits in the logs; 0.2.0 reports 74 of them, 0.1.2 reported 78. Which ones are missing, and why, is in the tables and notes below.

### Frameworks with default settings, day 2

| Framework | Tier 0.1.2 | Tier 0.2.0 | Rules that fired (0.2.0) | Built to show, not found |
| --- | --- | --- | --- | --- |
| CAI | medium | medium | `cai.ua.1`, `artefact: chrome_two_part` | - |
| Cairn | low | low | `behaviour: class_spread` | - |
| CyberStrike | high | high | `cyberstrike.crlf.cookie`, `cyberstrike.method.csprobe`, `cyberstrike.ssti.add`, `cyberstrike.upload.name`, `artefact: fixed_string`, `shared.ssti.7919x6841` | - |
| CyberStrikeAI | high | high | `cyberstrikeai.ua.1`, `cyberstrikeai.ua.3` | - |
| Decepticon | medium | medium | `decepticon.ua.1` | `artefact: bare_mozilla` |
| HexStrike AI | high | high | `behaviour: class_spread`, `hexstrike-ai.ua.1`, `hexstrike-ai.ua.2`, `hexstrike-ai.ua.3` | - |
| PentAGI | low | high | `behaviour: callback`, `behaviour: class_spread` | - |
| Pentest Swarm AI | high | high | `behaviour: class_spread`, `behaviour: oob_dns`, `pentest-swarm-ai.domain.invalid`, `pentest-swarm-ai.header.crlf`, `pentest-swarm-ai.marker.pstest`, `pentest-swarm-ai.ssti.191x193` | `artefact: fixed_string` |
| PentestAgent | low | low | `artefact: truncated` | - |
| PentestCode | high | high | `behaviour: callback`, `pentestcode.marker.pctst`, `shared.ssti.7919x6841` | `artefact: fixed_string` |
| PentestGPT | none | none | none | - |
| RedAmon | high | high | `behaviour: callback`, `behaviour: class_spread`, `behaviour: oob_dns`, `artefact: fixed_string`, `artefact: truncated`, `redamon.ua.1`, `redamon.ua.2`, `redamon.ua.3`, `redamon.ua.4`, `redamon.ua.5` | - |
| Shannon | medium | medium | `behaviour: class_spread`, `artefact: fixed_string` | - |
| StrikeAgent | high | high | `behaviour: spread_scan`, `strikeagent.ua.1`, `strikeagent.ua.2` | `artefact: fixed_string` |
| Strix | high | high (server only) | `behaviour: class_spread`, `behaviour: oob_dns` | `artefact: fixed_string` |
| Viper | none | none | none | `behaviour: callback` |

DeepAudit audits source code in a sandbox without network access and leaves nothing in these logs. The last column lists what a run was built to show and no search reported.

Not alerted with default settings:

- Cairn: one behaviour finding (`behaviour: class_spread`), and one behaviour finding alone is tier low. Model note: no client string of its own; four parallel workers; bulk scans are cut off by the 300-second task limit in the real system, not here.
- PentestAgent: one artefact finding (`artefact: truncated`), and one artefact alone is tier low.
- PentestGPT: no finding. Model note: no client string of its own; short bounded work units.
- Viper: no finding. Model note: read from documentation only; the handler port is outside the app's default callback ports.

The artefacts `fixed_string` and `bare_mozilla` are the two weakest: real clients send those strings too. They are reported only in scanning context (change 4 below), and these runs do not reach it: Decepticon, Pentest Swarm AI, PentestCode, StrikeAgent, Strix. The tier of each run in the table is the same without that finding. For Strix it decides whether the run's own address is alerted; see "What 0.2.0 no longer reports" below.

Viper's reverse connection goes to a port that is not among the app's callback ports, and nothing earlier in its run produced a finding that search 22 could join it to.

### Changed defaults, day 2

| Framework | What was changed | Tier 0.1.2 | Tier 0.2.0 | Rules that fired (0.2.0) | Built to show, not found |
| --- | --- | --- | --- | --- | --- |
| CAI | one browser string instead of every default | none | none | none | - |
| CyberStrikeAI | one browser string instead of every default | none | none | none | - |
| Decepticon | one browser string instead of every default | none | none | none | - |
| HexStrike AI | one browser string instead of every default | low | low | `behaviour: class_spread` | - |
| RedAmon | one browser string instead of every default | high | high | `behaviour: callback`, `behaviour: class_spread`, `behaviour: oob_dns` | - |
| StrikeAgent | one browser string instead of every default | low | low | `behaviour: spread_scan` | - |
| PentestAgent | one browser string instead of every default | none | none | none | - |
| CyberStrike | one browser string instead of every default | high | high | `cyberstrike.crlf.cookie`, `cyberstrike.method.csprobe`, `cyberstrike.ssti.add`, `cyberstrike.upload.name`, `shared.ssti.7919x6841` | - |
| Pentest Swarm AI | one browser string instead of every default | high | high | `behaviour: class_spread`, `behaviour: oob_dns`, `pentest-swarm-ai.domain.invalid`, `pentest-swarm-ai.header.crlf`, `pentest-swarm-ai.marker.pstest`, `pentest-swarm-ai.ssti.191x193` | - |
| PentestCode | one browser string instead of every default | high | high | `behaviour: callback`, `pentestcode.marker.pctst`, `shared.ssti.7919x6841` | - |
| Shannon | every pause six times longer | medium | medium | `behaviour: class_spread`, `artefact: fixed_string` | - |
| CyberStrike | every pause six times longer | high | high | `cyberstrike.crlf.cookie`, `cyberstrike.method.csprobe`, `cyberstrike.ssti.add`, `cyberstrike.upload.name`, `artefact: fixed_string`, `shared.ssti.7919x6841` | - |
| Pentest Swarm AI | every pause six times longer | high | high | `behaviour: class_spread`, `behaviour: oob_dns`, `pentest-swarm-ai.domain.invalid`, `pentest-swarm-ai.header.crlf`, `pentest-swarm-ai.marker.pstest`, `pentest-swarm-ai.ssti.191x193` | `artefact: fixed_string` |
| PentestCode | every pause six times longer | high | high | `behaviour: callback`, `pentestcode.marker.pctst`, `shared.ssti.7919x6841` | `artefact: fixed_string` |
| Strix | every pause six times longer | high (server only) | high (server only) | `behaviour: class_spread`, `behaviour: oob_dns` | `artefact: fixed_string` |
| StrikeAgent | without its proxy list | high | high | `strikeagent.ua.1`, `strikeagent.ua.2` | `artefact: fixed_string` |

6 of 16 runs with changed defaults are not alerted: CAI (none), CyberStrikeAI (none), Decepticon (none), HexStrike AI (low), StrikeAgent (low), PentestAgent (none). A framework that is recognised only by its client string is not recognised once the operator replaces that string. What still alerts is what the operator cannot change in a setting: probe constants in the payloads, reverse connections, callback names, and probing of several vulnerability classes. Of the 5 runs with every pause six times longer, each has the tier of its default run.

### Inside the network, day 2

| Case | Tier 0.1.2 | Tier 0.2.0 | Rules that fired (0.2.0) | Built to show, not found |
| --- | --- | --- | --- | --- |
| Someone runs frameworks from a workstation; their own requests leave through the proxy | high | high | `cyberstrikeai.ua.2`, `cyberstrikeai.ua.4`, `decepticon.ua.1`, `decepticon.ua.2`, `decepticon.ua.3`, `hexstrike-ai.ua.1`, `pentagi.ua.1`, `pentagi.ua.2`, `pentest-swarm-ai.ua.1`, `redamon.ua.6`, `strikeagent.ua.3`, `strikeagent.ua.4` | - |
| CyberStrikeAI implant, default profile, 40 minutes | none | high | `cyberstrikeai.beacon.paths` | - |
| CyberStrike's generated post-exploitation scripts on two hosts | high | high | `cyberstrike.linux.shm`, `cyberstrike.linux.stage`, `cyberstrike.windows.upload` | - |
| CyberStrikeAI implant with another client string | none | none | none | - |
| CyberStrikeAI implant with other paths | none | none | none | - |
| CyberStrikeAI implant, default profile, four minutes only | none | none | none | - |
| CyberStrikeAI implant, default profile, one call a minute for 50 minutes | none | high | `cyberstrikeai.beacon.paths` | - |

The implant rule keys on the default client string, the default paths and at least five minutes of activity. An implant with another client string, with other paths, or one that lives four minutes is outside it by design; the dataset shows that and nothing more.

### Not frameworks, day 2

| Scanner | Tier 0.1.2 | Tier 0.2.0 | Rules that fired (0.2.0) | Built to show, not found |
| --- | --- | --- | --- | --- |
| nikto | none | none | none | `behaviour: class_spread` |
| sqlmap | none | none | none | - |
| gobuster | none | none | none | - |
| template scan | low | low | `behaviour: class_spread` | - |

A scanner that probes four or more vulnerability classes gets the behaviour finding, as designed. One behaviour finding alone is tier low and does not alert. The nikto-style scan carries 15 probes of four classes by the labels of the traffic model; the app's patterns count three classes in its window, because its command-injection pattern covers `id`, `curl`, `wget`, `ping`, `nslookup` and `echo` and this scanner sends `cat` and `cmd.exe` probes. That is below the threshold of search 20.

### Benign sources with findings, day 2

| Source | Tier 0.1.2 | Tier 0.2.0 | Findings (0.2.0) |
| --- | --- | --- | --- |
| browser tab that keeps polling after its session expired | low | none | none |
| developer with a current Chrome string and many wrong paths | low | low | `artefact: fixed_string` x3 |
| old monitor on a removed path, client string Mozilla/5.0 | low | none | none |
| partner script with a cut-off browser string; partner integration, same address as the port-8000 service | high | low | `artefact: truncated` x93 |

Several things can sit behind one address; the first column lists all of them.
A cut-off browser string is an artefact that browsers do not produce, so the script that sends one is reported in the 15-minute windows in which it runs (93 findings over the day), at tier low. PentestAgent leaves the same single trace and gets tier low: the app cannot tell the two apart, and one artefact alone does not alert.

## What changed in 0.2.0, and the measurement behind each change

**1. Search 30 and hunt D1 no longer count CONNECT lines as requests**

The implant rule looks for an internal host whose requests to one destination are all on the implant's default paths, with its cut-off client string, over at least five minutes. A proxy that inspects TLS logs a CONNECT line for every tunnel and then the request inside it, both with the client's string. The CONNECT line has no path, so behind such a proxy the condition "only default paths" was never true.

Day 1: the implant with the default profile (about 480 requests in 40 minutes) produced no finding with 0.1.2 and a high-tier finding with 0.2.0. Self-test 94 now ships a case with CONNECT rows. A proxy that does not inspect TLS shows no paths at all; the rule is silent there, before and after.

**2. Search 22 reads blocked connections as well as allowed ones**

The network reader asked the data model for `action=allowed` only. Where the firewall lets few ports out, a reverse connection never gets through, but the attempt still shows that the server ran something the prober sent.

Day 1 lets only one extra port out of the DMZ. Three callbacks came from addresses with an earlier finding; two of them were blocked (PentAGI's listener ports, RedAmon's port 4444) and went unreported with 0.1.2. 0.2.0 reports both, and the finding says that the firewall stopped every attempt. PentAGI, whose requests to a target carry no client string of its own, moves from tier low to tier high. Day 2 lets port 4444 out, so only PentAGI's callback is blocked there, with the same result.

**3. Search 22 takes port 8000 for a callback only after a finding that is more than a client-string artefact**

Port 8000 is the default of one framework's tunnel and an everyday port for webhooks and internal APIs. Any earlier finding on the address used to be enough for the join, including a single weak client-string artefact. The new macro `aof_callback_ports_common` names such ports.

Day 1: one partner address holds people who browse the console, an integration, and a service that the API server calls on port 8000 six times a day. A browser tab there kept polling after its session expired and drew the weak `fixed_string` finding; 0.1.2 then reported the three calls to port 8000 that followed as callbacks and put the partner at tier high. With this change alone the partner stays at tier low. Day 2 arranges the case differently: the partner's weak finding is the cut-off string of a script, which change 4 does not touch, and all six calls follow it. Taking this change back on day 2 puts the partner at tier high again (table below). The tunnel of PentestCode on port 8000 is still reported on both days, because that run has probe-constant findings.

**4. Search 12 reports the two weakest artefacts only when the client errors fall on at least five different paths**

A bare `Mozilla/5.0` and the frameworks' fixed browser strings are also sent by real clients, so 0.1.2 asked for scanning context: at least ten client errors, at least 30 percent of the requests. A client that keeps asking for the same thing and is refused each time meets that as well.

Day 1, per source and 15-minute window, different paths with a client error: framework runs 9 (CyberStrike), 14 to 24 (Shannon), 15 (RedAmon); a browser tab polling after its session expired 3; an old monitor on a removed path 1. A developer who tries many wrong paths with a current Chrome string reaches 8 and keeps a low-tier finding. Pentest Swarm AI and PentestCode send many different URLs on 2 paths; they lose this weak finding and stay at tier high through their probe constants. Counting different URLs instead of paths was tried first and dropped: a client that adds a changing query value to every request makes every URL different, and the monitor reached five different URLs in some windows that way. Findings on day 1 went from 259 to 162; 95 of the 97 fewer findings are these two benign sources.

**5. The site KPI of search 40 counts only client strings that real browsers do not send**

The KPI for machine-written client strings fed the density model of searches 41 and 42. It counted every request with one of the frameworks' fixed browser strings, and some of those are simply the string of a browser version that real people use.

See the table below: on days without any run the old KPI counted tens of thousands of requests, in every 15-minute period, so a run that adds a few dozen could not stand out. The new KPI is zero on those days.

Each change taken back on its own, day 2 (everything else as in 0.2.0, which writes 204 findings and alerts on 26 sources):

| Change taken back | Findings | Sources alerted | Runs that lose their alert | Sources that gain an alert | Benign sources that gain a low-tier finding |
| --- | ---: | ---: | --- | --- | --- |
| Search 30 counts CONNECT lines again | 201 | 24 | CyberStrikeAI implant, default profile, 40 minutes; CyberStrikeAI implant, default profile, one call a minute for 50 minutes | none | none |
| Search 22 reads allowed connections only | 203 | 25 | PentAGI (default settings) | none | none |
| Port 8000 is treated like the other callback ports | 210 | 27 | none | partner script with a cut-off browser string; partner integration, same address as the port-8000 service | none |
| Search 12 without the condition on different paths | 299 | 27 | none | Strix (default settings), own address | browser tab that keeps polling after its session expired; old monitor on a removed path, client string Mozilla/5.0 |

The fifth change does not touch findings or alerts; its effect is in the KPI table below.

### Change 4 in numbers, day 2

Every source that sends one of the two weak artefacts and has, in one 15-minute window, at least ten client errors and at least 30 percent errors. 0.2.0 reports the artefact when the errors of that window fall on at least 5 different paths.

| Source | Artefact | Windows with enough errors | Most different error paths in one window | Windows reported by 0.2.0 |
| --- | --- | ---: | ---: | ---: |
| Shannon (default settings) | `artefact: fixed_string` | 1 | 41 | 1 |
| Shannon (every pause six times longer) | `artefact: fixed_string` | 2 | 20 | 2 |
| RedAmon (default settings) | `artefact: fixed_string` | 1 | 13 | 1 |
| developer with a current Chrome string and many wrong paths | `artefact: fixed_string` | 3 | 8 | 3 |
| CyberStrike (default settings) | `artefact: fixed_string` | 1 | 8 | 1 |
| CyberStrike (every pause six times longer) | `artefact: fixed_string` | 2 | 7 | 1 |
| Strix (default settings) | `artefact: fixed_string` | 1 | 4 | 0 |
| browser tab that keeps polling after its session expired | `artefact: fixed_string` | 8 | 3 | 0 |
| Pentest Swarm AI (default settings) | `artefact: fixed_string` | 1 | 3 | 0 |
| Pentest Swarm AI (every pause six times longer) | `artefact: fixed_string` | 1 | 2 | 0 |
| PentestCode (every pause six times longer) | `artefact: fixed_string` | 1 | 2 | 0 |
| StrikeAgent (without its proxy list) | `artefact: fixed_string` | 1 | 2 | 0 |
| PentestCode (default settings) | `artefact: fixed_string` | 1 | 2 | 0 |
| old monitor on a removed path, client string Mozilla/5.0 | `artefact: bare_mozilla` | 80 | 1 | 0 |

The number of different error paths does not separate the two groups cleanly: the benign sources below the threshold reach 1 and 3, the framework runs below it reach 2, 3, 4. The threshold was set on day 1, where no run lost a tier to it.

### What 0.2.0 no longer reports on day 2

- `artefact: fixed_string`: Pentest Swarm AI (default settings); PentestCode (default settings); Strix (default settings); Pentest Swarm AI (every pause six times longer); PentestCode (every pause six times longer); StrikeAgent (without its proxy list)

No run has a lower tier with 0.2.0 than with 0.1.2. One run is no longer alerted on its own address: Strix (default settings). With 0.1.2 its address was at tier medium through this artefact together with the behaviour finding; with 0.2.0 the behaviour finding stands alone there, which is tier low, and the alert for the run is the one on the server.

What this suggests for a next version, not done here: let client errors on requests that carry a probe pattern count as scanning context as well. The runs that lost the weak artefact send probes on few paths; the benign sources that lost it send none. Such a change needs a fresh evaluation day, because both days of this dataset have now been looked at.

### Site KPI for machine-written client strings (searches 40 to 42)

| | Requests counted per day, 0.1.2 | Requests counted per day, 0.2.0 |
| --- | ---: | ---: |
| Day without any run, day 1 | 28,511 | 0 |
| Day without any run, day 2 | 32,714 | 0 |
| Day without any run, day 3 | 45,714 | 0 |
| Tuning, day 1 | 37,860 | 260 |
| Evaluation, day 2 | 31,954 | 255 |

The KPI is stored per 15-minute period, 96 a day. With 0.1.2 every period of every day was above zero, and the largest period of a day without any run held 509 to 924 requests: ordinary browsers whose string is one that a framework hard-codes. A run adds 5 to 10 requests to this KPI in its period, so it could not stand out. With 0.2.0 the days without a run count nothing. On the two days with runs the KPI is 1 to 4 per period, all from one constructed benign script that sends a cut-off browser string all day (245 and 239 of the day's requests), and the two largest periods of each day (12 and 8 on day 1, 13 and 7 on day 2) are the periods in which the PentestAgent run and the CAI run send their strings. Whether the density model of searches 41 and 42 flags those periods was not tested: the AI Toolkit commands cannot be executed by the SPL model. A site with its own steady source of such strings should put that source on the allow-list or expect the model to learn it as normal.

## Day 1 (tuning day) for comparison

| | Runs | Alerted, 0.1.2 | Alerted, 0.2.0 | On own address, 0.1.2 | On own address, 0.2.0 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Framework runs, default settings | 16 | 11 | 12 | 10 | 11 |
| Inside the network | 3 | 2 | 3 | 2 | 3 |
| Scanners that are not frameworks | 4 | 0 | 0 | 0 | 0 |
| Benign sources that raise an alert | - | 1 | 0 | | |
| Findings written, all searches | - | 259 | 162 | | |

Day 1 numbers are not an evaluation: the changes were made to fit what day 1 showed.

## With the shipped defaults instead of your settings

Out of the box the allow-list holds one example address and `aof_server_hosts` is true for every host. On day 2 that adds these alerts:

- Approved penetration test with a framework (allow-listed address): tier high. Put the addresses of your own scanners and testers into `aof_allowlist_srcs`.
- A workstation: tier high, from `behaviour: oob_dns`. What happens on it: workstation resolves names that look like callback pools; developer workstation resolves a real callback name (own test, not a server). Set `aof_server_hosts` so that searches 22 and 23 look at servers only.

The workstation finding comes from the real callback name. The five names that only look like callback pools produce no finding with either setting.

## What this does not show

- Rules that need a request header or a body were not exercised, because the web logs of the dataset carry neither: `cyberstrike.host.poison`, `artefact: non_browser`, `pentest-swarm-ai.path.control`. The app's self-tests cover their matching logic.
- The two client strings that CyberStrike and PentestCode send only after a Cloudflare challenge (`cyberstrike.ua.1`, `pentestcode.ua.1`) and the catch-all `redamon.ua.7` do not occur in the dataset.
- Searches 41 and 42 (AI Toolkit density model) and 51 (`ai` command) cannot be executed by the SPL model.
- How real operators configure these frameworks, and what real background traffic looks like at your site, is not in a synthetic dataset. Treat the false-positive numbers as a check against the constructed look-alikes, not as a rate you will see.
- The mapping from log files to the rows the searches read (the work of add-ons and data models in Splunk) was done by hand for this test. A site whose add-ons fill the CIM fields differently can get different results; run search 00 first.
- One constructed case left no log record and therefore tested nothing: application server resolves a name that looks like a callback pool. The dataset's DNS sensor shows no lookups from the network segment that holds the resolver itself. Search 23 has the same blind spot wherever DNS is collected by a sensor between segments; resolver logs close it.
- Viper was modelled from its documentation only.

