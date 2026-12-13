# Agentic Offensive Framework Detections 0.2.0: search reference

## Reports

| Report | What it does | Schedule |
|---|---|---|
| **AOF - 00 - Check - Data readiness (run this first)** | Counts what the web base search returns in the last hour and checks the fields the searches need. Every check_ column should say ok. | run by hand. |
| **AOF - 10 - Detect - Client string hard-coded by a framework** | A request whose client string is one that a framework hard-codes. High confidence for the strings that contain a product name, medium for the others. Writes findings. | `10,25,40,55 * * * *`, `-25m@m` to `-10m@m`. Ships unscheduled. |
| **AOF - 11 - Detect - Fixed probe constants in requests** | A request that carries a constant from a framework's built-in probes: a fixed multiplication, marker word, test host name, control value or invented HTTP method. Needs the query string in the url field. Writes findings. | `11,26,41,56 * * * *`, `-26m@m` to `-11m@m`. Ships unscheduled. |
| **AOF - 12 - Detect - Machine-written client strings and non-browser Accept values** | Weaker, shared signals: a browser string that stops after the WebKit token, a two-number Chrome version, a browser string with an Accept value no browser sends, and, only when the same source also draws many client errors on at least five different paths, a bare Mozilla/5.0 or one of the frameworks' fixed browser strings. Writes findings. | `12,27,42,57 * * * *`, `-27m@m` to `-12m@m`. Ships unscheduled. |
| **AOF - 20 - Detect - Several vulnerability classes probed from one source** | Agent pipelines that run one specialist per vulnerability class probe several classes in the same minutes. Counts the classes per source and 15-minute window; four or more with at least 12 probing requests is a finding. Ordinary vulnerability scanners do the same, so this is a supporting signal. Writes findings. | `13,28,43,58 * * * *`, `-28m@m` to `-13m@m`. Ships unscheduled. |
| **AOF - 21 - Detect - One scan spread over many sources** | A wordlist scan sent through a rotating proxy list arrives as many sources that each fetch different, mostly missing paths with the same client string in the same five minutes. Writes findings. | `14,29,44,59 * * * *`, `-29m@m` to `-14m@m`. Ships unscheduled. |
| **AOF - 22 - Detect - Probing followed by a connection back from the probed server** | Joins outbound connections from your servers, allowed or blocked, with the sources this app flagged in the last 24 hours, on the ports the frameworks use by default for reverse shells and tunnels. A blocked attempt is reported as well, and the finding says so: the server ran something that tried to call back. A port that ordinary services use as well (macro aof_callback_ports_common, 8000 by default) counts only when the address has a finding that is more than a client-string artefact. Set the macro aof_server_hosts first. Writes findings. | `2,17,32,47 * * * *`, `-32m@m` to `-17m@m`. Ships unscheduled. |
| **AOF - 23 - Detect - Out-of-band callback names resolved by servers** | A server that resolves a random name under a public callback pool has usually just executed an injected command or fetched an injected address. Set the macro aof_server_hosts first, or every client that resolves such a name is reported. Writes findings. | `1,16,31,46 * * * *`, `-31m@m` to `-16m@m`. Ships unscheduled. |
| **AOF - 30 - Detect - Implant with default profile on the egress proxy** | Outbound requests from one internal host to one destination that use only the implant's five default paths with the cut-off browser string, ten or more times within one clock hour, with at least five minutes between the first and the last request. Hourly. Writes findings. | `6 * * * *`, `-66m@m` to `-6m@m`. Ships unscheduled. |
| **AOF - 31 - Detect - Framework client strings leaving your own network** | The same client strings seen going out through your proxy mean one of the frameworks is running inside your network. Put your own test machines on the allow-list. Writes findings. | `4,19,34,49 * * * *`, `-34m@m` to `-19m@m`. Ships unscheduled. |
| **AOF - 32 - Detect - Host artefacts of generated post-exploitation scripts** | File names and script text that the CyberStrike post-exploitation generators write on a compromised Linux or Windows host. Fill in the macro aof_endpoint_rows first. Writes findings. | `5,20,35,50 * * * *`, `-35m@m` to `-20m@m`. Ships unscheduled. |
| **AOF - 40 - Build - Site KPIs (every 15 min)** | Three numbers per 15 minutes for the whole site: requests with machine-written client strings, requests with probe constants, and sources that probed three or more vulnerability classes. Feeds searches 41 and 42. | `3,18,33,48 * * * *`, `-33m@m` to `-18m@m`. Ships unscheduled. |
| **AOF - 41 - Train - Site KPI density by hour of day (weekly)** | Learns the normal range of two site KPIs for each hour of the day with the AI Toolkit's DensityFunction. Needs at least two weeks of KPI rows from search 40. | `20 3 * * 0`, `-30d@d` to `@d`. Ships unscheduled. |
| **AOF - 42 - Detect - Site KPI outliers (AI Toolkit)** | Flags 15-minute periods in which the site sees unusually many machine-written client strings or multi-class probing sources for that hour of the day, and any period with a probe constant. A site-level early warning; the per-source searches say who. | `8,23,38,53 * * * *`, `-8d@m` to `now`. Ships unscheduled. |
| **AOF - 50 - Alert - Source rollup (route this one to the SOC)** | One row per source over the last 24 hours with every rule that fired and a tier. For callback, implant, egress and host findings the source is your own host. Route this alert, not the single detections. | `*/15 * * * *`, `-24h@m` to `now`. Ships disabled. |
| **AOF - 51 - Triage - LLM summary of flagged sources (ai command, manual)** | Optional: asks the model configured in the AI Toolkit for a short triage note per flagged source. Only the source address, severity tier, rule IDs, framework names and counts are sent, never a URL or client string. The note is advice for the analyst; it changes no alert. | run by hand. |
| **AOF - 90 - Selftest - Request matching** | Runs the three matching macros on the shipped test requests and compares with the expected rule ids. Must show PASS. | run by hand. |
| **AOF - 91 - Selftest - Rollup tiers** | Runs the rollup on shipped findings and compares the tier of each source with the expected tier. Must show PASS. | run by hand. |
| **AOF - 92 - Selftest - Vulnerability classes** | Runs the vulnerability-class patterns on shipped test requests, encoded and plain, and compares with the expected classes. Must show PASS. | run by hand. |
| **AOF - 93 - Selftest - Callback names** | Runs the callback-name pattern on shipped DNS names, including look-alikes. Must show PASS. | run by hand. |
| **AOF - 94 - Selftest - Implant rule** | Runs the implant rule on shipped proxy requests: three default-profile implants, one of them behind a proxy that logs a CONNECT row for every tunnel, and five look-alikes; two of the eight come as one-minute rows whose first and last request times decide. Must show PASS. | run by hand. |
| **AOF - 95 - Selftest - Host artefacts** | Runs the host artefact patterns on shipped command lines and script text. Must show PASS. | run by hand. |

## Macros

| Macro | Purpose |
|---|---|
| `aof_summary_index` | Dedicated summary index for this app's findings and KPIs. Create it and limit who may read and write it before you run a search that writes; findings hold source addresses and short samples of URLs and client strings. |
| `aof_summariesonly` | Set to summariesonly=true when the CIM data models are accelerated and you want to read only the summaries. |
| `aof_allowlist_srcs` | Quoted, comma-separated source addresses of your own scanners and monitoring. They are dropped from every search. |
| `aof_allowlist_filter` | Drops the allow-listed sources. |
| `aof_server_hosts` | Condition that is true for YOUR servers in DNS and network rows (for example: cidrmatch("10.20.0.0/16",src)). Default true() keeps every row. |
| `aof_web_rows_cim` | Inbound web rows from the CIM Web data model: one row per minute, source, destination, client string, method, URL and status. |
| `aof_web_tstats_filter` | Extra filter for the inbound web rows, in tstats syntax. Example: Web.dest_category=external_web. Default keeps everything. |
| `aof_proxy_tstats_filter` | Filter that keeps only your egress proxy's rows in the Web data model, in tstats syntax. Default: the Proxy dataset. IMPORTANT: this must not match your inbound web server logs, or searches 30 and 31 will report visitors as internal hosts. |
| `aof_web_rows_raw` | Alternative: rows straight from raw web or WAF logs. Replace YOUR_WEB_INDEX and YOUR_WEB_SOURCETYPE. Use this when you log the Accept header or request bodies, which the data model does not carry. |
| `aof_web_rows` | Which inbound web rows the searches read. Point it at aof_web_rows_raw if you prefer raw logs. |
| `aof_proxy_rows` | Outbound web rows from your egress proxy (see aof_proxy_tstats_filter). Each one-minute row also carries the time of its first and last request (aof_t0, aof_t1), because the row time itself is rounded down to the minute. |
| `aof_dns_rows` | DNS queries from the CIM Network Resolution data model: one row per five minutes, client and name. |
| `aof_net_rows` | Connections from the CIM Network Traffic data model, allowed and blocked: one row per five minutes, source, destination, port and action. Blocked attempts are read on purpose: a server that tries to call back has run something, whether or not the firewall let the connection out. |
| `aof_endpoint_rows` | Endpoint rows: process command lines, file events and PowerShell script blocks. Replace the placeholders; the searches read the field host_text. |
| `aof_norm` | Normalises a web row: lower-cased client string, upper-cased method, URL decoded twice, optional Host, body and Accept fields. |
| `aof_match_named` | Sets aof_named to the rule id when the client string is one that a framework hard-codes. Generated from the framework records. |
| `aof_match_constants` | Sets aof_const to the rule id when the request carries one of the fixed probe constants. Generated from the framework records. |
| `aof_match_artifacts` | Sets aof_art to the rule id for machine-written client strings and non-browser Accept values. These are weaker, shared signals. |
| `aof_classes` | Marks the vulnerability class a request probes, by simple patterns on the decoded URL and body. |
| `aof_rule_info` | Adds framework, rule kind and confidence for a rule id. |
| `aof_hit_fields` | Keeps one short sample of the URL and of the client string per finding. |
| `aof_clean` | Shortens the text fields of a finding and replaces every character outside a fixed safe set with an underscore, quotes and backslashes included. The text comes from the attacker, so it must not be able to add fields to the stored finding. |
| `aof_complete_windows_only` | Keeps only rows whose window (start aof_w, length aof_wlen seconds) lies completely inside the search time range, so a search run over an odd range never stores a half-counted window. |
| `aof_finish` | Last step before a finding is stored: clean the text fields, stamp the search start time as revision, keep the stored fields. |
| `aof_collect` | Writes findings to the summary index for the rollup. |
| `aof_hits_read` | Reads this app's findings. |
| `aof_ml_hits_map` | Turns a finding of the ARTEX ML pack into a behaviour finding of this app: one rule per model (artex.ml.m1, m2, m3, a1). |
| `aof_ml_summary_index` | Summary index of the ARTEX ML pack (app artex_ml_detections). Set it to that app's artex_summary_index value; its first releases used index=summary. |
| `aof_ml_hits` | Findings of the ARTEX ML pack, read as behaviour evidence by the rollup. Returns nothing when that pack is not installed or its index is not readable. |
| `aof_oob_match` | Marks DNS names under the public interactsh callback pools. The name is wrapped in a leading dot and a trailing dot and space, so the pattern needs no end-of-text anchor. |
| `aof_callback_ports` | Ports the frameworks use by default for reverse connections: 28000-29999 (PentAGI), 4444 (RedAmon), 8000 (PentestCode tunnel). |
| `aof_callback_ports_common` | Default callback ports that ordinary services use as well (webhooks, internal APIs). Search 22 counts a connection to one of them only when the address already has a finding that is more than a client-string artefact: a product name, a probe constant or a behaviour. Use false() to treat every callback port alike. |
| `aof_beacon_rule` | CyberStrikeAI implant with default profile: only the five default paths, the cut-off browser string, and at least five minutes between the first and the last request. CONNECT rows are left out first: a proxy that inspects TLS logs one for every tunnel, with the client string of the request inside it and no path, and the rule would otherwise never see only default paths. Reads the request times of each row (aof_t0, aof_t1) and falls back to the row time where a reader does not supply them. |
| `aof_host_norm` | Lower-cases the endpoint text field. |
| `aof_match_host` | Sets aof_host to the rule id for host artefacts of generated post-exploitation scripts. |
| `aof_density_options` | Options for DensityFunction. dist=auto lets the toolkit pick the distribution. |
| `aof_kpi_read` | Reads the site KPIs, one row per 15 minutes. |
| `aof_rollup` | One row per source with a tier. high: a client string with a product name, a fixed probe constant, or evidence from inside your network (callback, implant, host artefact, framework traffic leaving). medium: a hard-coded client string without a product name, or two different weaker signals. low: one weaker signal. Of several stored revisions of one finding (same window, source, destination, rule) the newest counts. |
| `aof_rollup_core` | The rollup logic without the steps that read the summary index. |

## Lookups

| File | Content |
|---|---|
| `aof_rules.csv` | One row per rule: kind, frameworks, confidence, log source, description and the source references. |
| `aof_indicators.csv` | Every indicator of every framework record, for reference and for use outside Splunk. |
| `aof_selftest_*.csv` | Test rows and expected results for reports 90 to 95. Documentation addresses only. |
