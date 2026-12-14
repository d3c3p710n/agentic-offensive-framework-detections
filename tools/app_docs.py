#!/usr/bin/env python3
"""Write the app's README and search reference, then package the app as a reproducible archive."""
import csv
import gzip
import hashlib
import io
import json
import os
import tarfile

from common import APP, B, FW, INFO, KIND_LABEL, KIND_SEARCH, N, RULES, VAL, VERSION, md_cell, rules_for, search_of, write

LABEL = "Agentic Offensive Framework Detections"
S = {s["num"]: s for s in INFO["searches_list"]}
M = {m["name"]: m for m in INFO["macros_list"]}
flags = list(csv.DictReader(open(os.path.join(APP, "lookups", "aof_selftest_flags.csv"), encoding="utf-8")))
ROWS = {"90": INFO["selftest"]["web"], "91": INFO["selftest"]["tiers"], "92": INFO["selftest"]["classes"],
        "93": INFO["selftest"]["dns"], "94": sum(1 for r in flags if r["test"] == "beacon"), "95": INFO["selftest"]["host"],
        "96": sum(1 for r in flags if r["test"] == "burst"), "97": sum(1 for r in flags if r["test"] == "scan")}
SELFTESTS = sorted(ROWS)
assert SELFTESTS == sorted(s["num"] for s in INFO["searches_list"] if s["num"] >= "90"), "a self-test report without a row count"
NOT_OFFLINE = sorted({c for cmds in VAL["not_executed_offline"].values() for c in cmds})
assert VAL["reports_without_offline_run"] == ["41", "42"], VAL["reports_without_offline_run"]
NO_RUN = " and ".join(VAL["reports_without_offline_run"])
OWN = [f["name"] for f in FW if any(r["generic"] == "0" for r in rules_for(f["name"]))]
SHARED_ONLY = [f["name"] for f in FW if rules_for(f["name"]) and f["name"] not in OWN]
NONE = [f["name"] for f in FW if not rules_for(f["name"])]


def title(num):
    return S[num]["name"].split(" - ", 2)[2]


def schedule_rows():
    out = []
    for s in INFO["searches_list"]:
        if s["cron"]:
            out.append("| %s | `%s` | `%s` to `%s` |" % (md_cell(s["name"]), s["cron"], s["earliest"], s["latest"]))
    return "\n".join(out)


def rule_table():
    out = ["| Rule id | Kind | Frameworks | Confidence | Search |", "|---|---|---|---|---|"]
    for r in RULES:
        out.append("| `%s` | %s | %s | %s | %s |" % (r["aof_rule"], KIND_LABEL[r["kind"]], md_cell(r["frameworks"].replace(" | ", ", ")),
                                                      r["confidence"], search_of(r)))
    return "\n".join(out)


SETTINGS = [("aof_summary_index", "Where findings and KPIs are stored."),
            ("aof_allowlist_srcs", "Your own scanners, monitors and test machines. Dropped by the reports that read web and proxy requests "
                                   "(10 to 21, 30, 31 and 40), so their requests produce no findings there. Reports 22, 23 and 32 start from your "
                                   "own servers and hosts and do not apply it."),
            ("aof_server_hosts", "Which hosts count as your servers in DNS and firewall rows. **Set this before using searches 22 and 23.** "
                                 "With the default, a workstation that resolves a callback name is reported like a server."),
            ("aof_callback_ports_tstats", "The ports search 22 takes for callback ports. Written in tstats syntax, with the field name "
                                          "`All_Traffic.dest_port`, because the reader applies it inside its tstats call."),
            ("aof_callback_ports_common", "Default callback ports that ordinary services use as well. Search 22 counts a connection to one of them only "
                                          "when the address already has a finding that is more than a client-string artefact."),
            ("aof_web_rows", "Where inbound web requests come from: the CIM Web data model, or `aof_web_rows_raw` for raw logs."),
            ("aof_web_tstats_filter", "Extra filter on the inbound web rows."),
            ("aof_proxy_tstats_filter", "Which rows of the Web data model are your egress proxy. **Must not match inbound web logs.**"),
            ("aof_endpoint_rows", "Your endpoint process and script-block events. Has placeholders; fill it in before using search 32."),
            ("aof_summariesonly", "Read only accelerated data-model summaries."),
            ("aof_ml_summary_index", "Summary index of the ARTEX ML pack, if you run it."),
            ("aof_density_options", "Options handed to DensityFunction in search 41.")]


def readme():
    kinds = {}
    for r in RULES:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    return f"""# {LABEL}

Version {VERSION}. App folder: `aof_detections`. Built with Mythos 5.2.

Splunk content that looks for **LLM-driven offensive frameworks used against your own infrastructure**. It covers
{N['frameworks']} open-source frameworks. Every rule was derived by reading the framework's public source code at a pinned
commit, and every rule names the file and line it comes from (`lookups/aof_rules.csv`, column `source_refs`).

> **Read this first.** None of the frameworks was run, and the SPL in this app has **not been executed inside a Splunk
> instance**: none was available where it was built. The row-level logic of every report except the two AI Toolkit model reports
> ({NO_RUN}, which need `fit` and `apply`) was executed offline with a small
> model of SPL ({N['checks']} checks, {N['mutations']} deliberate faults all caught), which is not the same thing. Step 2 below
> runs {len(SELFTESTS)} self-test reports in *your* Splunk. Do not skip it. A match from this app is a lead for an analyst, not proof of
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

1. **Install.** Splunk Enterprise: *Apps > Manage Apps > Install app from file*, choose `aof_detections-{VERSION}.tar.gz`.
   Splunk Cloud: upload it as a private app; Splunk vets private apps with AppInspect on upload, and AppInspect has not been
   run on this package.
2. **Self-test.** Run reports **{SELFTESTS[0]}** to **{SELFTESTS[-1]}**. Each returns one row that must say `PASS`; `rows` is
   {", ".join(str(ROWS[k]) for k in SELFTESTS[:-1])} and {ROWS[SELFTESTS[-1]]}. A `FAIL`, an error or another row count means the SPL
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
{schedule_rows()}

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

**Rules.** {N['rules']} rules in `lookups/aof_rules.csv`:

| Kind | Rules | What it is | Weight |
|---|---|---|---|
| client string in the code | {kinds.get('named_client', 0) + kinds.get('named_client_egress', 0)} | A User-Agent that a framework hard-codes. | strong when it holds a product name |
| fixed probe constant | {kinds.get('probe_constant', 0)} | A constant from a framework's built-in probes: a multiplication, a marker word, a test host name, a control value, an invented HTTP method. | strong |
| machine-written client string or header | {kinds.get('artifact', 0)} | A browser string that stops after the WebKit token, a two-number Chrome version, a bare `Mozilla/5.0`, a fixed browser string, a non-browser `Accept` value. | weak, shared with other software |
| behaviour | 2 | Several vulnerability classes from one source in 15 minutes; one wordlist scan spread over many sources. | weak alone |
| callback | 2 | A server resolves a public callback name; a server connects back, or tries to and is blocked, to an address that probed it on a default listener port. | strong |
| implant default profile, host artefact | {kinds.get('beacon', 0) + kinds.get('host_artifact', 0)} | Default paths and client string of one framework's implant; file names and script text of one framework's generated scripts. | strong |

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
""" + "\n".join("| `%s` | `%s` | %s |" % (n, md_cell(M[n]["definition"]) if len(M[n]["definition"]) < 70 else "(see macros.conf)", d)
                for n, d in SETTINGS) + f"""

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
  names. {len(OWN)} of the {N['frameworks']} frameworks have rules of their own here. {len(SHARED_ONLY)} ({', '.join(SHARED_ONLY)}) are covered only
  by shared artefact rules, and {len(NONE)} ({', '.join(NONE)}) have no rule because their code holds no identifier of its own.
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
| Source references of all {N['indicators']} indicators, {N['tools']} tool defaults and {N['exposure']} exposure facts re-read from the pinned commits | 0 mismatches |
| Offline checks (`tests/test_app.py` in the source repository) | {N['checks']} of {N['checks']} pass |
| Deliberate faults planted in the macros, caught by the shipped self-tests | {N['mutations']} of {N['mutations']} |
| Executed in Splunk | no |
| AppInspect | not run |

The offline model executes `eval`, `where`, `stats`, `eventstats`, `sort`, `dedup`, `lookup`, `inputlookup`, `rename`, `table`,
`fields`, `head`, `addinfo`, `convert` and `mvexpand`. Not executed anywhere: {', '.join('`%s`' % c for c in NOT_OFFLINE)}.
The port filter of search 22 is part of a `tstats` call; the tests apply the same condition to the test rows.

## 9. Rules

{rule_table()}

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
"""


def search_reference():
    out = [f"# {LABEL} {VERSION}: search reference", "", "## Reports", "", "| Report | What it does | Schedule |", "|---|---|---|"]
    for s in INFO["searches_list"]:
        sched = "`%s`, `%s` to `%s`" % (s["cron"], s["earliest"], s["latest"]) if s["cron"] else "run by hand"
        state = {"alert": " Ships disabled.", "tiled": " Ships unscheduled.", "rolling": " Ships unscheduled.", "report": ""}[s["kind"]]
        out.append("| **%s** | %s | %s.%s |" % (md_cell(s["name"]), md_cell(s["desc"]), sched, state))
    out += ["", "## Macros", "", "| Macro | Purpose |", "|---|---|"]
    for m in INFO["macros_list"]:
        out.append("| `%s` | %s |" % (m["name"], md_cell(m["description"])))
    out += ["", "## Lookups", "", "| File | Content |", "|---|---|",
            "| `aof_rules.csv` | One row per rule: kind, frameworks, confidence, log source, description and the source references. |",
            "| `aof_indicators.csv` | Every indicator of every framework record, for reference and for use outside Splunk. |",
            "| `aof_selftest_*.csv` | Test rows and expected results for reports %s to %s. Documentation addresses only. |" % (SELFTESTS[0], SELFTESTS[-1])]
    return "\n".join(out)


def package():
    """Deterministic archive: sorted members, fixed times and owners, no executable bits."""
    members = []
    for base, dirs, files in os.walk(APP):
        dirs.sort()
        for f in sorted(files):
            members.append(os.path.join(base, f))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        seen_dirs = set()
        for path in sorted(members, key=lambda p: os.path.relpath(p, os.path.dirname(APP))):
            rel = os.path.relpath(path, os.path.dirname(APP)).replace(os.sep, "/")
            parts = rel.split("/")
            for i in range(1, len(parts)):
                d = "/".join(parts[:i])
                if d not in seen_dirs:
                    seen_dirs.add(d)
                    ti = tarfile.TarInfo(d)
                    ti.type, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = tarfile.DIRTYPE, 0o755, 1797120000, 0, 0, "", ""
                    tar.addfile(ti)
            data = open(path, "rb").read()
            assert os.path.splitext(rel)[1] in (".md", ".xml", ".conf", ".meta", ".csv") and len(data) <= 256 * 1024, rel
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = len(data), 0o644, 1797120000, 0, 0, "", ""
            tar.addfile(ti, io.BytesIO(data))
    raw = buf.getvalue()
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=0, filename="") as fh:
        fh.write(raw)
    name = "aof_detections-%s.tar.gz" % VERSION
    rel_dir = os.path.join(os.path.dirname(APP), "releases")
    os.makedirs(rel_dir, exist_ok=True)
    for old in os.listdir(rel_dir):
        os.remove(os.path.join(rel_dir, old))
    out = os.path.join(rel_dir, name)
    with open(out, "wb") as fh:
        fh.write(gz.getvalue())
    digest = hashlib.sha256(gz.getvalue()).hexdigest()
    with open(out + ".sha256", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("%s  %s\n" % (digest, name))
    json.dump({"file": name, "bytes": len(gz.getvalue()), "sha256": digest, "version": VERSION},
              open(os.path.join(B, "release.json"), "w"), indent=1)
    return name, len(gz.getvalue()), digest


if __name__ == "__main__":
    write(os.path.join(APP, "README.md"), readme())
    write(os.path.join(APP, "docs", "SEARCH_REFERENCE.md"), search_reference())
    print(package())
