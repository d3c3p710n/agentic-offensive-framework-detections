#!/usr/bin/env python3
"""Write the generated documents of this repository: README, dossiers, docs/, data/*.csv, the manual hunts and artex/README.

Run after gen.py, manual.py, the tests and app_docs.py (see build_all.sh). Usage: python3 tools/build_repo.py [ARTEX_ARCHIVE]
"""
import csv
import io
import json
import os
import shutil
import sys

from common import (APP, B, FW, HUNTS, INFO, KIND_LABEL, KIND_SEARCH, LOGSRC, N, REPO, ROOT, RULES, SEEN_BY, SITE_PATH, VAL, VERSION,
                    code, md_cell, permalink, rules_for, search_of, write)

OUT = ROOT
REL = json.load(open(os.path.join(B, "release.json")))
SELFTESTS = sorted(s["num"] for s in INFO["searches_list"] if s["num"] >= "90")
SITE = "https://threatdossier.com"
# The README links to the reader's page only once that page is live; until then the link would lead nowhere.
SITE_LIVE = True
SITE_NOTE = "The same content is presented at %s%s.\n\n" % (SITE, SITE_PATH) if SITE_LIVE else ""
OWN = [f for f in FW if any(r["generic"] == "0" for r in rules_for(f["name"]))]
SHARED_ONLY = [f for f in FW if rules_for(f["name"]) and f not in OWN]
NONE = [f for f in FW if not rules_for(f["name"])]


NO_RULE_LEAD = {"deepaudit": "nothing on the network: it audits source code in a sandbox",
                "viper": "Metasploit traffic; read from documentation only",
                "cairn": "no identifier of its own; several workers probing at once with stock Kali tools",
                "pentestgpt": "no identifier of its own; the stock identifiers of the tools it drives"}


def src_link(f, ref):
    return "[%s](%s)" % (md_cell(ref), permalink(f, ref))


def strongest(f):
    """One line for the overview table: the best thing a defender can look for."""
    rs = rules_for(f["name"])
    kinds = [r["kind"] for r in rs if r["generic"] == "0"]
    parts = []
    if "probe_constant" in kinds:
        parts.append("fixed probe constants")
    if "named_client" in kinds:
        parts.append("client strings fixed in its code")
    if "beacon" in kinds or "host_artifact" in kinds:
        parts.append("implant or host artefacts")
    if "named_client_egress" in kinds and not parts:
        parts.append("client strings of its own housekeeping (operator side)")
    if not parts and rs:
        parts.append("shared artefacts only: a machine-written browser string")
    if not parts:
        parts.append(NO_RULE_LEAD.get(f["slug"], "no identifier of its own; behaviour and the tools it drives"))
    return ", ".join(parts)


def dossier(f):
    o = ["# %s" % f["name"], "", "| | |", "|---|---|", "| Kind | %s |" % md_cell(f["kind"]),
         "| Upstream | [%s](https://github.com/%s) |" % (f["upstream"], f["upstream"]),
         "| Read at | commit [`%s`](https://github.com/%s/tree/%s) of %s |" % (f["commit"][:10], f["upstream"], f["commit"], f["commit_date"]),
         "| Language | %s |" % md_cell(f["language"]), "| Licence of the upstream project | %s |" % md_cell(f["licence"]), "",
         f["summary"], "", "## How it runs", "", f["notes"]["execution"], "", "## What it does about being noticed", "", f["notes"]["stealth"], "",
         "## What a defender can see", "", f["notes"]["detection"], ""]
    if f["indicators"]:
        o += ["## Indicators", "",
              "Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt "
              "that the model may or may not follow. \"Shared\" means other software sends the same value.", "",
              "| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |", "|---|---|---|---|---|---|---|---|---|"]
        for i in f["indicators"]:
            o.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                i["type"], code(i["value"]), i["match"], SEEN_BY[i["side"]], LOGSRC[i["logsrc"]], i["conf"], "yes" if i["generic"] else "no",
                md_cell(i["note"]), src_link(f, i["ref"])))
        o.append("")
    else:
        o += ["## Indicators", "", "None. The code holds nothing that reaches a target's logs under a name of its own.", ""]
    if f["tools"]:
        o += ["## Tools it drives and their defaults", "", "| Tool | Default in the code | Source |", "|---|---|---|"]
        for t in f["tools"]:
            o.append("| %s | %s%s | %s |" % (md_cell(t["name"]), md_cell(t["defaults"]), (" (" + md_cell(t["note"]) + ")") if t["note"] else "",
                                             src_link(f, t["ref"])))
        o.append("")
    if f["exposure"]:
        o += ["## Services the framework itself exposes", "",
              "Operator side. Useful when you look for an installation inside your own network.", "",
              "| Service | Port | Source |", "|---|---|---|"]
        for e in f["exposure"]:
            o.append("| %s%s | %s | %s |" % (md_cell(e["what"]), (" (" + md_cell(e["note"]) + ")") if e["note"] else "", e["port"], src_link(f, e["ref"])))
        o.append("")
    rs = rules_for(f["name"])
    o += ["## Coverage in the Splunk app", ""]
    if rs:
        o += ["| Rule id | Kind | Confidence | Search |", "|---|---|---|---|"]
        o += ["| `%s` | %s | %s | %s |" % (r["aof_rule"], KIND_LABEL[r["kind"]], r["confidence"], search_of(r)) for r in rs]
        o.append("")
    else:
        o += ["No rule of its own. The behaviour searches (20, 21), the callback searches (22, 23) and the behaviour models of the "
              "ARTEX ML pack apply to any framework.", ""]
    o += ["## Limits", "", f["notes"]["limits"], "", "---", "",
          "Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md)."]
    return "\n".join(o)


def overview_table():
    o = ["| Framework | Kind | Read at | Indicators | Rules | Best lead |", "|---|---|---|---|---|---|"]
    for f in FW:
        o.append("| [%s](frameworks/%s.md) | %s | [`%s`](https://github.com/%s/tree/%s) | %d | %d | %s |" % (
            f["name"], f["slug"], md_cell(f["kind"]), f["commit"][:10], f["upstream"], f["commit"], len(f["indicators"]),
            len(rules_for(f["name"])), strongest(f)))
    return "\n".join(o)


def readme():
    return f"""# Agentic offensive frameworks: detection content

Detection content for **LLM-driven offensive frameworks used against your own infrastructure**: what each framework leaves
in web, proxy, DNS, firewall and endpoint logs, where in its source code that comes from, and Splunk searches that look for it.

- **{N['frameworks']} framework dossiers** in [`frameworks/`](frameworks/), each from a static reading of the public source at a pinned commit.
- **{N['indicators']} indicators**, every one with the file and line it comes from: [`data/indicators.csv`](data/indicators.csv), [`data/frameworks.json`](data/frameworks.json).
- **A Splunk app**, `aof_detections` {VERSION}: {N['searches']} reports ({N['rules']} rules; signature, behaviour, callback, AI Toolkit and LLM triage searches). Source in [`splunk/aof_detections/`](splunk/aof_detections/), package in [`splunk/releases/`](splunk/releases/).
- **{N['hunts']} manual hunts**, read-only and self-contained: [`splunk/manual_hunts.conf`](splunk/manual_hunts.conf).
- **ARTEX** has its own field guide and machine-learning app: [`artex/`](artex/).

> **Status.** Nothing in this repository was produced by running a framework, and the SPL has not been executed in a Splunk
> instance. The matching logic was executed offline on test rows ({N['checks']} checks). See [docs/VALIDATION.md](docs/VALIDATION.md).
> The searches were also measured on two days of synthetic logs in which the frameworks' traffic is modelled from the records,
> and changed where that showed a gap: [docs/EFFICACY.md](docs/EFFICACY.md). They were then reviewed from the attacker's side
> and changed again: [docs/REVIEW.md](docs/REVIEW.md).
> A match is a lead for an analyst. Approved penetration tests use the same tools and produce the same matches.

## The frameworks

{overview_table()}

ARTEX is covered separately: [`artex/README.md`](artex/README.md).

## Using it

**Splunk.** Install `splunk/releases/{REL['file']}` (SHA-256 `{REL['sha256']}`, {REL['bytes']:,} bytes) and follow the
[app README](splunk/aof_detections/README.md): self-tests first, then the data check, then the detections, then one alert.
For a one-off look, paste a search from [`splunk/manual_hunts.conf`](splunk/manual_hunts.conf); those write nothing.

**Other tools.** `data/indicators.csv` has one row per indicator with type, match mode, who sees it, confidence and source
line. `data/rules.csv` holds the app's rules with their patterns' descriptions and references.

**Reading order for one framework.** Its dossier says how it runs, what it does about being noticed, what a defender can
see and what the limits are. Start there before you trust a single indicator.

## What you will not find here

- No exploit code, no attack playbook, no advice on avoiding detection. The dossiers describe observable behaviour.
- No detection rates. Nothing was measured against a real run.
- No verdict on the projects or their authors. Most of these are open-source security-testing tools. The same properties
  that make them useful for an approved test make them usable against you.

## How this was made

Each framework was read at one commit. Facts went into a record ([`research/records/`](research/records/)); a script re-reads
every cited line from that commit and fails when the expected text is not there ([`research/build_records.py`](research/build_records.py)).
The Splunk app is generated from the records ([`tools/`](tools/)), so a rule cannot exist without a checked reference.
Details: [docs/METHOD.md](docs/METHOD.md). Coverage per framework: [docs/COVERAGE.md](docs/COVERAGE.md).
What the searches do on synthetic logs, and what was changed because of it: [docs/EFFICACY.md](docs/EFFICACY.md).
What a review of the searches from the attacker's side found, and what was changed because of it: [docs/REVIEW.md](docs/REVIEW.md).

{SITE_NOTE}## Licence

[MIT](LICENSE). It covers what this repository adds: the records, the generator, the tests, the Splunk app and the
documents. The frameworks keep their own licences; the short strings quoted from their code (client strings, constants,
default options) are quoted to identify them.

Built with Mythos 5.2.
"""


def coverage():
    cols = [("named_client", "Own client string"), ("probe_constant", "Probe constant"), ("artifact", "Shared artefact"),
            ("named_client_egress", "Operator-side client string"), ("beacon", "Implant profile"), ("host_artifact", "Host artefact")]
    o = ["# Coverage", "", "Number of rules of the Splunk app per framework and kind. An empty cell means the code holds nothing of that kind.", "",
         "| Framework | " + " | ".join(c[1] for c in cols) + " | Indicators recorded |", "|---|" + "---|" * (len(cols) + 1)]
    for f in FW:
        rs = rules_for(f["name"])
        o.append("| [%s](../frameworks/%s.md) | %s | %d |" % (f["name"], f["slug"], " | ".join(
            str(sum(1 for r in rs if r["kind"] == k)) if any(r["kind"] == k for r in rs) else "" for k, _ in cols), len(f["indicators"])))
    o += ["", "## Three groups", "",
          "**Rules of their own (%d):** %s." % (len(OWN), ", ".join(f["name"] for f in OWN)), "",
          "**Shared artefact rules only (%d):** %s. Their browser strings are fixed in the code, but other software sends the same or "
          "similar strings." % (len(SHARED_ONLY), ", ".join(f["name"] for f in SHARED_ONLY)), "",
          "**No rule (%d):** %s. These either wrap a general coding agent, audit source code without touching a target over the "
          "network, or were read from documentation only. What remains is behaviour and the stock identifiers of the tools they drive."
          % (len(NONE), ", ".join(f["name"] for f in NONE)), "",
          "## Rules that apply to every framework", "",
          "| Rule id | What it looks for | Search |", "|---|---|---|"]
    for r in RULES:
        if r["frameworks"] == "any":
            o.append("| `%s` | %s | %s |" % (r["aof_rule"], md_cell(r["description"]), search_of(r)))
    o += ["", "The per-source behaviour models of the ARTEX ML pack (bursts and pauses, client rotation, tool mix, path variety) do not depend "
          "on ARTEX either; the rollup of this app reads their findings."]
    return "\n".join(o)


def method():
    return f"""# Method

## What was read

{N['frameworks']} public repositories, each at one commit (listed in every dossier and in `data/frameworks.json`). For one of them, Viper, the
public repository holds documentation only; its dossier says so.

## What was recorded

For each framework: how it executes commands, what it does about being noticed, and three kinds of fact, each with a
reference `path:line` at the pinned commit.

- **Indicators**: something another party can observe. Each has a type (client string, header, path, payload, domain, port,
  file, behaviour), a match mode, who sees it (the attacked party, the operator's own network, a compromised host), a log
  source and a confidence:
  - **high**: written into the code path that sends it;
  - **medium**: a default that a setting or a model decision changes;
  - **low**: guidance in a prompt, which the model may or may not follow.
  Indicators that other software also sends are marked as shared.
  The match mode says how to read the value: `exact`, `prefix`, `contains`, `regex` (a regular expression), `range` (an
  inclusive range of port numbers) or `description` (a behaviour put into words; there is no string to match).
- **Tool defaults**: the options with which the framework calls scanners and other tools.
- **Exposed services**: ports of the framework's own consoles and listeners.

## How the references are checked

`research/build_records.py` re-reads every cited line from the pinned commit and compares it with the text the record expects
there. The build stops on any mismatch. Result for this release: {N['indicators']} indicators, {N['tools']} tool defaults and {N['exposure']}
exposure facts, 0 mismatches.

## From records to rules

`tools/gen.py` generates the Splunk app from the records. A rule that points at an indicator which is not in the records
stops the build. Client-string rules are generated from every non-shared client-string indicator. Probe-constant rules were
written by hand against the payload definitions in the code and carry the references of the indicators they implement.
Behaviour and callback rules apply to any framework and name the records that motivated them.

## What this method cannot do

- It reads code. It does not observe traffic. Request rates, concurrency, TLS fingerprints and client hints in the dossiers
  are what the code implies.
- The model decides most commands at run time. A dossier describes defaults and built-in tools, not everything a run can do.
- A commit is a snapshot. Identifiers change; each dossier gives the commit so you can compare.
- Absence of a rule is not absence of risk. See [COVERAGE.md](COVERAGE.md).

## Scope and conduct

Nothing was executed, no target was contacted, and no framework was operated. Credentials found in default configurations
are not reproduced. The content describes what a defender can observe and leaves out anything whose only use is to operate
or improve an attack tool.
"""


def validation():
    off = VAL["not_executed_offline"]
    cmds = sorted({c for v in off.values() for c in v})
    o = [f"""# Validation

| What | How | Result |
|---|---|---|
| Source references | every cited line re-read from the pinned commit | {N['indicators'] + N['tools'] + N['exposure']} references, 0 mismatches |
| Generated app | lint: no dollar signs or backslashes in SPL, every macro defined and used, every lookup shipped, each report's time range holds exactly the windows that ended since its last run | pass |
| Self-test reports {SELFTESTS[0]} to {SELFTESTS[-1]} | run with the offline SPL model on the shipped test rows | {len(SELFTESTS)} of {len(SELFTESTS)} `PASS` |
| Detection searches | row-level logic run on positive rows and look-alikes (documentation addresses only) | pass |
| Scheduled runs | searches 11, 20, 21 and 30 executed run by run, each with the time range the scheduler would give it; the runs together must store every window once and the same findings as one pass over the whole time | pass |
| Review from the attacker's side | constructed cases against 0.2.0, the changes of 0.3.0 and a second run of the measurements | see [REVIEW.md](REVIEW.md) |
| Synthetic logs | two days of logs of a fictional company written with EvidenceForge, with framework traffic modelled from the records and benign look-alikes; the shipped search text run on them with the offline model, tuned on day 1 and reported on day 2 | see [EFFICACY.md](EFFICACY.md) |
| Reports with no offline run | {" and ".join(VAL["reports_without_offline_run"])}: they rest on `fit` and `apply`, which the model cannot run | open until run in Splunk |
| Rule sources | every rule cites file-and-line references of recorded indicators; for client-string and `Accept` rules the cited string must satisfy the rule's own condition | {VAL["rule_source_lines"]} lines cited, {VAL["rule_source_lines_matched"]} strings matched |
| Manual hunts | same rows as the app searches | {N['hunts']} of {N['hunts']} agree |
| Deliberate faults | {N['mutations']} single changes planted in the macros; the shipped self-tests must fail | {N['mutations']} of {N['mutations']} caught |
| All of the above | `python3 tests/test_app.py` | {N['checks']} checks, {VAL['failed']} failed |
| Splunk | not executed in any Splunk instance | open |
| Splunk AppInspect | not run | open |
| Real traffic of any framework | none captured, none generated | open |

## The offline model

`tools/splmini.py` and `tools/splx.py` implement a subset of SPL in Python, written from the Splunk documentation: `eval`,
`where`, `stats`, `eventstats`, `streamstats`, `sort`, `dedup`, `lookup`, `inputlookup`, `rename`, `table`, `fields`, `head`,
`addinfo`, `convert`, `mvexpand` and the eval functions the app uses. It exists to catch logic errors early. It is not Splunk, and a
difference between the two is possible. That is why the app ships self-test reports: they run the real macros on the same
test rows inside Splunk and compare with the same expected results.

## Not executed anywhere

Commands the offline model does not implement: {', '.join('`%s`' % c for c in cmds)}. Per report:
""", "| Report | Not executed |", "|---|---|"]
    for name, v in off.items():
        o.append("| %s | %s |" % (md_cell(name), ", ".join("`%s`" % c for c in v)))
    o += ["", "For `join` and `append` the test runs both sides with the model and combines them in Python. The reader of search 22 filters on "
          "the callback ports inside its `tstats` call; the test applies the same condition, with the data model prefix taken off, to "
          "its rows. That `tstats` accepts the condition as written is not tested.", "",
          "Three things the model assumes about Splunk carry the changes of 0.3.0, and reports 94, 96 and 97 are there to confirm them "
          "in a real instance: `mvexpand` gives one result per value of a field built with `mvappend`; `values()` and `dc()` over a "
          "field that holds several values count each value; and `inputlookup append=true` adds the rows of a lookup file to the "
          "results so far.", "",
          "## What would close the open rows", "",
          "1. Install the app in a Splunk instance and run reports %s to %s." % (SELFTESTS[0], SELFTESTS[-1]),
          "2. Run report 00 and the detections on real web logs for a week and review what they flag.",
          "3. Run one framework at a time against a lab target you own and compare its traffic with its dossier.",
          "4. Run AppInspect on the package."]
    return "\n".join(o)


def sources():
    o = ["# Sources", "", "## Framework repositories", "", "| Framework | Repository | Commit | Date |", "|---|---|---|---|"]
    for f in FW:
        o.append("| %s | https://github.com/%s | `%s` | %s |" % (f["name"], f["upstream"], f["commit"], f["commit_date"]))
    o += ["", "## Other references", "",
          "- ProjectDiscovery, interactsh: default public servers `oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`, `oast.me` "
          "(https://github.com/projectdiscovery/interactsh and https://projectdiscovery.io/blog/interactsh-v1, 24 January 2022); `interact.sh` is the "
          "older public server.",
          "- Splunk, Search Reference, `tstats` (child datasets with `nodename`, `fillnull_value`, comparisons in the WHERE clause): "
          "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.4/search-commands/tstats",
          "- Splunk, Search Reference, `join` (the subsearch of a join keeps 50,000 results and runs for 60 seconds by default; `max=0`): "
          "https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.4/search-commands/join",
          "- Splunk, Search Manual, About subsearches (a time range written in the main search does not apply to a subsearch): "
          "https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.3/subsearches/about-subsearches",
          "- Splunk, Search Manual, Specify time modifiers in your search (a time range in a saved search overrides the one it is run with): "
          "https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.3/specify-time-ranges/specify-time-modifiers-in-your-search",
          "- Splunk, Search Reference, `mvexpand`: "
          "https://help.splunk.com/en/splunk-cloud-platform/spl-search-reference/10.4.2604/search-commands/mvexpand",
          "- Client strings in IIS W3C logs carry a plus sign for every space: Screaming Frog, An SEO's Guide To W3C Log Files, "
          "https://www.screamingfrog.co.uk/an-seos-guide-to-w3c-log-files/ ; field names: Microsoft, W3C Logging, "
          "https://learn.microsoft.com/windows/desktop/Http/w3c-logging",
          "- Splunk AI Toolkit documentation: DensityFunction, `fit`, `apply`, the `ai` command.",
          "- Splunk Common Information Model: Web, Network Resolution, Network Traffic, Endpoint."]
    return "\n".join(o)


def artex_readme(have_archive):
    arch = ("The archive in this folder, `artex_ml_detections-1.0.1-defender.tar.gz`, is a byte-for-byte copy of the file published there "
            "(SHA-256 `da769d2d088dcda92ee9fdfbd9607250161f6c815af2912c3ba70c1388b5d391`, 34,702 bytes).") if have_archive else \
           "Download the archive from that page; its size and SHA-256 are printed next to the link."
    return f"""# ARTEX

ARTEX has its own field guide: **Operation ARTEX Freeze**, {SITE}/operation-artex-freeze/

- 29 manual Splunk hunts for web, identity, endpoint, network and cloud logs, with the telemetry each one needs:
  {SITE}/operation-artex-freeze/artex-manual-searches.conf
- The ARTEX ML pack for the Splunk AI Toolkit, app id `artex_ml_detections`, defender edition 1.0.1. {arch}

## How the two apps work together

The ARTEX ML pack measures how a source behaves in 15-minute windows: bursts and pauses, client strings that change between
bursts, unrelated tool families from one address, path variety, error rates. None of that is specific to ARTEX. Frameworks
that drive many stock tools from one address produce the same kind of windows.

The rollup of `aof_detections` (report 50) reads the ML pack's findings through the macro `aof_ml_hits` and counts each model
(M1, M2, M3, A1) as one behaviour rule. Two models on one source, or one model together with an artefact rule, raise the
source to the medium tier. Set `aof_ml_summary_index` to the index the ML pack writes to.
"""


def manual_conf():
    head = ["# Agentic offensive frameworks: manual Splunk hunts", "# Read-only. Select a time range and check that the data model each search names is populated.",
            "# Not executed in a Splunk instance. A match is a lead; review it before you act.", ""]
    st = []
    for h in HUNTS["hunts"]:
        st.append("\n".join(["[Agentic frameworks - %s - %s]" % (h["code"], h["title"]),
                             "description = %s %s %s Reference: %s." % (h["signal"], h["telemetry"], h["caveat"], h["reference"]),
                             "enableSched = 0", "dispatch.earliest_time = -24h", "dispatch.latest_time = now",
                             "search = " + " ".join(line.strip() for line in h["query"].split("\n")), ""]))
    return "\n".join(head) + "\n" + "\n".join(st)


def csv_text(cols, rows):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(cols)
    for r in rows:
        w.writerow([r.get(c, "") for c in cols])
    return buf.getvalue()


def check_links():
    """Every relative link in the README, the documents, the dossiers and the app's README must point at a file of this repository.
    docs/EFFICACY.md is not generated here (the dataset behind it is not in the repository), so a missing copy would otherwise go unnoticed."""
    import re
    pages = [os.path.join(OUT, "README.md"), os.path.join(APP, "README.md"), os.path.join(OUT, "artex", "README.md")]
    for folder in ("docs", "frameworks"):
        pages += [os.path.join(OUT, folder, n) for n in sorted(os.listdir(os.path.join(OUT, folder))) if n.endswith(".md")]
    bad = []
    for page in pages:
        text = open(page, encoding="utf-8").read()
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue
            path = os.path.normpath(os.path.join(os.path.dirname(page), target.split("#")[0]))
            if not os.path.exists(path):
                bad.append("%s -> %s" % (os.path.relpath(page, OUT), target))
    if bad:
        raise SystemExit("links to files that do not exist:\n  " + "\n  ".join(bad))
    return len(pages)


def main():
    for d in ("frameworks",):                      # generated folders are rebuilt from scratch
        if os.path.isdir(os.path.join(OUT, d)):
            shutil.rmtree(os.path.join(OUT, d))
    write(os.path.join(OUT, "README.md"), readme())
    for f in FW:
        write(os.path.join(OUT, "frameworks", f["slug"] + ".md"), dossier(f))
    write(os.path.join(OUT, "docs", "COVERAGE.md"), coverage())
    write(os.path.join(OUT, "docs", "METHOD.md"), method())
    write(os.path.join(OUT, "docs", "VALIDATION.md"), validation())
    write(os.path.join(OUT, "docs", "SOURCES.md"), sources())
    shutil.copy(os.path.join(APP, "lookups", "aof_indicators.csv"), os.path.join(OUT, "data", "indicators.csv"))
    shutil.copy(os.path.join(APP, "lookups", "aof_rules.csv"), os.path.join(OUT, "data", "rules.csv"))
    write(os.path.join(OUT, "splunk", "manual_hunts.conf"), manual_conf())
    os.makedirs(os.path.join(OUT, "artex"), exist_ok=True)
    if len(sys.argv) > 1:                          # the published defender archive, copied byte for byte
        shutil.copy(sys.argv[1], os.path.join(OUT, "artex", os.path.basename(sys.argv[1])))
    have = os.path.isfile(os.path.join(OUT, "artex", "artex_ml_detections-1.0.1-defender.tar.gz"))
    write(os.path.join(OUT, "artex", "README.md"), artex_readme(have))
    print("written: README.md, %d dossiers, docs/, data/, splunk/manual_hunts.conf, artex/README.md" % len(FW))
    print("links: every relative link in %d pages points at a file of the repository" % check_links())


if __name__ == "__main__":
    main()
