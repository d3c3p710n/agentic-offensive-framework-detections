#!/usr/bin/env python3
"""Manual, read-only hunts built from the same matching text as the app.

Each hunt is one self-contained search: no macros, no lookups, nothing written. The matching part of every hunt is the
text of a tested app macro (the case() lists, the class patterns, the implant rule), so tests/test_app.py can run it on
the same rows. The head of every hunt (tstats and rename) reads CIM data models and cannot be executed offline.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen  # noqa: E402
from splmini import split_top  # noqa: E402

M = dict((n, d) for n, d, _ in gen.MACROS)
PATH_EXPR = 'lower(mvindex(split(replace(url,"^[A-Za-z]+://[^/]+",""),"?"),0))'
assert PATH_EXPR.replace("url", "aof_url") in M["aof_norm"]
TXT_EXPR = 'lower(urldecode(urldecode(url)))." "'
CTIME = "convert ctime(first_seen) ctime(last_seen)"
# IIS writes the client string with a plus sign for every space; the hunts read it the way the app does
UA_PLUS = 'eval aof_ua=if(match(aof_ua,"[+]") AND NOT match(aof_ua," "),replace(aof_ua,"[+]"," "),aof_ua)'
assert UA_PLUS[len("eval "):] in M["aof_norm"]
UA_EVAL = ["eval aof_ua=lower(http_user_agent)", UA_PLUS]


def case_lines(field, rules):
    """The same case() as the app macro, one condition per line."""
    pairs = ["%s,%s" % (r["cond"], gen.q(r["id"])) for r in rules]
    flat = "eval %s=case(%s)" % (field, ",".join(pairs))
    return "eval %s=case(\n    %s)" % (field, ",\n    ".join(pairs)), flat


NAMED_LINES, NAMED_FLAT = case_lines("rule", gen.NAMED)
CONST_LINES, CONST_FLAT = case_lines("rule", gen.CONSTS)
STRONG = [r for r in gen.ARTS if r["id"] in ("family.ua.truncated", "family.ua.chrome_two_part")]
ART_LINES, ART_FLAT = case_lines("rule", STRONG)
LINUX = [r for r in gen.OTHER if r["id"].startswith("cyberstrike.linux.")]
HOST_LINES, HOST_FLAT = case_lines("rule", LINUX)
assert NAMED_FLAT.replace("eval rule=", "eval aof_named=") == M["aof_match_named"]
assert CONST_FLAT.replace("eval rule=", "eval aof_const=") == M["aof_match_constants"]
def segs(name):
    return [x.strip() for x in split_top(M[name], "|")]


def names(rules):
    return sorted({n for r in rules for n in r["frameworks"].split(" | ")})


CLASSES, OOB = segs("aof_classes"), segs("aof_oob_match")
BEACON = segs("aof_beacon_bins") + segs("aof_windows_60m_by_30m") + segs("aof_beacon_rule")
N_CLASSES = len(gen.CLASSES)
CLS_SUMS = " ".join("sum(c_%s) as c_%s" % (n, n) for n, _ in gen.CLASSES)
CLS_COUNT = "+".join("if(c_%s>0,1,0)" % n for n, _ in gen.CLASSES)
# the hunts repeat the thresholds of the app's behaviour rules; the build stops if the app's macros say something else
assert "where classes>=%d AND requests>=%d" % (gen.CLASS_MIN, gen.CLASS_REQUESTS) in M["aof_class_rule"]
SPREAD_SOURCE = "where not_found>=%d AND not_found>=%s*requests" % (gen.SPREAD_SOURCE_NOT_FOUND, gen.SPREAD_SOURCE_SHARE)
SPREAD_GROUP = "where sources>=%d AND not_found>=%d AND paths>=%s*not_found AND largest<=%s*not_found" % (
    gen.SPREAD_SOURCES, gen.SPREAD_NOT_FOUND, gen.SPREAD_PATH_SHARE, gen.SPREAD_TOP_SHARE)
assert SPREAD_SOURCE in M["aof_spread_rule"] and M["aof_spread_rule"].endswith(SPREAD_GROUP)
assert "aof_b-300" in M["aof_windows_15m_by_5m"] and "aof_b-600" in M["aof_windows_15m_by_5m"] and "_time%300" in M["aof_class_bins"]

WEB = "| tstats summariesonly=true count AS requests min(_time) AS first_seen max(_time) AS last_seen\n    FROM datamodel=Web.Web"
PROXY = WEB + "\n    WHERE nodename=Web.Proxy"
# tstats leaves out every row that has no value in one of its group-by fields. Two hunts group by the HTTP method although only
# a part of their logic needs it: they ask tstats to fill missing values, then drop the rows that lack a field they cannot do without.
FILL = "(none)"
FILLED = 'summariesonly=true fillnull_value="%s"' % FILL
HUNTS = []


def present(*fields):
    return "where " + " AND ".join('%s!="%s"' % (f, FILL) for f in fields)


def hunt(code, id_, title, platform, perspective, signal, telemetry, head, body, triage, caveat, reference, frameworks):
    lines = head.split("\n") + ["| " + seg for seg in body]
    HUNTS.append(dict(code=code, id=id_, title=title, platform=platform, perspective=perspective, signal=signal,
                      telemetry=telemetry, query="\n".join(lines), head_lines=len(head.split("\n")), triage=triage, caveat=caveat,
                      reference=reference, frameworks=frameworks))


FW_NAMED = names(gen.NAMED)
hunt("A1", "hard-coded-client-string", "A client string that a framework hard-codes", "Splunk CIM · Web", "Victim side",
     "An inbound request carries a client string that is written into the source code of one of the frameworks. "
     "The rule column says which one; its first part is the framework.",
     "Proxy, WAF or web server request logs mapped to the accelerated Web model with the original User-Agent, the client "
     "address and the receiving application. Select the time window before running.",
     WEB + "\n    BY Web.src Web.dest Web.http_user_agent\n| rename Web.* AS *",
     UA_EVAL + [NAMED_LINES, "where isnotnull(rule)", CTIME,
                "table dest src http_user_agent rule requests first_seen last_seen"],
     "Find the requests in the original access logs. Compare the application, time and source with your approved "
     "assessments, then look at the response codes and at what the same source did before and after.",
     "A client chooses its own User-Agent, and several frameworks tell the model to avoid identifiable names. A match is a "
     "lead about the request; an approved test produces the same value, and the absence of a match says nothing.",
     "App search 10; framework records, type ua", FW_NAMED)

hunt("A2", "fixed-probe-constant", "A request carries a fixed probe constant", "Splunk CIM · Web", "Victim side",
     "A URL holds a constant that a framework's built-in probes always send: a fixed multiplication for template "
     "injection, a marker word, a reserved test host name or an invented HTTP method. One more constant, the control "
     "value of a URL-override probe, shows up as a path only behind a front end that applies such a header.",
     "Accelerated Web model with the full URL including the query string, the client address and the receiving "
     "application. The HTTP method is needed for the invented-method constant only; rows without it are still read. "
     "Probes sent in a request body or a header are not visible here.",
     WEB.replace("summariesonly=true", FILLED) + "\n    BY Web.src Web.dest Web.http_method Web.url\n| rename Web.* AS *",
     [present("src", "dest", "url"), "eval aof_method=upper(http_method), aof_txt=" + TXT_EXPR, CONST_LINES, "where isnotnull(rule)",
      "stats sum(requests) as requests min(first_seen) as first_seen max(last_seen) as last_seen max(url) as sample_url by src dest rule",
      CTIME, "table dest src rule requests sample_url first_seen last_seen"],
     "Open the matching requests and their responses. A probe that was answered with the computed result or with the "
     "injected header means the weakness is real; treat that as an incident on the application, whoever sent it.",
     "These constants come from the probe code, so they survive a changed client string. They identify the probe set, "
     "not the operator: an approved test with the same framework sends the same values.",
     "App search 11; framework records, types payload, path and header",
     names(gen.CONSTS))

hunt("A3", "machine-written-browser-string", "A browser string that no browser sends", "Splunk CIM · Web", "Victim side",
     "A client string stops after the WebKit token, or carries a Chrome version with two numbers where Chrome sends "
     "four. Both forms are written by hand into the code of several frameworks.",
     "Accelerated Web model with the original User-Agent, client address and receiving application.",
     WEB + "\n    BY Web.src Web.dest Web.http_user_agent\n| rename Web.* AS *",
     UA_EVAL + [ART_LINES, "where isnotnull(rule)", CTIME,
                "table dest src http_user_agent rule requests first_seen last_seen"],
     "Look at what else the source requested in the same minutes: probing paths, error codes, sign-in attempts. "
     "Check whether an in-house script or monitor sends the same string.",
     "Other software copies these shortened strings too. On their own they show an automated client, not an attack "
     "framework. Use them together with the other hunts.",
     "App search 12; framework records marked as shared with other software", names(STRONG))

hunt("B1", "several-vulnerability-classes", "One source probes several vulnerability classes at once", "Splunk CIM · Web", "Victim side",
     "Within 15 minutes one source sends at least 12 probing requests across four or more of these classes, to one "
     "application or to several: SQL injection, cross-site scripting, path traversal, server-side request forgery, "
     "command injection, template injection, header injection.",
     "Accelerated Web model with the full URL including the query string. The class patterns read the URL after decoding "
     "it twice; payloads in request bodies are not visible. The 15-minute windows start every five minutes, so probing "
     "that lasts up to ten minutes is counted whole wherever it falls on the clock; each source is listed once, with the "
     "largest counts of its windows.",
     "| tstats summariesonly=true count AS requests\n    FROM datamodel=Web.Web\n    BY Web.src Web.dest Web.url _time span=5m\n| rename Web.* AS *",
     ["eval aof_n=requests, aof_txt=" + TXT_EXPR] + CLASSES + [
         "where aof_payload>0",
         "stats " + CLS_SUMS + " sum(aof_n) as probing_requests max(url) as sample_url by src dest _time",
         "eval aof_w=mvappend(_time,_time-300,_time-600)", "mvexpand aof_w", "eval aof_w=tonumber(aof_w)",
         "stats " + CLS_SUMS + " sum(probing_requests) as probing_requests dc(dest) as destinations max(sample_url) as sample_url by src aof_w",
         "eval classes=" + CLS_COUNT,
         "where classes>=%d AND probing_requests>=%d" % (gen.CLASS_MIN, gen.CLASS_REQUESTS),
         "stats max(classes) as classes max(probing_requests) as probing_requests max(destinations) as destinations min(aof_w) as first_window "
         "max(aof_w) as last_window max(sample_url) as sample_url by src",
         "convert ctime(first_window) ctime(last_window)",
         "table src classes probing_requests destinations sample_url first_window last_window"],
     "Read the request sequence. Frameworks that run one specialist agent per class probe the classes side by side; a "
     "classic scanner usually works through them one after another. Then check the responses for signs of success.",
     "Ordinary vulnerability scanners and approved tests match as well. The patterns are deliberately simple and miss "
     "encoded or unusual payloads.",
     "App search 20; framework records, type behaviour", ["Shannon", "Pentest Swarm AI", "PentestCode", "CyberStrike"])

hunt("B2", "scan-spread-over-sources", "One wordlist scan arrives from many sources", "Splunk CIM · Web", "Victim side",
     "In five minutes at least five sources together send 80 or more requests that are answered 404 to one application "
     "with the same client string. A source counts when at least five of its requests, and at least four in five of all "
     "its requests, are answered 404. The missing paths are mostly different ones (at least two different paths for every "
     "five of those requests) and no single source sends more than three fifths of them.",
     "Accelerated Web model with client address, receiving application, User-Agent, URL and status. The client address "
     "must be the real one, not your load balancer or CDN node.",
     "| tstats summariesonly=true count AS requests\n    FROM datamodel=Web.Web\n    BY Web.src Web.dest Web.http_user_agent Web.url Web.status _time span=5m\n| rename Web.* AS *",
     ["eval aof_path=" + PATH_EXPR + ", not_found=if(status=404,requests,0)", "eval nf_path=if(status=404,aof_path,null())",
      "stats sum(requests) as requests sum(not_found) as not_found values(nf_path) as nf_paths by dest http_user_agent src _time",
      SPREAD_SOURCE,
      "stats dc(src) as sources sum(requests) as requests sum(not_found) as not_found dc(nf_paths) as paths max(not_found) as largest by dest http_user_agent _time",
      SPREAD_GROUP,
      "table _time dest http_user_agent sources requests not_found paths"],
     "List the sources of that window and look them up: public proxy lists and anonymisation services are typical. "
     "Then look for the few paths that were answered with 200 or 403; those are what the scan found.",
     "A site behind a CDN or NAT sees one scan as many sources. A broken link checker with several workers can look "
     "the same. Only sources whose own requests are mostly answered 404 are counted, so ordinary visitors with the same "
     "client string do not change the result.",
     "App search 21; StrikeAgent record (rotating public proxies in live-target mode)", ["StrikeAgent AtkBrain-Flash"])

hunt("C1", "callback-name-resolved", "A server resolves an out-of-band callback name", "Splunk CIM · Network Resolution", "Victim side",
     "A host resolves a name under one of the public interactsh callback domains. On a server this usually means it has "
     "just run an injected command or fetched an injected address.",
     "DNS query logs from your resolvers mapped to the accelerated Network Resolution model, with the querying host. "
     "Scope the result to your servers.",
     "| tstats summariesonly=true count AS queries min(_time) AS first_seen max(_time) AS last_seen\n    FROM datamodel=Network_Resolution.DNS\n    BY DNS.src DNS.query\n| rename DNS.* AS *",
     OOB + ["where aof_oob=1",
                         "stats sum(queries) as queries min(first_seen) as first_seen max(last_seen) as last_seen max(aof_q) as sample_name by src",
                         CTIME, "table src queries sample_name first_seen last_seen"],
     "Find the request that reached that server just before the first query; the callback name is often visible in its "
     "URL or body. Treat a confirmed callback as a successful injection.",
     "Security teams and vulnerability scanners use the same public domains, and self-hosted callback servers use other "
     "names. A workstation resolving such a name is usually someone testing.",
     "App search 23; Pentest Swarm AI record (default pool) and the interactsh project", ["Pentest Swarm AI", "RedAmon", "Strix"])

hunt("D1", "implant-default-profile", "An implant with the default profile talks through your proxy", "Splunk CIM · Web (proxy)", "Inside your network",
     "Within one hour an internal host sends ten or more requests to one destination, only on the paths "
     "/check_in, /tasks, /result, /upload or /file/, with a browser string that stops after the WebKit token, and at "
     "least five minutes pass between its first and its last request. The hours start every half hour, so a session "
     "of up to 30 minutes is counted whole wherever it falls on the clock. The CONNECT lines that an inspecting proxy "
     "logs for each tunnel are not counted as requests.",
     "Egress proxy logs in the Proxy dataset of the accelerated Web model with the full URL or path, the User-Agent, "
     "the internal client and the destination. The method is used to set CONNECT lines aside; rows without it are "
     "still read. TLS inspection is needed to see paths of HTTPS traffic.",
     "| tstats " + FILLED + " count AS requests min(_time) AS aof_t0 max(_time) AS aof_t1\n    FROM datamodel=Web.Web\n    WHERE nodename=Web.Proxy\n    BY Web.src Web.dest Web.http_user_agent Web.http_method Web.url _time span=1m\n| rename Web.* AS *",
     [present("src", "dest", "http_user_agent", "url"),
      "eval aof_n=requests, aof_ua=lower(http_user_agent), aof_method=upper(http_method), aof_path=" + PATH_EXPR, UA_PLUS] + BEACON + [
         "where aof_beacon=1",
         "stats max(requests) as requests min(first_seen) as first_seen max(last_seen) as last_seen by src dest",
         CTIME, "table src dest requests first_seen last_seen"],
     "Isolate the internal host and identify the process that makes the requests. The destination is the operator's "
     "listener; record it and look for other hosts that contact it.",
     "These are the defaults of one framework's implant builder; an operator can change every one of them. An "
     "unchanged profile is a strong lead, a changed one is invisible to this search.",
     "App search 30; CyberStrikeAI record", ["CyberStrikeAI"])

hunt("D2", "framework-client-leaves-network", "A framework's client string leaves your own network", "Splunk CIM · Web (proxy)", "Inside your network",
     "An internal host sends a request with a client string that a framework hard-codes, including the strings its "
     "own housekeeping uses: update checks, telemetry, proxy-list downloads.",
     "Egress proxy logs in the Proxy dataset of the accelerated Web model with the User-Agent, the internal client and "
     "the destination.",
     PROXY + "\n    BY Web.src Web.dest Web.http_user_agent\n| rename Web.* AS *",
     UA_EVAL + [NAMED_LINES, "where isnotnull(rule)", CTIME,
                "table src dest http_user_agent rule requests first_seen last_seen"],
     "Identify the host and its owner. A security team's test machine is the usual explanation; anything else running "
     "an attack framework inside the network needs an answer.",
     "The search sees only traffic that passes the proxy with its original User-Agent.",
     "App search 31; framework records, type ua, both victim and operator side", FW_NAMED)

hunt("E1", "linux-exfiltration-artefacts", "Leftovers of generated exfiltration scripts on a Linux host", "Splunk CIM · Endpoint", "Inside your network",
     "A command line refers to a hidden file /dev/shm/.cs_sock_, .cs_in_, .cs_out_ or .cs_pipe_ followed by a number, or "
     "to an archive named cs_stage_ plus a number. One framework's post-exploitation generator writes these names.",
     "Process creation events with full command lines in accelerated Endpoint.Processes for your Linux servers.",
     "| tstats summariesonly=true count AS starts min(_time) AS first_seen max(_time) AS last_seen\n    FROM datamodel=Endpoint.Processes\n"
     "    WHERE Processes.process=\"*/dev/shm/.cs_*\" OR Processes.process=\"*cs_stage_*\"\n    BY Processes.dest Processes.user Processes.process\n| rename Processes.* AS *",
     ["eval aof_host_txt=lower(process)", HOST_LINES, "where isnotnull(rule)", CTIME,
      "table dest user rule process starts first_seen last_seen"],
     "Collect the files before they disappear from shared memory, and reconstruct what was staged and where it was "
     "sent. The host is compromised; start incident response.",
     "The names are generator defaults. Scripts written by the model itself, or edited by the operator, use other names.",
     "App search 32; CyberStrike record", ["CyberStrike"])

GROUPS = [("signatures", "What the frameworks say about themselves", ["A1", "A2", "A3"]),
          ("behaviour", "How a run looks from outside", ["B1", "B2", "C1"]),
          ("inside", "Signs inside your own network", ["D1", "D2", "E1"])]

if __name__ == "__main__":
    assert len({h["id"] for h in HUNTS}) == len(HUNTS) == sum(len(g[2]) for g in GROUPS)
    out = os.path.join(gen.ROOT, "build", "manual_hunts.json")
    json.dump({"hunts": HUNTS, "groups": [dict(id=i, title=t, codes=c) for i, t, c in GROUPS]}, open(out, "w"), indent=1)
    print("manual hunts:", len(HUNTS), "->", out)
