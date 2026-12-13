"""Shared loading and small helpers for the documentation generators."""
import csv
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B = os.path.join(ROOT, "build")
APP = os.path.join(ROOT, "splunk", "aof_detections")
FW = json.load(open(os.path.join(ROOT, "data", "frameworks.json"), encoding="utf-8"))
INFO = json.load(open(os.path.join(B, "app_info.json"), encoding="utf-8"))
VAL = json.load(open(os.path.join(B, "validation.json"), encoding="utf-8"))
HUNTS = json.load(open(os.path.join(B, "manual_hunts.json"), encoding="utf-8"))
RULES = list(csv.DictReader(open(os.path.join(APP, "lookups", "aof_rules.csv"), encoding="utf-8", newline="")))
VERSION = INFO["version"]
REPO = "agentic-offensive-framework-detections"
SITE_PATH = "/agentic-frameworks/"
SEEN_BY = {"victim": "the attacked party", "operator": "the operator's own network", "host": "a compromised host or its egress"}
LOGSRC = {"web": "web, WAF or reverse-proxy logs", "proxy": "egress proxy logs", "dns": "DNS query logs", "network": "firewall or flow logs",
          "endpoint": "endpoint process and script logs"}
KIND_SEARCH = {"named_client": "10", "named_client_egress": "31", "probe_constant": "11", "artifact": "12", "beacon": "30",
               "host_artifact": "32", "behaviour": "20, 21", "callback": "22, 23"}
KIND_LABEL = {"named_client": "client string in the code", "named_client_egress": "client string of the framework's own housekeeping",
              "probe_constant": "fixed probe constant", "artifact": "machine-written client string or header",
              "beacon": "implant default profile", "host_artifact": "host artefact", "behaviour": "behaviour", "callback": "callback"}
N = dict(frameworks=len(FW), indicators=sum(len(f["indicators"]) for f in FW), tools=sum(len(f["tools"]) for f in FW),
         exposure=sum(len(f["exposure"]) for f in FW), rules=len(RULES), searches=len(INFO["searches_list"]), macros=len(INFO["macros_list"]),
         checks=len(VAL["checks"]), mutations=VAL["mutations"], hunts=len(HUNTS["hunts"]))


RULE_SEARCH = {"family.behaviour.class_spread": "20", "family.behaviour.spread_scan": "21", "family.behaviour.callback": "22",
               "family.behaviour.oob_dns": "23"}


def search_of(rule):
    return RULE_SEARCH.get(rule["aof_rule"], KIND_SEARCH[rule["kind"]])


def permalink(f, ref):
    path, _, line = ref.rpartition(":")
    return "https://github.com/%s/blob/%s/%s#L%s" % (f["upstream"], f["commit"], path, line)


def rules_for(name):
    return [r for r in RULES if name in r["frameworks"].split(" | ")]


def md_cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def code(text):
    """Inline code for a Markdown table cell."""
    text = str(text)
    fence = "``" if "`" in text else "`"
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return fence + pad + text.replace("|", "\\|") + pad + fence


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text.endswith("\n") else text + "\n")
