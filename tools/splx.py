"""splmini plus the few extras the family app needs. Same caveat as splmini: this is a model of SPL written from
the Splunk documentation, used to execute the shipped macro text offline. It is not Splunk."""
import math
import re
import time
import urllib.parse

import splmini
from splmini import fn, expand_macros, split_top, EVAL_FUNCS  # noqa: F401


@fn("urldecode")
def _urldecode(v):
    if v is None:
        return None
    return urllib.parse.unquote(str(v))


@fn("floor")
def _floor(v):
    n = splmini.EVAL_FUNCS["tonumber"](v)
    return None if n is None else float(math.floor(n))


@fn("mvappend")
def _mvappend(*vals):
    """All values of the arguments as one multivalue field; an argument that is null adds nothing."""
    out = []
    for v in vals:
        out.extend(splmini.as_list(v))
    return splmini.from_list(out)


@fn("mvcount")
def _mvcount(v):
    n = len(splmini.as_list(v))
    return float(n) if n else None


def cmd_mvexpand(rows, text):
    """mvexpand <field>: one result per value of the field; a result in which the field has one value or none passes unchanged."""
    field = text.strip()
    if not re.fullmatch(r"\w+", field):
        raise ValueError("only `mvexpand <field>` is modelled")
    out = []
    for r in rows:
        v = r.get(field)
        if isinstance(v, list):
            out.extend(dict(r, **{field: x}) for x in v)
        else:
            out.append(r)
    return out


def cmd_rename(rows, text):
    pairs = re.findall(r"(\w+)\s+as\s+(\w+)", text)
    if not pairs or re.search(r"[*]", text):
        raise ValueError("only `rename a as b, c as d` is modelled")
    for r in rows:
        for src, dst in pairs:
            if src in r:
                r[dst] = r.pop(src)
    return rows


# the search time range and start time that `addinfo` and now() report; tests set these
SEARCH_INFO = {"info_min_time": 0.0, "info_max_time": 99999999999.0, "info_search_time": 1797200000.0, "info_sid": "offline"}


@fn("now")
def _now():
    return SEARCH_INFO["info_search_time"]


@fn("strftime")
def _strftime(v, fmt):
    """UTC here; Splunk formats in the time zone of the user who runs the search."""
    n = splmini.EVAL_FUNCS["tonumber"](v)
    return None if n is None else time.strftime(str(fmt), time.gmtime(n))


def cmd_convert(rows, text):
    fields = re.findall(r"ctime\((\w+)\)", text)
    if not fields or re.sub(r"ctime\(\w+\)", "", text).strip():
        raise ValueError("only `convert ctime(a) ctime(b)` is modelled")
    for r in rows:
        for f in fields:
            n = splmini.num(r.get(f))
            if n is not None:
                r[f] = time.strftime("%m/%d/%Y %H:%M:%S", time.gmtime(n))
    return rows


def cmd_addinfo(rows, text):
    if text.strip():
        raise ValueError("addinfo takes no arguments")
    for r in rows:
        r.update(SEARCH_INFO)
    return rows


def cmd_head(rows, text):
    return rows[:int(text.strip())]


def run(spl, rows, macros, lookups=None, tables=None):
    """Like splmini.run, with `rename`, `head`, `addinfo`, `convert` and `mvexpand` added. macros: {name: definition} (macros without arguments)."""
    rows = [dict(r) for r in rows]
    text = expand_macros(spl, as_macro_map(macros))
    cmds = {"stats": splmini.cmd_stats, "streamstats": splmini.cmd_streamstats, "sort": splmini.cmd_sort,
            "eval": splmini.cmd_eval, "where": splmini.cmd_where, "fillnull": splmini.cmd_fillnull,
            "fields": splmini.cmd_fields, "table": splmini.cmd_table, "untable": splmini.cmd_untable,
            "eventstats": splmini.cmd_eventstats, "dedup": splmini.cmd_dedup,
            "inputlookup": splmini.make_inputlookup_cmd(tables or {}),
            "lookup": splmini.make_lookup_cmd(lookups or {}), "rename": cmd_rename, "head": cmd_head, "addinfo": cmd_addinfo, "convert": cmd_convert,
            "mvexpand": cmd_mvexpand}
    for seg in split_top(text, "|"):
        seg = seg.strip()
        if not seg:
            continue
        name, _, rest = seg.partition(" ")
        if name not in cmds:
            raise ValueError("command not modelled offline: %s" % name)
        rows = cmds[name](rows, rest.strip())
    return rows


def as_macro_map(macros):
    return {(k, 0): ([], v) for k, v in macros.items()}


def expand(text, macros):
    return expand_macros(text, as_macro_map(macros))


OFFLINE_CMDS = {"stats", "streamstats", "sort", "eval", "where", "fillnull", "fields", "table", "untable", "eventstats",
                "dedup", "inputlookup", "lookup", "rename", "head", "addinfo", "convert", "mvexpand"}
