"""
splmini - a deliberately small interpreter for the subset of SPL used by the ARTEX feature-pipeline macros.

PURPOSE
    There is no Splunk engine in the build environment. This module lets build-time checks *execute the rendered
    macro text* (not a hand-translated copy) on CSV-like rows and compare the result with the pandas mirror in
    features.py. It catches typos, wrong field names, bad parenthesisation and logic drift between the two.

WHAT IT IS NOT
    It is the author's model of SPL semantics, written from the Splunk documentation. It is not Splunk. The self-test
    searches shipped in the app are what verify the behaviour inside a real Splunk instance.

Modelled semantics (the ones the pipelines rely on):
  * field values are None (null), numbers, strings or lists (multivalue); numeric-looking strings act as numbers
  * arithmetic / comparison with null yields null; null is false in if()/where
  * stats: rows with a null BY field are dropped; aggregates ignore nulls; values() is distinct + lexicographic
  * streamstats (no window): running aggregate per BY group in arrival order; last() keeps the last non-null value
  * sort: numeric for plain fields, lexicographic for str(field); stable
"""
import hashlib
import math
import re

# --------------------------------------------------------------------------------------------- lexical helpers


def split_top(text, sep):
    """Split on `sep` outside double quotes, single quotes, backticks, (), []."""
    out, buf, depth_p, depth_b, q = [], [], 0, 0, None
    for ch in text:
        if q:
            buf.append(ch)
            if ch == q:
                q = None
            continue
        if ch in "\"'`":
            q = ch
            buf.append(ch)
            continue
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p -= 1
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            depth_b -= 1
        if ch == sep and depth_p == 0 and depth_b == 0:
            out.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if q or depth_p or depth_b:
        raise ValueError("unbalanced quotes/brackets in: " + text[:120])
    out.append("".join(buf))
    return out


MACRO_RE = re.compile(r"`([A-Za-z0-9_]+)(?:\(([^`]*)\))?`")


def expand_macros(text, macros, depth=0):
    """macros: {(name, nargs): (argnames, definition)}"""
    if depth > 20:
        raise ValueError("macro recursion too deep")

    def repl(m):
        name, argstr = m.group(1), m.group(2)
        args = [a.strip() for a in split_top(argstr, ",")] if argstr is not None and argstr.strip() != "" else []
        key = (name, len(args))
        if key not in macros:
            raise KeyError("unknown macro `%s(%d)`" % (name, len(args)))
        argnames, definition = macros[key]
        for an, av in zip(argnames, args):
            if len(av) >= 2 and av[0] == av[-1] == '"':
                av = av[1:-1]
            definition = definition.replace("$" + an + "$", av)
        return expand_macros(definition, macros, depth + 1)

    return MACRO_RE.sub(repl, text)


TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<num>\d+(?:\.\d+)?)
  | (?P<str>"(?:[^"\\]|\\.)*")
  | (?P<qfield>'[^']*')
  | (?P<op><=|>=|!=|==|[-+*/%.=<>(),])
  | (?P<id>[A-Za-z_][A-Za-z0-9_]*)
""", re.X)


def tokenize(expr):
    toks, pos = [], 0
    while pos < len(expr):
        m = TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError("cannot tokenize at %r" % expr[pos:pos + 40])
        pos = m.end()
        kind = m.lastgroup
        if kind == "ws":
            continue
        toks.append((kind, m.group()))
    return toks


# --------------------------------------------------------------------------------------------- value helpers

def num(v):
    if v is None or isinstance(v, list):
        return None
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    if isinstance(v, (int, float)):
        return float(v)
    try:
        s = str(v).strip()
        if s == "" or not re.fullmatch(r"[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?", s):
            return None
        return float(s)
    except ValueError:
        return None


def sstr(v):
    if v is None:
        return None
    if isinstance(v, float):
        return str(int(v)) if v == int(v) and abs(v) < 1e15 else repr(v)
    return str(v)


def truthy(v):
    return v is True


def cmp_vals(a, b):
    """Returns (a, b) coerced for comparison: numeric if both numeric, else strings."""
    na, nb = num(a), num(b)
    if na is not None and nb is not None:
        return na, nb
    return sstr(a), sstr(b)


def as_list(v):
    if v is None:
        return []
    return list(v) if isinstance(v, list) else [v]


def from_list(lst):
    if not lst:
        return None
    return lst[0] if len(lst) == 1 else lst


# --------------------------------------------------------------------------------------------- expression parser

EVAL_FUNCS = {}


def fn(name):
    def deco(f):
        EVAL_FUNCS[name] = f
        return f
    return deco


# documented eval functions that the pack uses outside the feature pipelines; lint accepts them, splmini cannot run them
LINT_ONLY_FUNCS = {"strftime", "relative_time", "now", "cidrmatch", "split", "mvappend", "mvfind"}


class Parser:
    def __init__(self, toks, known=None):
        self.t, self.i = toks, 0
        self.known = known if known is not None else set(EVAL_FUNCS)
        self.used_funcs = set()

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def next(self):
        tok = self.peek()
        self.i += 1
        return tok

    def expect(self, val):
        k, v = self.next()
        if v != val:
            raise ValueError("expected %r got %r" % (val, v))

    def parse_or(self):
        left = self.parse_and()
        while self.peek() == ("id", "OR"):
            self.next()
            right = self.parse_and()
            left = ("or", left, right)
        return left

    def parse_and(self):
        left = self.parse_not()
        while self.peek() == ("id", "AND"):
            self.next()
            right = self.parse_not()
            left = ("and", left, right)
        return left

    def parse_not(self):
        if self.peek() == ("id", "NOT"):
            self.next()
            return ("not", self.parse_not())
        return self.parse_cmp()

    def parse_cmp(self):
        left = self.parse_add()
        k, v = self.peek()
        if k == "op" and v in ("=", "==", "!=", "<", "<=", ">", ">="):
            self.next()
            right = self.parse_add()
            return ("cmp", v, left, right)
        return left

    def parse_add(self):
        left = self.parse_mul()
        while True:
            k, v = self.peek()
            if k == "op" and v in ("+", "-", "."):
                self.next()
                right = self.parse_mul()
                left = ("bin", v, left, right)
            else:
                return left

    def parse_mul(self):
        left = self.parse_unary()
        while True:
            k, v = self.peek()
            if k == "op" and v in ("*", "/", "%"):
                self.next()
                right = self.parse_unary()
                left = ("bin", v, left, right)
            else:
                return left

    def parse_unary(self):
        k, v = self.peek()
        if k == "op" and v == "-":
            self.next()
            return ("neg", self.parse_unary())
        return self.parse_atom()

    def parse_atom(self):
        k, v = self.next()
        if k == "num":
            return ("lit", float(v))
        if k == "str":
            return ("lit", v[1:-1].replace('\\"', '"'))
        if k == "qfield":
            return ("field", v[1:-1])
        if k == "op" and v == "(":
            e = self.parse_or()
            self.expect(")")
            return ("paren", e)
        if k == "id":
            if self.peek() == ("op", "("):
                self.next()
                args = []
                if self.peek() != ("op", ")"):
                    args.append(self.parse_or())
                    while self.peek() == ("op", ","):
                        self.next()
                        args.append(self.parse_or())
                self.expect(")")
                if v not in self.known:
                    raise ValueError("unsupported eval function %s()" % v)
                self.used_funcs.add(v)
                return ("call", v, args)
            return ("field", v)
        raise ValueError("unexpected token %r" % (v,))


def parse_expr(text, known=None, info=None):
    p = Parser(tokenize(text), known)
    e = p.parse_or()
    if p.i != len(p.t):
        raise ValueError("trailing tokens in expression: %r" % (p.t[p.i:p.i + 4],))
    if info is not None:
        info.setdefault("funcs", set()).update(p.used_funcs)
    return e


def mixed_and_or(node):
    """True if an OR has a direct (un-parenthesised) AND operand: `a OR b AND c`. The pack never relies on that."""
    if not isinstance(node, tuple):
        return False
    if node[0] == "or" and any(isinstance(c, tuple) and c[0] == "and" for c in node[1:]):
        return True
    return any(mixed_and_or(c) for c in node[1:] if isinstance(c, (tuple, list))) or any(
        mixed_and_or(a) for c in node[1:] if isinstance(c, list) for a in c)


def ev(node, row):
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "paren":
        return ev(node[1], row)
    if kind == "field":
        return row.get(node[1])
    if kind == "neg":
        v = num(ev(node[1], row))
        return None if v is None else -v
    if kind == "not":
        v = ev(node[1], row)
        return None if v is None else (not truthy(v))
    if kind == "and":
        a, b = ev(node[1], row), ev(node[2], row)
        if a is False or b is False:
            return False
        if a is None or b is None:
            return None
        return truthy(a) and truthy(b)
    if kind == "or":
        a, b = ev(node[1], row), ev(node[2], row)
        if a is True or b is True:
            return True
        if a is None or b is None:
            return None
        return False
    if kind == "cmp":
        op = node[1]
        a, b = ev(node[2], row), ev(node[3], row)
        if a is None or b is None or isinstance(a, list) or isinstance(b, list):
            return None
        a, b = cmp_vals(a, b)
        return {"=": a == b, "==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
    if kind == "bin":
        op = node[1]
        a, b = ev(node[2], row), ev(node[3], row)
        if op == ".":
            if a is None or b is None:
                return None
            return sstr(a) + sstr(b)
        a, b = num(a), num(b)
        if a is None or b is None:
            return None
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        if op == "/":
            return None if b == 0 else a / b
        if op == "%":
            return None if b == 0 else math.fmod(a, b)
    if kind == "call":
        name, args = node[1], node[2]
        if name in ("if", "case", "coalesce"):           # lazy functions
            return EVAL_FUNCS[name](row, *args)
        return EVAL_FUNCS[name](*[ev(a, row) for a in args])
    raise ValueError("bad node %r" % (node,))


@fn("if")
def _if(row, c, a, b):
    return ev(a, row) if truthy(ev(c, row)) else ev(b, row)


@fn("case")
def _case(row, *args):
    for i in range(0, len(args) - 1, 2):
        if truthy(ev(args[i], row)):
            return ev(args[i + 1], row)
    return None


@fn("coalesce")
def _coalesce(row, *args):
    for a in args:
        v = ev(a, row)
        if v is not None:
            return v
    return None


@fn("isnull")
def _isnull(v):
    return v is None


@fn("isnotnull")
def _isnotnull(v):
    return v is not None


@fn("null")
def _null():
    return None


@fn("true")
def _true():
    return True


@fn("false")
def _false():
    return False


@fn("tonumber")
def _tonumber(v, base=None):
    if base is not None:
        try:
            return float(int(sstr(v), int(num(base))))
        except (TypeError, ValueError):
            return None
    return num(v)


def _numf(f):
    def g(*a):
        vals = [num(x) for x in a]
        return None if any(v is None for v in vals) else f(*vals)
    return g


EVAL_FUNCS["floor"] = _numf(math.floor)
EVAL_FUNCS["ln"] = _numf(lambda x: math.log(x) if x > 0 else None)
EVAL_FUNCS["sqrt"] = _numf(lambda x: math.sqrt(x) if x >= 0 else None)
EVAL_FUNCS["pow"] = _numf(lambda x, y: x ** y)
EVAL_FUNCS["abs"] = _numf(abs)
EVAL_FUNCS["min"] = _numf(lambda *a: min(a))
EVAL_FUNCS["max"] = _numf(lambda *a: max(a))


@fn("round")
def _round(v, n=0):
    v, n = num(v), num(n)
    if v is None:
        return None
    q = 10 ** int(n)
    return math.floor(abs(v) * q + 0.5) / q * (1 if v >= 0 else -1)     # round half away from zero


@fn("lower")
def _lower(v):
    return None if v is None else sstr(v).lower()


@fn("upper")
def _upper(v):
    return None if v is None else sstr(v).upper()


@fn("len")
def _len(v):
    return None if v is None else float(len(sstr(v)))


@fn("substr")
def _substr(v, start, length=None):
    if v is None:
        return None
    s, st = sstr(v), int(num(start))
    i = st - 1 if st > 0 else len(s) + st
    i = max(i, 0)
    return s[i:] if length is None else s[i:i + int(num(length))]


@fn("md5")
def _md5(v):
    return None if v is None else hashlib.md5(sstr(v).encode("utf-8")).hexdigest()


@fn("replace")
def _replace(v, rx, repl):
    return None if v is None else re.sub(rx, repl, sstr(v))


@fn("match")
def _match(v, rx):
    return None if v is None else re.search(rx, sstr(v)) is not None


@fn("like")
def _like(v, pat):
    if v is None:
        return None
    rx = "".join(".*" if c == "%" else "." if c == "_" else re.escape(c) for c in pat)
    return re.fullmatch(rx, sstr(v), flags=re.S) is not None


@fn("in")
def _in(v, *vals):
    if v is None:
        return None
    return any(cmp_vals(v, x)[0] == cmp_vals(v, x)[1] for x in vals)


@fn("split")
def _split(v, delim):
    return None if v is None else from_list(sstr(v).split(delim))


@fn("mvjoin")
def _mvjoin(v, sep):
    return None if v is None else sep.join(sstr(x) for x in as_list(v))


@fn("mvindex")
def _mvindex(v, start, end=None):
    lst = as_list(v)
    if not lst:
        return None
    s = int(num(start))
    if end is None:
        try:
            return lst[s]
        except IndexError:
            return None
    e = int(num(end))
    s2 = s if s >= 0 else len(lst) + s
    e2 = e if e >= 0 else len(lst) + e
    return from_list(lst[max(s2, 0):e2 + 1])


# --------------------------------------------------------------------------------------------- commands

AGG_RE = re.compile(r"\s*(?:(?P<fn>[a-z]+)\((?P<arg>[A-Za-z0-9_]+)\)|(?P<count>count))\s+as\s+(?P<out>[A-Za-z0-9_]+)\s*", re.I)


def parse_aggs(text):
    """'sum(a) as x count as n ... by f1 f2' -> ([(fn,arg,out)], [by fields])"""
    m = re.search(r"\s+by\s+", text)
    by = text[m.end():].replace(",", " ").split() if m else []
    body = text[:m.start()] if m else text
    aggs, pos = [], 0
    while pos < len(body):
        mm = AGG_RE.match(body, pos)
        if not mm:
            raise ValueError("cannot parse aggregation at %r" % body[pos:pos + 60])
        aggs.append(("count", None, mm.group("out")) if mm.group("count") else (mm.group("fn").lower(), mm.group("arg"), mm.group("out")))
        pos = mm.end()
    return aggs, by


def agg_value(fn_name, vals):
    """vals: list of raw (non-null) values, possibly lists (multivalue)."""
    flat = [x for v in vals for x in as_list(v)]
    if fn_name == "count":
        return float(len(vals))
    if fn_name in ("values", "dc"):
        distinct = sorted({sstr(x) for x in flat})
        return float(len(distinct)) if fn_name == "dc" else from_list(distinct)
    if fn_name == "latest":                                          # cmd_stats hands the values over in _time order
        return vals[-1] if vals else None
    nums = [n for n in (num(x) for x in flat) if n is not None]
    if fn_name in ("min", "max") and len(nums) != len(flat):         # lexicographic for non-numeric values
        strs = [sstr(x) for x in flat]
        return (min if fn_name == "min" else max)(strs) if strs else None
    if not nums:
        return None
    if fn_name == "sum":
        return math.fsum(nums)
    if fn_name == "avg":
        return math.fsum(nums) / len(nums)
    if fn_name == "min":
        return min(nums)
    if fn_name == "max":
        return max(nums)
    if fn_name == "stdevp":
        mu = math.fsum(nums) / len(nums)
        return math.sqrt(math.fsum((x - mu) ** 2 for x in nums) / len(nums))
    if fn_name == "range":
        return max(nums) - min(nums)
    raise ValueError("unsupported stats function %s()" % fn_name)


def cmd_stats(rows, text):
    aggs, by = parse_aggs(text)
    groups, order = {}, []
    for r in rows:
        key = tuple(sstr(r.get(b)) for b in by)
        if any(k is None for k in key):
            continue                                   # null BY field -> row is not counted
        if key not in groups:
            groups[key] = {"_first": r, "rows": []}
            order.append(key)
        groups[key]["rows"].append(r)
    out = []
    for key in order:
        g = groups[key]
        o = {b: g["_first"].get(b) for b in by}
        for fn_name, arg, name in aggs:
            if fn_name == "count":
                o[name] = float(len(g["rows"]))
            elif fn_name == "latest":
                ordered = sorted(g["rows"], key=lambda r: num(r.get("_time")) if num(r.get("_time")) is not None else float("-inf"))
                o[name] = agg_value(fn_name, [r.get(arg) for r in ordered if r.get(arg) is not None])
            else:
                o[name] = agg_value(fn_name, [r.get(arg) for r in g["rows"] if r.get(arg) is not None])
        out.append(o)
    return out


def cmd_dedup(rows, text):
    """dedup f1 f2 ...: keeps the first row of every combination; a row in which one of the fields is missing is dropped."""
    fields, seen, out = text.split(), set(), []
    for r in rows:
        key = tuple(sstr(r.get(f)) for f in fields)
        if any(k is None for k in key) or key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def cmd_streamstats(rows, text):
    opts = dict(re.findall(r"\b(current|window|global)=(\w+)", text))
    if "window" in opts or "global" in opts:
        raise ValueError("window=/global= are not modelled (and must not be used by the pipelines)")
    body = re.sub(r"\b(current)=\w+\s*", "", text)
    aggs, by = parse_aggs(body)
    current = opts.get("current", "t").lower() in ("t", "true", "1")
    state = {}
    for r in rows:
        key = tuple(sstr(r.get(b)) for b in by)
        if any(k is None for k in key):
            continue
        st = state.setdefault(key, {})
        new = {}
        for fn_name, arg, name in aggs:
            s = st.setdefault(name, {"last": None, "sum": None, "count": 0})

            def absorb():
                v = r.get(arg) if arg else 1
                if fn_name == "count":
                    s["count"] += 1
                elif v is not None:
                    if fn_name == "last":
                        s["last"] = v
                    elif fn_name == "sum":
                        n = num(v)
                        if n is not None:
                            s["sum"] = (s["sum"] or 0.0) + n
            if current:
                absorb()
            new[name] = float(s["count"]) if fn_name == "count" else s[fn_name]
            if not current:
                absorb()
        r.update(new)
    return rows


def cmd_sort(rows, text):
    parts = text.replace(",", " ").split()
    if parts[0] != "0":
        raise ValueError("pipelines must use `sort 0`")
    keys = []
    for p in parts[1:]:
        desc = p.startswith("-")
        p = p.lstrip("-")
        m = re.fullmatch(r"str\((\w+)\)", p)
        keys.append((m.group(1), True, desc) if m else (p, False, desc))
    for f, as_str, desc in reversed(keys):                       # stable multi-key sort, last key first

        def keyf(r, f=f, as_str=as_str):
            v = r.get(f)
            if as_str:
                return (0, sstr(v) or "")
            n = num(v)
            return (0, n, "") if n is not None else (1, 0.0, sstr(v) or "")
        rows = sorted(rows, key=keyf, reverse=desc)
    return rows


def cmd_eval(rows, text):
    assigns = []
    for part in split_top(text, ","):
        name, expr = part.split("=", 1)
        assigns.append((name.strip(), parse_expr(expr)))
    for r in rows:
        for name, node in assigns:
            v = ev(node, r)
            if isinstance(v, bool):
                raise ValueError("eval %s= produced a boolean (not allowed in SPL eval)" % name)
            if v is None:
                r.pop(name, None)
            else:
                r[name] = v
    return rows


def cmd_where(rows, text):
    node = parse_expr(text)
    return [r for r in rows if truthy(ev(node, r))]


def cmd_fillnull(rows, text):
    m = re.match(r"value=(\S+)\s+(.*)", text)
    val, fields = m.group(1), m.group(2).split()
    for r in rows:
        for f in fields:
            if r.get(f) is None:
                r[f] = num(val) if num(val) is not None else val
    return rows


def cmd_fields(rows, text):
    parts = text.split()
    if parts[0] != "-":
        raise ValueError("only `fields - ...` is modelled")
    for r in rows:
        for f in parts[1:]:
            r.pop(f, None)
    return rows


def cmd_table(rows, text):
    keep = text.split()
    return [{k: r[k] for k in keep if k in r} for r in rows]


def cmd_untable(rows, text):
    kf, namef, valf = text.split()
    out = []
    for r in rows:
        for k, v in r.items():
            if k != kf and v is not None:
                out.append({kf: r.get(kf), namef: k, valf: v})
    return out


def cmd_eventstats(rows, text):
    aggs, by = parse_aggs(text)
    groups = {}
    for r in rows:
        key = tuple(sstr(r.get(b)) for b in by)
        if any(k is None for k in key):
            continue
        groups.setdefault(key, []).append(r)
    for grp in groups.values():
        for fn_name, arg, name in aggs:
            val = float(len(grp)) if fn_name == "count" else agg_value(fn_name, [r.get(arg) for r in grp if r.get(arg) is not None])
            for r in grp:
                if val is not None:
                    r[name] = val
    return rows


def make_inputlookup_cmd(tables):
    def cmd_inputlookup(rows, text):
        append = text.startswith("append=true ")
        name = text.replace("append=true ", "").strip()
        new = [dict(r) for r in tables[name]]
        return rows + new if append else new
    return cmd_inputlookup


def make_lookup_cmd(lookups):
    def cmd_lookup(rows, text):
        m = re.match(r"(\w+)\s+(\w+)\s+OUTPUT\s+(.*)", text)
        name, key, outs = m.group(1), m.group(2), m.group(3)
        pairs = re.findall(r"(\w+)\s+as\s+(\w+)", outs)
        table = lookups[name]                                  # {key value: {field: value}}
        for r in rows:
            hit = table.get(sstr(r.get(key)))
            for src, dst in pairs:
                if hit is not None and hit.get(src) not in (None, ""):
                    r[dst] = hit[src]
                else:
                    r.pop(dst, None)
        return rows
    return cmd_lookup


def run(spl, rows, macros, lookups=None, tables=None):
    """Execute `spl` (macros allowed) on a list of dict rows. Returns a new list of dict rows.

    lookups: {definition name: {key value: {field: value}}} for the `lookup` command
    tables : {csv name: [rows]} for `inputlookup`
    """
    rows = [dict(r) for r in rows]
    text = expand_macros(spl, macros)
    cmds = {"stats": cmd_stats, "streamstats": cmd_streamstats, "sort": cmd_sort, "eval": cmd_eval,
            "where": cmd_where, "fillnull": cmd_fillnull, "fields": cmd_fields, "table": cmd_table,
            "untable": cmd_untable, "eventstats": cmd_eventstats, "dedup": cmd_dedup,
            "inputlookup": make_inputlookup_cmd(tables or {}),
            "lookup": make_lookup_cmd(lookups or {})}
    for seg in split_top(text, "|"):
        seg = seg.strip()
        if not seg:
            continue
        name, _, rest = seg.partition(" ")
        if name not in cmds:
            raise ValueError("command not modelled by splmini: %s" % name)
        rows = cmds[name](rows, rest.strip())
    return rows
