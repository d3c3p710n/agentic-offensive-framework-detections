"""Tiny registry for the framework records. One module per framework under frameworks/.

Every indicator, tool default and exposure fact carries a source reference "path:line" at the pinned upstream
commit. build.py re-reads each cited line from the git object store and fails if the expected text is not there.
"""
import re

REGISTRY = []

SIDES = ("victim", "operator", "host")
CONFS = ("high", "medium", "low")
TYPES = ("ua", "header", "path", "param", "payload", "domain", "port", "process", "file", "tool_default", "behaviour")
# How an indicator's value is to be read. "range" is an inclusive range of port numbers. "description" marks a behaviour
# put into words: there is no string to match. A reader who takes the label at its word must get the right result.
MATCHES = ("exact", "contains", "prefix", "regex", "range", "description")


class Framework:
    def __init__(self, slug, name, upstream, commit, commit_date, licence, language, kind, summary):
        self.slug, self.name, self.upstream, self.commit, self.commit_date = slug, name, upstream, commit, commit_date
        self.licence, self.language, self.kind, self.summary = licence, language, kind, summary
        self.indicators, self.tools, self.exposure, self.notes = [], [], [], {}
        REGISTRY.append(self)

    def ind(self, type, value, side, conf, ref, note, match="exact", anchor=None, generic=False, logsrc="web"):
        if type == "behaviour":
            match = "description"
        assert type in TYPES and side in SIDES and conf in CONFS and match in MATCHES, (type, side, conf, match)
        if match == "range":
            low, _, high = value.partition("-")
            assert type == "port" and low.isdigit() and high.isdigit() and 0 < int(low) < int(high) < 65536, value
        if match == "regex":
            re.compile(value)
            assert re.search(r"[\\\[\](){}|?*+^$]", value), "labelled regex but written as plain text: %r" % value
        if type == "port" and match != "range":
            assert value.isdigit() and match == "exact", "a port is one number (exact) or a range: %r" % value
        self.indicators.append(dict(type=type, value=value, match=match, side=side, conf=conf, ref=ref,
                                    anchor=anchor if anchor is not None else value, generic=generic,
                                    logsrc=logsrc, note=note))

    def tool(self, name, defaults, ref, note="", anchor=None):
        self.tools.append(dict(name=name, defaults=defaults, ref=ref, note=note, anchor=anchor))

    def expose(self, what, port, ref, note="", anchor=None):
        self.exposure.append(dict(what=what, port=port, ref=ref, note=note, anchor=anchor))

    def note(self, key, text):
        self.notes[key] = " ".join(text.split())
