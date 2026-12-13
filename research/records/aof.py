"""Tiny registry for the framework records. One module per framework under frameworks/.

Every indicator, tool default and exposure fact carries a source reference "path:line" at the pinned upstream
commit. build.py re-reads each cited line from the git object store and fails if the expected text is not there.
"""
REGISTRY = []

SIDES = ("victim", "operator", "host")
CONFS = ("high", "medium", "low")
TYPES = ("ua", "header", "path", "param", "payload", "domain", "port", "process", "file", "tool_default", "behaviour")
MATCHES = ("exact", "contains", "prefix", "regex")


class Framework:
    def __init__(self, slug, name, upstream, commit, commit_date, licence, language, kind, summary):
        self.slug, self.name, self.upstream, self.commit, self.commit_date = slug, name, upstream, commit, commit_date
        self.licence, self.language, self.kind, self.summary = licence, language, kind, summary
        self.indicators, self.tools, self.exposure, self.notes = [], [], [], {}
        REGISTRY.append(self)

    def ind(self, type, value, side, conf, ref, note, match="exact", anchor=None, generic=False, logsrc="web"):
        assert type in TYPES and side in SIDES and conf in CONFS and match in MATCHES, (type, side, conf, match)
        self.indicators.append(dict(type=type, value=value, match=match, side=side, conf=conf, ref=ref,
                                    anchor=anchor if anchor is not None else value, generic=generic,
                                    logsrc=logsrc, note=note))

    def tool(self, name, defaults, ref, note="", anchor=None):
        self.tools.append(dict(name=name, defaults=defaults, ref=ref, note=note, anchor=anchor))

    def expose(self, what, port, ref, note="", anchor=None):
        self.exposure.append(dict(what=what, port=port, ref=ref, note=note, anchor=anchor))

    def note(self, key, text):
        self.notes[key] = " ".join(text.split())
