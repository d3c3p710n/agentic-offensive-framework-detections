#!/usr/bin/env python3
"""Load every framework record, verify each source reference against the pinned commit, write data/frameworks.json.

Usage:  python3 research/build_records.py --clones DIR [--fetch]

DIR holds one git repository per framework, named <repo>.git or <repo>, where <repo> is the part of the upstream name
after the slash. With --fetch, a repository or commit that is missing is fetched from GitHub: that one commit, no
history. Nothing from the repositories is executed or checked out; the script only runs `git rev-parse` and `git show`.

Every indicator, tool default and exposure fact names a file and line. The script reads that line at the pinned commit
and compares it with the text the record expects there. Any mismatch is printed and the exit code is 1.
"""
import argparse
import importlib
import json
import os
import pkgutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(HERE, "records"))
import aof  # noqa: E402
import frameworks  # noqa: E402

_cache = {}


def git_dir(clones, upstream):
    repo = upstream.split("/")[1]
    for cand in (os.path.join(clones, repo + ".git"), os.path.join(clones, repo, ".git"), os.path.join(clones, repo)):
        if os.path.isdir(cand) and (os.path.isdir(os.path.join(cand, "objects")) or cand.endswith(".git")):
            return cand
    return os.path.join(clones, repo + ".git")


def have_commit(gd, commit):
    return subprocess.run(["git", "--git-dir=" + gd, "rev-parse", "--verify", "--quiet", commit + "^{commit}"],
                          capture_output=True).returncode == 0


def fetch(gd, upstream, commit):
    if not os.path.isdir(gd):
        subprocess.run(["git", "init", "--quiet", "--bare", gd], check=True)
    subprocess.run(["git", "--git-dir=" + gd, "fetch", "--quiet", "--depth", "1", "https://github.com/" + upstream, commit], check=True)


def lines(gd, commit, path):
    key = (gd, commit, path)
    if key not in _cache:
        p = subprocess.run(["git", "--git-dir=" + gd, "show", "%s:%s" % (commit, path)], capture_output=True)
        _cache[key] = p.stdout.decode("utf-8", "replace").split("\n") if p.returncode == 0 else None
    return _cache[key]


def check(f, gd, ref, anchor, what):
    path, _, ln = ref.rpartition(":")
    ls = lines(gd, f.commit, path)
    if ls is None:
        return "%s: %s: file not found at commit: %s" % (f.slug, what, path)
    n = int(ln)
    if n < 1 or n > len(ls):
        return "%s: %s: line %d beyond end of %s" % (f.slug, what, n, path)
    if anchor and anchor not in ls[n - 1]:
        return "%s: %s: expected text not on %s: %r | line is: %r" % (f.slug, what, ref, anchor, ls[n - 1].strip()[:110])
    return None


def url(f, ref):
    path, _, ln = ref.rpartition(":")
    return "https://github.com/%s/blob/%s/%s#L%s" % (f.upstream, f.commit, path, ln)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--clones", required=True, help="directory with one git repository per framework")
    ap.add_argument("--fetch", action="store_true", help="fetch a missing commit from GitHub (one commit, no history)")
    args = ap.parse_args()
    for m in sorted(pkgutil.iter_modules(frameworks.__path__), key=lambda m: m.name):
        importlib.import_module("frameworks." + m.name)
    problems, out = [], []
    for f in sorted(aof.REGISTRY, key=lambda f: f.slug):
        gd = git_dir(args.clones, f.upstream)
        if not have_commit(gd, f.commit) and args.fetch:
            fetch(gd, f.upstream, f.commit)
        if not have_commit(gd, f.commit):
            problems.append("%s: commit %s is not available in %s (use --fetch)" % (f.slug, f.commit, gd))
            continue
        for i in f.indicators:
            anchor = i["anchor"] if i["match"] != "regex" or i["anchor"] != i["value"] else None
            p = check(f, gd, i["ref"], anchor, "indicator %r" % i["value"][:40])
            if p:
                problems.append(p)
        for t in f.tools:
            p = check(f, gd, t["ref"], t["anchor"], "tool " + t["name"])
            if p:
                problems.append(p)
        for e in f.exposure:
            p = check(f, gd, e["ref"], e["anchor"], "exposure " + e["what"][:30])
            if p:
                problems.append(p)
        rec = {k: getattr(f, k) for k in ("slug", "name", "upstream", "commit", "commit_date", "licence", "language", "kind")}
        rec["summary"] = " ".join(f.summary.split())
        rec["notes"] = f.notes
        rec["indicators"] = [dict(i, source_url=url(f, i["ref"])) for i in f.indicators]
        rec["tools"] = [dict(t, source_url=url(f, t["ref"])) for t in f.tools]
        rec["exposure"] = [dict(e, source_url=url(f, e["ref"])) for e in f.exposure]
        out.append(rec)
    n_i = sum(len(f["indicators"]) for f in out)
    n_t = sum(len(f["tools"]) for f in out)
    n_e = sum(len(f["exposure"]) for f in out)
    print("frameworks=%d indicators=%d tool_defaults=%d exposure=%d problems=%d" % (len(out), n_i, n_t, n_e, len(problems)))
    for p in problems:
        print("  PROBLEM", p)
    if problems:
        return 1
    os.makedirs(os.path.join(ROOT, "data"), exist_ok=True)
    with open(os.path.join(ROOT, "data", "frameworks.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
