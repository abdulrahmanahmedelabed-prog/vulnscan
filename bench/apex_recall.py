"""What does Kashif miss? Take published Oracle APEX applications, remove a protection their authors really wrote, and
see whether the scan reports that place.

    python bench/apex_corpus.py ~/apex-corpus            # first: clones and scans the applications
    python bench/apex_recall.py ~/apex-corpus --jobs 3

Each change stays on its own lines, so a report line can be compared with the scan of the untouched application:

  sql       a static INSERT / UPDATE / DELETE with a page item becomes EXECUTE IMMEDIATE with the item concatenated
  assert    dbms_assert.<check>(x) becomes (x), where x holds a page item
  html      apex_escape.html(x) / htf.escape_sc(x) becomes (x) in the source of a region, where x holds a page item
  html-db   the same in htp.p(…) where x is a field of a row (not every one holds text a visitor wrote, so some of
            these are rightly not reported)
  raw       &ITEM. in the text of a region becomes &ITEM!RAW.

A change counts as found when a finding of a matching rule, absent from the untouched scan, points into the changed
statement. The sites are chosen with a fixed seed. Only totals are printed; --misses lists the places not reported.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures as cf
import fnmatch
import json
import random
import re
import shutil
import tempfile
from pathlib import Path

from apex_corpus import SKIP, corpus, scan

SQL_RULES = {"DF004", "DF023", "APX001"}
XSS_RULES = {"DF013", "DF024", "APX002", "APX003", "DF005", "APX005"}
KINDS = {"sql": SQL_RULES, "assert": SQL_RULES, "html": XSS_RULES, "html-db": XSS_RULES, "raw": XSS_RULES}
_ITEM = r":P\d+_\w+"
# export lines: 'text', with every quote doubled. A statement of a process, from the start of a line to its semicolon
_DML = re.compile(r"(?im)^(')([ \t]*)((?:insert[ \t]+into|update|delete[ \t]+from)\b[^;]{10,900}?)(;)")
_ESC = re.compile(r"(?i)\b(?:apex_escape\.html|(?:sys\.)?htf\.escape_sc)[ \t]*\(")
_ASSERT = re.compile(r"(?i)\b(?:sys\.)?dbms_assert\.\w+[ \t]*\(")
_SOURCE = re.compile(r"(?ms)^,p_plug_source=>(.*?)^,p_")
_SUBST = re.compile(r"&(P\d+_\w+)\.")


def left_out(rel: str, patterns: list) -> bool:
    """Is the file one the scan leaves out (`--exclude`)?"""
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p + "/*") or fnmatch.fnmatch(rel, "*/" + p)
               or fnmatch.fnmatch(rel, "*/" + p + "/*") for p in SKIP + patterns)


def _close(text: str, i: int) -> int:
    """Index of the parenthesis that closes the one at i, inside one line; -1 when it is not there."""
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "\n":
            return -1
        depth += (text[j] == "(") - (text[j] == ")")
        if not depth:
            return j
    return -1


def sites(text: str, export: bool) -> list[tuple]:
    """[(kind, start, end, replacement)] of the changes possible in one file."""
    out = []
    regions = [m.span(1) for m in _SOURCE.finditer(text)] if export else []
    if export:
        for m in _DML.finditer(text):
            body = m.group(3)
            if not re.search(_ITEM + r"\b", body) or "--" in body or "/*" in body or "||" in body or "\n);" in body:
                continue
            new = re.sub(r"''", "''''", body)
            new = re.sub("(" + _ITEM + r")\b", r"''||\1||''", new)
            out.append(("sql", m.start(3), m.end(4), f"execute immediate ''{new}'';"))
        for m in _SOURCE.finditer(text):
            s = _SUBST.search(m.group(1))
            if s and "<" in m.group(1) and not re.search(r"(?i)https?:|f\?p|href", m.group(1)[max(0, s.start() - 60):s.start()]):
                a = m.start(1) + s.start()
                out.append(("raw", a, a + len(s.group(0)), f"&{s.group(1)}!RAW."))
    for rx in (_ESC, _ASSERT):
        for m in rx.finditer(text):
            line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
            j = _close(text, m.end() - 1)
            if j < 0 or "--" in line:
                continue
            arg = text[m.end():j]
            if rx is _ASSERT:
                if re.search(_ITEM, arg):
                    out.append(("assert", m.start(), j + 1, f"({arg})"))
            elif re.search(_ITEM, arg) and any(x <= m.start() < y for x, y in regions):
                out.append(("html", m.start(), j + 1, f"({arg})"))
            elif re.match(r"\w+\.\w+$", arg.strip()) and re.search(r"(?i)\bhtp\.(?:p|prn|print)[ \t]*\(", line):
                out.append(("html-db", m.start(), j + 1, f"({arg})"))
    return out


def _spread(found: list, limit: int, rng) -> list:
    """At most `limit` of each kind, never two changes within the same 30 lines of a file, and never the same statement
    twice: an application stored as one file and as split files is reported once."""
    rng.shuffle(found)
    taken, count = [], collections.Counter()
    for f in found:
        if count[f[0]] < limit and not any(t[6] == f[6] or t[1] == f[1] and abs(t[2] - f[2]) < 30 for t in taken):
            count[f[0]] += 1
            taken.append(f)
    return taken


def measure(app: Path, report: Path, out: Path, limit: int, seconds: int, skip: list) -> dict:
    res: dict = {"app": app.name, "found": collections.Counter(), "all": collections.Counter(), "missed": [], "error": ""}
    try:
        base = {(f["rule_id"], f["file"], f["line"]) for f in json.loads(report.read_text(encoding="utf-8"))["findings"]}
    except (OSError, ValueError):
        res["error"] = "no report of the untouched application"
        return res
    found = []
    for p in sorted(app.rglob("*")):
        if ".git" in p.parts or left_out(p.relative_to(app).as_posix(), skip) or p.suffix.lower() not in (".sql", ".pkb", ".pls", ".prc", ".fnc", ".plb") or not p.is_file():
            continue
        text = p.read_bytes().decode("utf-8", "surrogateescape")
        if len(text) < 20_000_000:
            for kind, a, b, new in sites(text, "wwv_flow" in text[:20_000]):
                # a report names the changed line, or the line where the statement or the region's code starts or ends
                start = max(text.rfind(s, 0, a) for s in (";", "p_plug_source=>")) if kind != "sql" else a
                stop = max(b, text.find(";", b))
                found.append((kind, p.relative_to(app).as_posix(), text.count("\n", 0, start) + 1, text.count("\n", 0, stop) + 1,
                              a, b, new))
    changes = _spread(found, limit, random.Random(app.name))
    if not changes:
        return res
    with tempfile.TemporaryDirectory(prefix="apex-recall-") as tmp:
        copy = Path(tmp) / app.name
        shutil.copytree(app, copy, ignore=shutil.ignore_patterns(".git"), symlinks=True)
        for rel in {c[1] for c in changes}:
            f = copy / rel
            text = f.read_bytes().decode("utf-8", "surrogateescape")
            for _k, _r, _l, _e, a, b, new in sorted((c for c in changes if c[1] == rel), key=lambda c: -c[4]):
                text = text[:a] + new + text[b:]
            f.write_bytes(text.encode("utf-8", "surrogateescape"))
        _s, data = scan(copy, out, seconds, skip)
    if data is None:
        res["error"] = "the scan did not finish"
        return res
    fresh = [f for f in data["findings"] if (f["rule_id"], f["file"], f["line"]) not in base]
    for kind, rel, first, last, *_ in changes:
        res["all"][kind] += 1
        hit = any(f["file"] == rel and f["rule_id"] in KINDS[kind] and first <= f["line"] <= last for f in fresh) or any(
            f["rule_id"] in KINDS[kind] and any(s.get("file") == rel and first <= (s.get("line") or 0) <= last
                                                for s in f.get("extra", {}).get("path") or []) for f in fresh)
        if hit:
            res["found"][kind] += 1
        else:
            res["missed"].append((kind, rel, first))
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir", type=Path)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--limit", type=int, default=6, help="changes of each kind in one application")
    ap.add_argument("--timeout", type=int, default=900, help="seconds for one application")
    ap.add_argument("--holdout", action="store_true", help="the applications of apex_holdout.tsv")
    ap.add_argument("--holdout-180", action="store_true", help="the applications of apex_holdout_180.tsv")
    ap.add_argument("--misses", type=Path, help="write the places that were not reported to this JSON file")
    args = ap.parse_args()
    root = args.dir.resolve()
    reports = root / ("reports-holdout-180" if args.holdout_180 else "reports-holdout" if args.holdout else "reports")
    out = root / "reports-recall"
    out.mkdir(exist_ok=True)
    found, total, misses, failed = collections.Counter(), collections.Counter(), [], []
    apps = set()
    with cf.ThreadPoolExecutor(args.jobs) as pool:
        jobs = []
        for i, row in enumerate(corpus("apex_holdout_180.tsv" if args.holdout_180 else "apex_holdout.tsv" if args.holdout else "apex_corpus.tsv")):
            jobs.append(pool.submit(measure, root / row[0].replace("/", "__") / row[2], reports / f"{i:02d}.json",
                                    out / f"{i:02d}.json", args.limit, args.timeout, list(row[5:])))
        for j in jobs:
            r = j.result()
            found.update(r["found"])
            total.update(r["all"])
            misses += [(r["app"], *m) for m in r["missed"]]
            if r["error"]:
                failed.append(f"{r['app']}: {r['error']}")
            elif r["all"]:
                apps.add(r["app"])
    print(f"{sum(total.values())} protections removed in {len(apps)} applications")
    for kind in KINDS:
        if total[kind]:
            print(f"  {kind:<8} {found[kind]:>4} of {total[kind]:<4} reported ({100 * found[kind] / total[kind]:.0f}%)")
    for f in failed:
        print("not measured:", f)
    if args.misses:
        args.misses.write_text(json.dumps(misses, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
