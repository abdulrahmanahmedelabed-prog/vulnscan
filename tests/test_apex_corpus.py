"""The published numbers about real APEX applications come from bench/apex_corpus.tsv, and name no application's findings."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _rows(name):
    return [ln.split("\t") for ln in (ROOT / "bench" / name).read_text(encoding="utf-8").splitlines() if not ln.startswith("#")]


ROWS, UNSEEN, UNSEEN_180 = _rows("apex_corpus.tsv"), _rows("apex_holdout.tsv"), _rows("apex_holdout_180.tsv")
DOC = (ROOT / "docs/apex-tested.md").read_text(encoding="utf-8")
SITE = (ROOT / "site/index.html").read_text(encoding="utf-8")


def test_the_list_is_complete_and_pinned():
    assert len({(r[0], r[2]) for r in ROWS}) == len(ROWS)
    assert all(re.fullmatch(r"[\w.-]+/[\w.-]+", r[0]) and re.fullmatch(r"[0-9a-f]{40}", r[1]) and int(r[4]) > 0 for r in ROWS)


def test_published_counts_match_the_list():
    apps, pages, unseen, unseen_180 = len(ROWS), *(f"{sum(int(r[4]) for r in x):,}" for x in (ROWS, UNSEEN, UNSEEN_180))
    versions = [tuple(map(int, v.split("."))) for r in ROWS for v in r[3].split(",") if v]
    span = ["%d.%d" % min(versions), "%d.%d" % max(versions)]
    for text in (DOC, " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())):
        assert f"{apps} " in text and pages in text and unseen_180 in text and all(v in text for v in span)
        assert f"{len(UNSEEN_180)} repositories" in text
    assert f"| {unseen} |" in DOC
    everything = ROWS + UNSEEN + UNSEEN_180
    versions = [tuple(map(int, v.strip("+ ").split("."))) for r in everything for v in r[3].split(",") if v]
    assert f"<b>{len({r[0].lower() for r in everything})}</b>" in SITE
    assert f">{sum(int(r[4]) for r in everything):,}</b>" in SITE
    assert "%d.%d–%d.%d" % (*min(versions), *max(versions)) in SITE
    for r in ROWS + UNSEEN_180:
        assert f"| {r[0]}" in DOC


def test_no_placeholder_is_left():
    for text in (DOC, SITE, (ROOT / "README.md").read_text(encoding="utf-8"), (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")):
        assert not re.search(r"@[A-Z]+(?:_[A-Z]+)*@", text)
