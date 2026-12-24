"""The published numbers about real APEX applications come from bench/apex_corpus.tsv, and name no application's findings."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROWS = [ln.split("\t") for ln in (ROOT / "bench/apex_corpus.tsv").read_text(encoding="utf-8").splitlines() if not ln.startswith("#")]
DOC = (ROOT / "docs/apex-tested.md").read_text(encoding="utf-8")
SITE = (ROOT / "site/index.html").read_text(encoding="utf-8")


def test_the_list_is_complete_and_pinned():
    assert len({(r[0], r[2]) for r in ROWS}) == len(ROWS)
    assert all(re.fullmatch(r"[\w.-]+/[\w.-]+", r[0]) and re.fullmatch(r"[0-9a-f]{40}", r[1]) and int(r[4]) > 0 for r in ROWS)


def test_published_counts_match_the_list():
    apps, pages = len(ROWS), f"{sum(int(r[4]) for r in ROWS):,}"
    versions = [tuple(map(int, v.split("."))) for r in ROWS for v in r[3].split(",") if v]
    span = ["%d.%d" % min(versions), "%d.%d" % max(versions)]
    for text in (DOC, (ROOT / "README.md").read_text(encoding="utf-8")):
        assert f"{apps} " in text and f"{pages} pages" in text and all(v in text for v in span)
    assert f"<b>{apps}</b>" in SITE and f">{pages}</b>" in SITE and "–".join(span) in SITE
    for r in ROWS:
        assert f"| {r[0]}" in DOC


def test_no_placeholder_is_left():
    for text in (DOC, SITE, (ROOT / "README.md").read_text(encoding="utf-8"), (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")):
        assert not re.search(r"@[A-Z]+(?:_[A-Z]+)*@", text)
