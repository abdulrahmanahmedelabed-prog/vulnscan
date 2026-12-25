"""Scan the published Oracle APEX applications listed in apex_corpus.tsv and print totals.

    python bench/apex_corpus.py ~/apex-corpus            # clones what is missing (about 2 GB), then scans
    python bench/apex_corpus.py ~/apex-corpus --jobs 4
    python bench/apex_corpus.py ~/apex-corpus --holdout  # the applications that were not used to change Kashif

Each application is checked out at the listed commit, so two versions of Kashif can be compared on the same code.
Only totals are printed: these are other people's applications. The JSON reports stay in DIR/reports. A total is a
count of findings, not of confirmed vulnerabilities.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures as cf
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKIP = ["*.js", "*.css", "*/libs/*", "app_dist/*"]        # bundled libraries, and a built copy of the sources


def corpus(name: str) -> list[tuple]:
    lines = (HERE / name).read_text(encoding="utf-8").splitlines()
    return [tuple(ln.split("\t")) for ln in lines if ln and not ln.startswith("#")]


def checkout(root: Path, repo: str, sha: str) -> Path:
    dest = root / repo.replace("/", "__")
    if not (dest / ".git").exists():
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
    git = ["git", "-C", str(dest)]
    if subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() != sha:
        subprocess.run([*git, "fetch", "-q", "--depth", "1", f"https://github.com/{repo}.git", sha], check=True)
        subprocess.run([*git, "-c", "core.symlinks=false", "checkout", "-q", "FETCH_HEAD"], check=True)
    return dest


def scan(target: Path, out: Path, limit: int, skip: list) -> tuple[float, dict | None]:
    cmd = [sys.executable, "-m", "vulnscan", str(target), "--no-deps", "--no-external", "--no-policy", "--no-cache",
           "--jobs", "1", "-f", "json", "-o", str(out)]
    for pat in SKIP + skip:
        cmd += ["--exclude", pat]
    out.unlink(missing_ok=True)
    t = time.time()
    try:
        subprocess.run(cmd, cwd=HERE.parent, capture_output=True, timeout=limit)
        return time.time() - t, json.loads(out.read_text(encoding="utf-8"))
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return time.time() - t, None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir", type=Path)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--timeout", type=int, default=900, help="seconds for one application")
    ap.add_argument("--holdout", action="store_true", help="the applications of apex_holdout.tsv")
    ap.add_argument("--holdout-180", action="store_true", help="the applications of apex_holdout_180.tsv")
    a = ap.parse_args()
    apps = corpus("apex_holdout_180.tsv" if a.holdout_180 else "apex_holdout.tsv" if a.holdout else "apex_corpus.tsv")
    reports = a.dir / ("reports-holdout-180" if a.holdout_180 else "reports-holdout" if a.holdout else "reports")
    reports.mkdir(parents=True, exist_ok=True)
    # one repository can hold several applications: check each out once, before the scans start
    where = {repo: checkout(a.dir, repo, sha) for repo, sha in {(r[0], r[1]) for r in apps}}
    total, unfinished, slowest = collections.Counter(), [], 0.0
    with cf.ThreadPoolExecutor(a.jobs) as pool:
        jobs = {pool.submit(scan, where[r[0]] / r[2], reports / f"{i:02d}.json", a.timeout, list(r[5:])): r for i, r in enumerate(apps)}
        for job in cf.as_completed(jobs):
            secs, rep = job.result()
            if rep is None:
                unfinished.append(jobs[job][0])
                continue
            slowest = max(slowest, secs)
            total.update(f["severity"] for f in rep["findings"])
    print(f"{len(apps) - len(unfinished)} of {len(apps)} applications scanned, {sum(int(r[4]) for r in apps)} APEX pages, "
          f"slowest {slowest:.0f} s")
    print("findings:", ", ".join(f"{total[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if total[s]))
    if unfinished:
        print("not finished:", ", ".join(sorted(unfinished)))
    return 1 if unfinished else 0


if __name__ == "__main__":
    sys.exit(main())
