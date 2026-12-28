"""Data for a report that goes to a client: what changed since an earlier scan, and what the reviewer decided.

Plain data only (no rendering, no network). ``vulnscan.compliance.report_document`` puts it under ``doc["client"]`` and
a Kashif Pro renderer lays it out.

The comparison is careful about the word "fixed". A finding that is missing from the later scan is *fixed* only when its
code changed. When the file is the same and only the version of Kashif differs, the analysis changed, not the
application, and the finding is listed apart. When the files cannot be compared, that is said too.
"""

from __future__ import annotations

import hashlib
import pathlib
import re

SEVERITIES = ("critical", "high", "medium", "low", "info")
DECISIONS = ("confirmed", "accepted_risk", "wont_fix", "false_positive", "fixed")
MAX_LOGO_BYTES = 4 * 1024 * 1024
_APP_FILE = re.compile(r"(?:^|/)(f\d+(?:\.sql|\.ya?ml)?(?:/.*)?)$", re.I)


# --------------------------------------------------------------------------------------------- identity of the source
def file_hash(path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
    except OSError:
        return ""
    return h.hexdigest()


def source_identity(target, excludes=None, findings=()) -> dict:
    """``{"files": n, "sha256": digest of every scanned file (path and content), "hashes": {file: sha256}}``; ``hashes``
    holds only the files the findings point to. {} when ``target`` is not a local file or folder."""
    from .scanner import iter_files
    root = pathlib.Path(target)
    if not root.exists():
        return {}
    wanted = {name for f in findings for name in _files_of(f)}
    h, n, hashes = hashlib.sha256(), 0, {}
    for path, rel in sorted(iter_files(root, list(excludes or [])), key=lambda x: x[1]):
        digest = file_hash(path)
        h.update(rel.replace("\\", "/").encode("utf-8", "surrogatepass") + b"\0" + digest.encode() + b"\n")
        n += 1
        if rel in wanted:
            hashes[rel] = digest
    return {"files": n, "sha256": h.hexdigest(), "hashes": hashes} if n else {}


def _files_of(f) -> list[str]:
    get = f.get if isinstance(f, dict) else lambda k, d=None: getattr(f, k, d)
    out = [str(get("file") or "").split("!")[0]]
    path = (get("extra") or {}).get("path")
    for st in path if isinstance(path, list) else []:
        name = str(st.get("file") or "").split("!")[0] if isinstance(st, dict) else ""
        if name and name not in out:
            out.append(name)
    return out


# ------------------------------------------------------------------------------------------------------- comparison
def _norm(text) -> str:
    return re.sub(r"\s+", "", str(text or "")).lower()


def _loose_key(f: dict) -> tuple:
    """The same finding when the export sits in another folder: application file, rule, component and code."""
    name = str(f.get("file") or "").replace("\\", "/")
    m = _APP_FILE.search(name)
    return (f.get("rule_id"), m.group(1).lower() if m else name.rsplit("/", 1)[-1].lower(),
            str((f.get("extra") or {}).get("apex_component") or ""), _norm(f.get("snippet")))


def _place(f: dict) -> tuple | None:
    """The same weakness in the same component, under another rule: stored XSS whose writer is no longer known is
    reported as plain XSS. It is still open, neither fixed nor new."""
    comp = str((f.get("extra") or {}).get("apex_component") or "")
    name = str(f.get("file") or "").replace("\\", "/")
    m = _APP_FILE.search(name)
    return (f.get("cwe"), m.group(1).lower() if m else name.lower(), comp or f.get("line")) if f.get("cwe") else None


def _counts(items) -> dict:
    out = {s: 0 for s in SEVERITIES}
    for f in items:
        out[f.get("severity") if f.get("severity") in out else "info"] += 1
    return out


def _hash_of(f: dict, name: str, hashes: dict, root) -> str | None:
    """sha256 of ``name`` in the later source; "" when the file is gone, None when that cannot be known."""
    if name in hashes:
        return hashes[name]
    if root is None:
        return None
    base = pathlib.Path(root).resolve()
    path = (base / name).resolve() if base.is_dir() else base
    if base != path and base not in path.parents:          # a path in a report file is untrusted
        return None
    return file_hash(path) if path.is_file() else ""


def compare(before: list, after: list, before_meta: dict | None = None, after_meta: dict | None = None,
            after_root=None, ignore=frozenset()) -> dict:
    """Two scans of one application. ``ignore``: fingerprints decided to be false positives, left out of both sides.

    Returns ``{"before": counts, "after": counts, "fixed", "removed", "analysis", "unknown", "new", "remaining", ...}``:

    * ``fixed``: missing now, and the code of at least one file on its path changed;
    * ``removed``: missing now, and its file is no longer in the source;
    * ``analysis``: missing now although no file on its path changed and the version of Kashif differs: not a fix;
    * ``unknown``: missing now, and the files cannot be compared (or nothing visible explains it);
    * ``new`` and ``remaining``: findings of the later scan;
    * ``changed``: ``(before, after)`` of the remaining findings whose severity is another one now.

    Every earlier finding is in exactly one of fixed, removed, analysis, unknown and remaining, and every later one in
    new or remaining, so the totals of the two scans add up."""
    bm, am = before_meta or {}, after_meta or {}
    before = [f for f in before if f.get("fingerprint") not in ignore]
    after = [f for f in after if f.get("fingerprint") not in ignore]
    left = {id(f): f for f in after}
    by_fp: dict = {}
    for f in after:
        by_fp.setdefault(f.get("fingerprint") or id(f), []).append(f)
    pairs, missing = [], []
    for f in before:
        hit = next((x for x in by_fp.get(f.get("fingerprint"), ()) if id(x) in left), None)
        if hit is not None:
            del left[id(hit)]
            pairs.append((f, hit))
        else:
            missing.append(f)
    gone = missing
    for key in (_loose_key, _place):
        by_key: dict = {}
        for f in left.values():
            by_key.setdefault(key(f), []).append(f)
        missing, gone = gone, []
        for f in missing:
            k = key(f)
            hit = next((x for x in by_key.get(k, ()) if id(x) in left), None) if k is not None else None
            if hit is None:
                gone.append(f)
            else:
                del left[id(hit)]
                pairs.append((f, hit))
    old = (bm.get("source") or {}).get("hashes") or {}
    new = (am.get("source") or {}).get("hashes") or {}
    same_tool = bool(bm.get("tool_version")) and bm.get("tool_version") == am.get("tool_version")
    out = {k: [] for k in ("fixed", "removed", "analysis", "unknown")}
    for f in gone:
        files = _files_of(f)
        states = []
        for name in files:
            now = _hash_of(f, name, new, after_root)
            states.append("unknown" if now is None or not old.get(name) else
                          "gone" if now == "" else "same" if now == old[name] else "changed")
        out["removed" if states[0] == "gone" else
            "fixed" if "changed" in states or "gone" in states else
            "unknown" if "unknown" in states or same_tool else "analysis"].append(f)
    return {**out, "new": list(left.values()), "remaining": [b for _a, b in pairs],
            "changed": [(a, b) for a, b in pairs if a.get("severity") != b.get("severity")],
            "before": _counts(before), "after": _counts(after),
            "before_sha256": str((bm.get("source") or {}).get("sha256") or "")[:64],
            "after_sha256": str((am.get("source") or {}).get("sha256") or "")[:64],
            "before_date": str(bm.get("generated_at") or ""), "after_date": str(am.get("generated_at") or ""),
            "before_tool": str(bm.get("tool_version") or ""), "after_tool": str(am.get("tool_version") or ""),
            "same_tool": same_tool, "same_source": bool((bm.get("source") or {}).get("sha256")) and
            (bm.get("source") or {}).get("sha256") == (am.get("source") or {}).get("sha256")}


# -------------------------------------------------------------------------------------------------- triage decisions
def decisions(findings: list, triage: dict, now=None) -> dict:
    """Apply a triage file to the findings (severity overrides included) and sort them by decision:
    ``{"open": [...], "confirmed": [...], "accepted_risk": [...], ...}``; each finding keeps ``extra["triage"]``."""
    from . import triage as _triage
    _triage.apply(findings, triage, now, show=_triage.STATUSES)
    out = {s: [] for s in _triage.STATUSES}
    for f in findings:
        out[f["extra"]["triage"]["status"]].append(f)
    return out


def ignored_fingerprints(triage: dict) -> set:
    return {fp for fp, e in (triage.get("findings") or {}).items() if isinstance(e, dict) and e.get("status") == "false_positive"}


# ------------------------------------------------------------------------------------------------------------- logo
def read_logo(path) -> bytes:
    """The bytes of a PNG or JPEG logo; ValueError when it is neither or too large."""
    p = pathlib.Path(path)
    if not p.is_file():
        raise ValueError("no such file")
    with open(p, "rb") as fh:
        data = fh.read(MAX_LOGO_BYTES + 1)
    if len(data) > MAX_LOGO_BYTES:
        raise ValueError("larger than 4 MB")
    if not data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")):
        raise ValueError("not a PNG or JPEG image")
    return data
