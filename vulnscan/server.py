"""Local web UI: a small JSON API plus static files, bound to 127.0.0.1 only."""

from __future__ import annotations

import json
import mimetypes
import os
import pathlib
import re
import shutil
import tempfile
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, updater
from .deps import audit_dependencies
from .external import available, run_external
from .i18n import to_en
from .i18n.plural import ar_count
from .model import SEVERITY_RANK, Finding, assign_fingerprints, sort_findings
from .report import render_html, render_json, render_markdown, render_sarif, summary_counts, web_view
from .rules import RULES
from .scanner import ARCHIVE_EXTS, JADX_EXTS, jadx_available, scan_path
from .store import Store, replace_file
from .web import scan_site  # noqa: F401 - kept for callers and tests of 1.0.x (server.scan_site)

# When frozen by PyInstaller the UI files are unpacked under sys._MEIPASS.
if getattr(sys, "frozen", False):
    UI_DIR = pathlib.Path(getattr(sys, "_MEIPASS", pathlib.Path(sys.executable).parent)) / "vulnscan" / "ui"
else:
    UI_DIR = pathlib.Path(__file__).parent / "ui"
MAX_UPLOAD = 512 * 1024 * 1024


def _dict_to_finding(d: dict) -> Finding:
    """Rebuild a Finding from its saved to_dict() form. Derived keys (fingerprint, severity_ar and the English
    counterparts advice_en / snippet_en / extra.path[*].text_en) are recomputed by to_dict, so they are dropped."""
    extra = dict(d.get("extra") or {})
    if isinstance(extra.get("path"), list):
        extra["path"] = [{k: v for k, v in st.items() if k != "text_en"} if isinstance(st, dict) else st
                         for st in extra["path"]]
    return Finding(d["rule_id"], d["severity"], d["title"], d["title_ar"], d["file"], d["line"], d["snippet"],
                   d["advice"], d.get("cwe", ""), d.get("source", "vulnscan"), extra)


def _upgrade(d: dict) -> dict:
    """A saved finding dict with the English keys added; every saved key (fingerprint included) is kept."""
    new = _dict_to_finding(d).to_dict()
    new.update({k: v for k, v in d.items() if k != "extra"})
    return new


def _with_english(scan: dict) -> dict:
    """Scans saved before English support lack notes_en / error_en and the per-finding *_en keys: fill them in
    on read (a copy; the stored file is left as it is)."""
    scan = dict(scan)
    if scan.get("notes") is not None and "notes_en" not in scan:
        scan["notes_en"] = [to_en(n) for n in scan["notes"]]
    if scan.get("error") and "error_en" not in scan:
        scan["error_en"] = to_en(scan["error"])
    if scan.get("findings") and any("advice_en" not in d for d in scan["findings"]):
        scan["findings"] = [d if "advice_en" in d else _upgrade(d) for d in scan["findings"]]
    return scan


MAX_JSON_BODY = 1024 * 1024          # triage / surface requests are small; refuse anything bigger
_ID = re.compile(r"^[0-9A-Za-z]{1,64}$")


def _scan_findings(scan: dict) -> list[dict]:
    """The saved finding dicts of a scan (anything malformed is skipped)."""
    return [d for d in scan.get("findings") or [] if isinstance(d, dict) and "rule_id" in d]


def _scan_meta(scan: dict) -> dict:
    """Report metadata of a saved scan, for exporters / compliance."""
    when = scan.get("finished_at") or scan.get("started_at")
    meta = {"target": scan.get("label") or scan.get("target", ""), "files_scanned": scan.get("files_scanned", 0),
            "notes": list(scan.get("notes") or []), "scan_id": scan.get("id")}
    for key, value in (("generated_at", when), ("started_at", scan.get("started_at"))):
        if isinstance(value, (int, float)):
            meta[key] = datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")
    return meta


def local_root(scan: dict) -> pathlib.Path | None:
    """The scanned directory or file on this machine, for scans the server ran itself on a local path; None for
    URL scans and uploads (an upload's temporary copy is deleted after the scan)."""
    target = str(scan.get("target") or "")
    if scan.get("kind") != "path" or not target or target.startswith(("http://", "https://")):
        return None
    root = pathlib.Path(target)
    return root if root.exists() else None


def unsafe_triage_target(scan: dict, path: pathlib.Path) -> bool:
    """True when writing the triage file of a scanned project would go through a symbolic link (or a Windows
    junction) or land outside the project: a hostile repository can commit ``.kashif`` or ``.kashif/triage.json``
    as a link to redirect where the UI writes. Uploads and URL scans keep their file under the server's home."""
    root = local_root(scan)
    if root is None:
        return False
    base = root if root.is_dir() else root.parent
    if path.is_symlink() or path.parent.is_symlink():
        return True
    try:
        real = path.parent.resolve()
        expected = base.resolve() / path.parent.name
    except (OSError, RuntimeError):
        return True
    norm = os.path.normcase
    return path.parent.parent != base or norm(str(real)) != norm(str(expected))


def _is_pro_path(path: str) -> bool:
    """The endpoints added for 1.0 (exports, compliance, attack surface, triage)."""
    parts = path.split("/")
    return (path in ("/api/export/formats", "/api/compliance/frameworks", "/api/triage", "/api/triage/set",
                     "/api/triage/comment", "/api/triage/severity")
            or (len(parts) == 5 and parts[2] in ("scans", "projects")
                and parts[4] in ("export", "compliance", "audit.html", "surface")))


def triage_path(store: Store, scan: dict) -> pathlib.Path:
    """Where the decisions of a scan's project live, derived on the server side only (never from the request):
    ``<project>/.kashif/triage.json`` for a local path the server scanned (the file triage.py designs, committed
    with the code), else ``<home>/triage/<project id>.json`` for uploads and URLs, which have no project tree."""
    from . import triage
    from .store import project_id, project_key
    root = local_root(scan)
    if root is not None:
        return triage.default_path(root)
    return store.home / "triage" / f"{project_id(project_key(scan))}.json"


class _SurfaceJobs:
    """Attack-surface maps being built (one thread per scan; the result is cached under <home>/surface)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.running: dict[str, float] = {}
        self.errors: dict[str, str] = {}

    def start(self, store: Store, scan: dict, settings: dict, engine: bool) -> bool:
        with self.lock:
            if scan["id"] in self.running:
                return False
            self.running[scan["id"]] = time.time()
            self.errors.pop(scan["id"], None)
        threading.Thread(target=self._run, args=(store, scan, settings, engine), daemon=True).start()
        return True

    def _run(self, store: Store, scan: dict, settings: dict, engine: bool) -> None:
        try:
            from . import surface
            root = local_root(scan)
            if root is None:
                raise FileNotFoundError(scan.get("target", ""))
            models = [settings["models_dir"]] if settings.get("models_dir") else None
            surf = surface.build_surface(root, findings=_scan_findings(scan), excludes=settings.get("exclude") or [],
                                         models_dirs=models, engine=engine)
            doc = {"scan": scan["id"], "engine": engine, "built_at": time.time(),
                   "surface": {"en": surf.to_dict("en"), "ar": surf.to_dict("ar")},
                   "mermaid": {"en": surface.render_mermaid(surf, "en"), "ar": surface.render_mermaid(surf, "ar")},
                   "openapi": surface.render_openapi(surf, "en")}
            out = store.home / "surface"
            out.mkdir(parents=True, exist_ok=True)
            tmp = out / f"{scan['id']}.tmp"
            tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
            replace_file(tmp, out / f"{scan['id']}.json")
        except Exception as e:  # noqa: BLE001 - reported to the UI by GET .../surface
            with self.lock:
                self.errors[scan["id"]] = f"{type(e).__name__}: {e}"[:500]
        finally:
            with self.lock:
                self.running.pop(scan["id"], None)


# "N pages" after a preposition (على), in the form that agrees with N (vulnscan/i18n/plural.py)
_PAGES_OBL = ("صفحة واحدة", "صفحتين", "{n} صفحات", "{n} صفحةً", "{n} صفحة")


WEB_PROFILES = ("minimal", "standard", "deep")
WEB_SENSITIVITIES = ("strict", "default", "paranoid")


def web_scan_options(body: dict, settings: dict) -> dict:
    """The web options of one UI scan (spec §4.5): the scan request's own choices, else the settings. Unknown values
    fall back to the defaults, so a crafted request cannot pass anything the CLI would refuse."""
    def flag(key: str, setting: str, default: bool) -> bool:
        value = body.get(key)
        return bool(value) if isinstance(value, bool) else bool(settings.get(setting, default))
    profile = body.get("profile")
    if profile not in WEB_PROFILES:
        profile = "deep" if body.get("deep") is True else settings.get("web_profile")
    profile = profile if profile in WEB_PROFILES else "standard"
    sens = body.get("sensitivity") if body.get("sensitivity") in WEB_SENSITIVITIES else settings.get("web_sensitivity")
    ignore = body.get("cookie_ignore") if isinstance(body.get("cookie_ignore"), list) else settings.get("web_cookie_ignore")
    ignore = [str(x)[:200] for x in (ignore or []) if isinstance(x, str) and x.strip()][:50]
    return {"profile": profile, "sensitivity": sens if sens in WEB_SENSITIVITIES else "default",
            "crawl": body.get("crawl") is True, "respect_robots": not body.get("ignore_robots") is True
            and bool(settings.get("web_respect_robots", True)),
            "third_party_lookups": flag("third_party_lookups", "web_third_party_lookups", False),
            "use_proxy": flag("use_proxy", "web_use_proxy", True),
            "compare_previous": flag("compare_previous", "web_compare_previous", True),
            "cookie_ignore": ignore}


def url_kind(target: str) -> str:
    """"url" when ``target`` parses as an http(s) URL with a host (scheme in any letter case), else "path". The kind is
    decided from the parsed scheme only, never from a text prefix ("HTTPS://Example.com" is a URL, "httpfoo" a path)."""
    try:
        parts = urllib.parse.urlsplit(target)
        return "url" if parts.scheme.lower() in ("http", "https") and parts.hostname else "path"
    except ValueError:
        return "path"


def normalise_url(target: str) -> str:
    """An http(s) target with its scheme lower-cased (the rest is kept as typed); the engine normalises the host."""
    scheme = urllib.parse.urlsplit(target).scheme
    return scheme.lower() + target[len(scheme):]


def _target_key(target: str) -> str:
    from .store import project_key
    return project_key({"target": target, "kind": "url"})


def authorized_target(target: str, settings: dict) -> bool:
    """Whether ``target`` is one of the settings' authorized web targets, compared as projects compare (scheme and host
    case, default port, trailing slash, query and fragment do not matter)."""
    listed = settings.get("authorized_targets") or []
    if not isinstance(listed, list):
        return False
    key = _target_key(target)
    return any(isinstance(t, str) and t.strip() and (t.strip() == target or _target_key(t.strip()) == key)
               for t in listed)


class ScanJobs:
    """Scans running in this server: the cancel flag of each, and the running URL scans by normalised target (a second
    scan of a target that is still being scanned is refused with 409)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.cancel: dict[str, threading.Event] = {}
        self.fetchers: dict[str, object] = {}
        self.targets: dict[str, str] = {}          # normalised URL target -> scan id

    def begin(self, scan: dict) -> bool:
        """Register a scan before its thread starts; False when a URL scan of the same target is already running."""
        with self.lock:
            if scan.get("kind") == "url":
                key = _target_key(scan["target"])
                if key in self.targets:
                    return False
                self.targets[key] = scan["id"]
            self.cancel[scan["id"]] = threading.Event()
            return True

    def end(self, scan: dict) -> None:
        with self.lock:
            self.cancel.pop(scan["id"], None)
            self.fetchers.pop(scan["id"], None)
            if scan.get("kind") == "url":
                key = _target_key(scan["target"])
                if self.targets.get(key) == scan["id"]:
                    del self.targets[key]

    def ensure(self, scan: dict) -> None:
        """Register a scan run directly (not through POST /api/scan) so that it can be cancelled too."""
        with self.lock:
            self.cancel.setdefault(scan["id"], threading.Event())

    def running_target(self, target: str) -> str | None:
        with self.lock:
            return self.targets.get(_target_key(target))

    def cancelled(self, scan_id: str) -> bool:
        ev = self.cancel.get(scan_id)
        return bool(ev and ev.is_set())

    def set_fetcher(self, scan_id: str, fetcher) -> None:
        with self.lock:
            self.fetchers[scan_id] = fetcher
            stop = self.cancelled(scan_id)
        if stop:
            _stop_fetcher(fetcher)

    def request_cancel(self, scan_id: str) -> bool:
        """Set the cancel flag of a running scan and stop its network activity; False when it is not running here."""
        with self.lock:
            ev = self.cancel.get(scan_id)
            if ev is None:
                return False
            ev.set()
            fetcher = self.fetchers.get(scan_id)
        if fetcher is not None:
            _stop_fetcher(fetcher)
        return True


def _stop_fetcher(fetcher) -> None:
    """No further request of a cancelled web scan: every later fetch is refused as if the time budget were spent, so the
    engine's remaining steps end at once (the partial result is discarded by run_scan)."""
    try:
        stop = getattr(fetcher, "cancel", None)
        if callable(stop):
            stop()
        else:
            fetcher.remaining_time = lambda: 0.0
    except Exception:  # noqa: BLE001 - cancelling never raises into the request handler
        pass


JOBS = ScanJobs()


class ScanCancelled(Exception):
    """The user cancelled the scan (POST /api/scans/<id>/cancel)."""


# what the UI's progress bar shows: the engine's step names (webscan.engine ``progress``), labelled as on the console
def _step_labels(step: str) -> tuple[str, str]:
    from .cli import _WEB_STEPS
    return _WEB_STEPS.get(step, (step, step))


class _UiProgress:
    """The ``progress`` callback of a UI web scan: records the current step and the requests sent against the profile's
    budget on the scan, saved at most about once a second by a ticker thread (stopped before the final save)."""

    def __init__(self, store: Store, scan: dict, fetcher, budget: int, crawl_budget: int):
        self.store, self.scan, self.fetcher = store, scan, fetcher
        self.budget, self.crawl_budget = budget, crawl_budget
        self.step = ""
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._last = None
        self._thread = threading.Thread(target=self._tick, name="kashif-ui-progress", daemon=True)

    def __call__(self, step: str) -> None:          # webscan.engine calls this before each step
        self.step = str(step)
        if JOBS.cancelled(self.scan["id"]):
            _stop_fetcher(self.fetcher)

    def snapshot(self) -> dict:
        f = self.fetcher
        sent = int(getattr(f, "core_requests", 0) or 0) if f is not None else 0
        budget = int(getattr(f, "budget", 0) or 0) if f is not None else 0
        crawl = int(getattr(f, "crawl_requests", 0) or 0) if f is not None else 0
        en, ar = _step_labels(self.step) if self.step else ("", "")
        return {"step": self.step, "label": ar, "label_en": en, "requests": sent, "budget": budget or self.budget,
                "crawl": crawl, "crawl_budget": self.crawl_budget}

    def save(self, force: bool = False) -> None:
        with self._lock:
            if self._stop.is_set() and not force:
                return
            snap = self.snapshot()
            if snap == self._last:
                return
            self._last = snap
            self.scan["progress"] = snap
            self.store.save_scan(self.scan)

    def _tick(self) -> None:
        while not self._stop.wait(1.0):
            try:
                self.save()
            except OSError:
                pass

    def start(self) -> "_UiProgress":
        self.save()
        self._thread.start()
        return self

    def stop(self) -> None:
        with self._lock:
            self._stop.set()
        self._thread.join(timeout=5)


def _covered_notes(notes: list[dict], res, budget_note: dict) -> list[int]:
    """Indices of the scan notes the findings page's web panel already shows: the request budget (one "Requests"
    fact), the coverage summary (coverage chips), the grades line (grade cards) and the web data date (a fact)."""
    covered = {budget_note.get("en")}
    try:
        from .webscan import engine, grade
        cov = (getattr(res, "inventory", None) or {}).get("coverage_summary") or {}
        if cov.get("en"):
            covered.add(engine.text("coverage", "en", summary=cov["en"]))
        covered.add(grade.summary(getattr(res, "grades", None) or {}, "en"))
    except Exception:  # noqa: BLE001 - only decides which notes are hidden in the UI
        pass
    date = str(getattr(res, "data_date", "") or "")
    return [i for i, n in enumerate(notes) if isinstance(n, dict) and n.get("en")
            and (n["en"] in covered or (date and n["en"] == f"web data as of {date}"))]


def _run_web_scan(store: Store, scan: dict, settings: dict):
    """A passive web scan of the UI (spec §4.3), run as the CLI runs it (cli._run_web): findings, Arabic notes, pages,
    {Arabic note: English note}. Saves the web report object (``web``: grades, coverage, inventory, diff, the panel's
    notes) and ``web_snapshot`` on the scan, and the scan's ``progress`` (step, requests sent of the budget) while it
    runs. A site that cannot be reached raises :class:`WebFailure` with the explanation of ``explain_failure``."""
    from .cli import web_scan_notes
    from .report import web_section
    from .web import WebUnreachable, describe_failure, open_fetcher, options_for, scan_web
    opts = scan.get("web_options") if isinstance(scan.get("web_options"), dict) else web_scan_options({}, settings)
    target = scan["target"]
    previous = store.latest_web_snapshot(target, exclude=scan["id"]) if opts.get("compare_previous") else None
    delay = _num(settings.get("web_delay"), 0.5)
    o = options_for(timeout=_num(settings.get("web_timeout"), 20) or 20, delay=max(0.2, delay),
                    profile=opts["profile"], sensitivity=opts["sensitivity"], crawl=opts["crawl"],
                    respect_robots=opts["respect_robots"], third_party_lookups=opts["third_party_lookups"],
                    cookie_ignore=tuple(opts["cookie_ignore"]), use_proxy=opts["use_proxy"])
    fetcher = None
    try:
        fetcher = open_fetcher(target, o)
    except Exception:  # noqa: BLE001 - scan_web reports a bad URL itself; the progress then has no request count
        fetcher = None
    from .webscan.http import CRAWL_HARD_CAP
    from .cli import WEB_BUDGET
    progress = _UiProgress(store, scan, fetcher, WEB_BUDGET.get(o.profile, 45),
                           min(int(o.max_pages), CRAWL_HARD_CAP) if o.crawl else 0)
    if fetcher is not None:
        JOBS.set_fetcher(scan["id"], fetcher)
    progress.start()
    try:
        res = scan_web(target, options=o, previous=previous, scan_id=scan["id"], progress=progress, fetcher=fetcher)
    except WebUnreachable as e:
        info = describe_failure(getattr(e, "error", "") or str(e), target, o.timeout, "ui",
                                code=getattr(e, "code", ""), proxy=getattr(e, "proxy", ""),
                                proxy_status=getattr(e, "proxy_status", None), use_proxy=o.use_proxy)
        raise WebFailure(info) from e
    finally:
        progress.stop()
        if fetcher is not None:
            fetcher.close()
    if JOBS.cancelled(scan["id"]):
        raise ScanCancelled()
    scan["progress"] = progress.snapshot()
    web = web_section(res, sensitivity=o.sensitivity)
    web["notes"] = web_scan_notes(res, o, delay_asked=delay if delay < 0.2 else None)
    pages = 1 + (int(res.inventory.get("crawl_fetched", 0) or 0) if o.crawl else 0)
    web["pages"] = pages
    web["compare"] = {"asked": bool(opts.get("compare_previous")), "previous": previous is not None}
    web["notes_covered"] = _covered_notes(web["notes"], res, web["notes"][0])
    scan["web"] = {k: v for k, v in web.items() if k != "snapshot"}
    scan["web_snapshot"] = res.snapshot
    notes = [n["ar"] for n in web["notes"]]
    english = {n["ar"]: n["en"] for n in web["notes"] if isinstance(n, dict) and n.get("ar") and n.get("en")}
    return list(res.findings), notes, pages, english


def _num(value, default: float) -> float:
    """A finite number from a setting, else ``default``."""
    try:
        x = float(value)
    except (TypeError, ValueError):
        return default
    return x if x == x and x not in (float("inf"), float("-inf")) else default


class WebFailure(Exception):
    """A web scan that reached nothing: ``info`` is describe_failure's {code, en, ar, raw}."""

    def __init__(self, info: dict):
        super().__init__(info.get("ar") or "")
        self.info = info


def _compare_asked(web: dict, scan: dict) -> bool:
    """Whether the scan asked for a comparison with the previous scan of the site (its web options)."""
    cmp_ = web.get("compare") if isinstance(web.get("compare"), dict) else None
    if cmp_ is not None:
        return bool(cmp_.get("asked"))
    opts = scan.get("web_options") if isinstance(scan.get("web_options"), dict) else {}
    return bool(opts.get("compare_previous"))


def _ui_web_view(view: dict, web: dict, scan: dict, lang: str) -> dict:
    """report.web_view plus what only the UI needs, each key added only when web_view does not give it already:
    ``facts`` requests sent against the profile's budget (crawl pages apart) and the sensitivity; ``compare``
    {asked, previous} (no previous scan: this one becomes the baseline); ``notes_covered`` (indices of the scan notes
    the panel shows itself); ``diff.not_retested_rows`` [{rule, severity, title, reason}] (web_view gives the count in
    ``diff.not_retested``; when it gives the rows there, they are used as they are)."""
    facts = view.setdefault("facts", {})
    inv = web.get("inventory") if isinstance(web.get("inventory"), dict) else {}
    req = inv.get("requests") if isinstance(inv.get("requests"), dict) else {}
    for key, value in (("core_requests", req.get("core_requests")), ("budget", req.get("budget")),
                       ("crawl_requests", req.get("crawl_requests")), ("pages", web.get("pages")),
                       ("sensitivity", web.get("sensitivity"))):
        if facts.get(key) is None and isinstance(value, (int, float, str)) and not isinstance(value, bool):
            facts[key] = value
    if "compare" not in view:
        cmp_ = web.get("compare") if isinstance(web.get("compare"), dict) else None
        if cmp_ is None:                              # scans saved before 1.1.0's compare record
            cmp_ = {"asked": _compare_asked(web, scan), "previous": isinstance(web.get("diff"), dict)
                    and bool((web["diff"].get("previous") or {}))}
        view["compare"] = {"asked": bool(cmp_.get("asked")), "previous": bool(cmp_.get("previous"))}
    if "notes_covered" not in view:
        covered = web.get("notes_covered")
        view["notes_covered"] = [i for i in covered if isinstance(i, int)] if isinstance(covered, list) else []
    diff = view.get("diff")
    if isinstance(diff, dict) and not isinstance(diff.get("not_retested"), list) and "not_retested_rows" not in diff:
        raw = ((web.get("diff") or {}).get("findings") or {}).get("not_retested") if isinstance(web.get("diff"), dict) else None
        rows = []
        for r in (raw if isinstance(raw, list) else [])[:200]:
            if not isinstance(r, dict):
                continue
            reason = r.get("reason") if isinstance(r.get("reason"), dict) else {}
            title = (r.get("title_en") if lang == "en" else r.get("title_ar")) or r.get("title_en") or r.get("rule")
            rows.append({"rule": str(r.get("rule") or "")[:40],
                         "severity": r.get("severity") if r.get("severity") in SEVERITY_RANK else "info",
                         "title": str(title or "")[:200], "reason": str(reason.get(lang) or reason.get("en") or "")[:300]})
        diff["not_retested_rows"] = rows
        if not isinstance(diff.get("not_retested"), int):
            diff["not_retested"] = len(rows)
    return view


def run_scan(store: Store, scan: dict, settings: dict, authorized: bool) -> None:
    """Executes in a worker thread and persists progress. A URL scan (kind "url", an http(s) URL) is a web scan; it is
    never run as a path scan."""
    target = scan["target"]
    is_url = scan.get("kind") == "url" or (scan.get("kind") != "upload" and url_kind(target) == "url")
    JOBS.ensure(scan)
    try:
        findings: list[Finding] = []
        notes: list[str] = []
        files = 0
        web_notes_en: dict = {}
        if is_url:
            if url_kind(target) != "url":
                raise ValueError("invalid url")
            if not authorized:
                raise PermissionError("فحص عنوان ويب يتطلب تأكيد الصلاحية.")
            findings, notes, files, web_notes_en = _run_web_scan(store, scan, settings)
        else:
            path = pathlib.Path(target)
            if not path.exists():
                raise FileNotFoundError(f"الهدف غير موجود: {target}")
            findings, files = scan_path(path, settings.get("exclude") or [], set(settings.get("ignore_rules") or []),
                                        jadx=bool(settings.get("use_jadx", True)), jadx_timeout=int(settings.get("jadx_timeout") or 600),
                                        jadx_include_libs=bool(settings.get("jadx_include_libs")), notes=notes,
                                        audit=bool(settings.get("audit")),
                                        models_dirs=[settings["models_dir"]] if settings.get("models_dir") else None,
                                        query_paths=[settings["queries_dir"]] if settings.get("queries_dir") else None)
            scan["files_scanned"] = files
            store.save_scan(scan)
            if JOBS.cancelled(scan["id"]):
                raise ScanCancelled()
            if settings.get("use_osv", True):
                dep, err = audit_dependencies(path)
                findings.extend(dep)
                if not err:                    # the CLI's note: the count agrees with its noun (i18n/plural.py)
                    from .cli import _KNOWN_VULNS
                    err = f"استعلام OSV.dev عن الاعتماديات: {ar_count(len(dep), _KNOWN_VULNS)}."
                notes.append(err)
            if JOBS.cancelled(scan["id"]):
                raise ScanCancelled()
            if settings.get("use_external", True):
                ext, ran = run_external(path)
                findings.extend(ext)
                if ran:
                    notes.append("أدوات خارجية: " + ", ".join(ran))
        if JOBS.cancelled(scan["id"]):
            raise ScanCancelled()
        assign_fingerprints(findings)          # on the full list, as the CLI does, so every endpoint agrees
        min_sev = settings.get("min_severity", "info")
        findings = [f for f in sort_findings(findings) if SEVERITY_RANK[f.severity] <= SEVERITY_RANK[min_sev]]
        if not is_url:
            try:                               # suggested fixes ("fix" in each finding), as the CLI attaches them
                from . import autofix
                autofix.attach_fixes(findings, target)
            except Exception:  # noqa: BLE001 - a missing or failing fixer never fails the scan
                pass
        notes_en = [to_en(n) for n in notes]
        if is_url:                             # the engine's own English for its notes
            notes_en = [web_notes_en.get(n) or to_en(n) for n in notes]
        scan.update(status="done", finished_at=time.time(), files_scanned=files, notes=notes,
                    notes_en=notes_en, summary=summary_counts(findings), findings=[f.to_dict() for f in findings])
    except Exception as e:  # noqa: BLE001 - surfaced to the UI
        if isinstance(e, ScanCancelled) or JOBS.cancelled(scan["id"]):
            # a cancelled scan keeps nothing: a partial result is neither shown nor used as the next diff's baseline
            for key in ("web", "web_snapshot"):
                scan.pop(key, None)
            scan.update(status="cancelled", finished_at=time.time(), findings=[], notes=[], notes_en=[], error=None,
                        summary={k: 0 for k in SEVERITY_RANK})
        elif isinstance(e, WebFailure):
            info = e.info
            scan.update(status="error", finished_at=time.time(), error=info.get("ar") or "",
                        error_en=info.get("en") or "", error_raw=str(info.get("raw") or ""),
                        error_code=str(info.get("code") or ""))
        else:
            scan.update(status="error", finished_at=time.time(), error=str(e), error_en=to_en(str(e)))
    finally:
        if scan.get("kind") == "upload" and scan.get("tmp_root"):
            shutil.rmtree(scan["tmp_root"], ignore_errors=True)  # nosec - operates on the user's own scan target / our temp dir by design
        try:
            store.save_scan(scan)              # retried while Windows refuses the rename (store.replace_file)
        finally:
            JOBS.end(scan)                     # the target can be scanned again even if the result could not be saved


def parse_multipart(body: bytes, content_type: str) -> list[tuple[str, bytes]]:
    """Minimal multipart/form-data parser returning (filename, bytes) for file parts."""
    m = re.search(r'boundary="?([^";]+)"?', content_type)
    if not m:
        return []
    boundary = b"--" + m.group(1).encode()
    out: list[tuple[str, bytes]] = []
    for part in body.split(boundary)[1:]:
        if part.strip() in (b"", b"--"):
            continue
        head, sep, data = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        data = data[:-2] if data.endswith(b"\r\n") else data
        fm = re.search(rb'filename="([^"]*)"', head)
        if not fm or not fm.group(1):
            continue
        out.append((fm.group(1).decode("utf-8", "replace"), data))
    return out


def _upload_dest(base: pathlib.Path, name: str) -> pathlib.Path | None:
    """Where an uploaded file named ``name`` (a relative path from a folder upload) is written below ``base``;
    None for a name that is empty or would leave ``base``. Roots, drive letters (``C:``), ``.`` and ``..`` are
    dropped, and the result is checked to stay inside ``base``."""
    parts = []
    for part in name.replace("\\", "/").split("/"):
        if part in ("", ".", "..") or ":" in part or "\0" in part:
            continue
        parts.append(part)
    if not parts:
        return None
    dest = base.joinpath(*parts)
    try:
        dest.resolve().relative_to(base)
    except (ValueError, OSError):
        return None
    return dest


def _default_author() -> str:
    """Who records a triage decision from the UI when the request names nobody: $KASHIF_AUTHOR, else the OS user."""
    name = os.environ.get("KASHIF_AUTHOR", "")
    if not name:
        try:
            import getpass
            name = getpass.getuser()
        except (OSError, KeyError, ImportError):
            name = ""
    return name or "kashif-ui"


# Ranges of the numeric settings the UI sends (the settings form has the same min / max): a value outside them is
# refused with 400 rather than stored, so the web scan's politeness delay can never be set below its 0.2 s floor.
SETTING_RANGES = {"web_delay": (0.2, 10.0), "web_timeout": (5.0, 120.0)}
SETTING_CHOICES = {"web_profile": WEB_PROFILES, "web_sensitivity": WEB_SENSITIVITIES}


def invalid_settings(body: dict) -> list[str]:
    """The keys of a settings patch whose values are out of range or of the wrong kind (empty when all are valid)."""
    bad = []
    for key, (lo, hi) in SETTING_RANGES.items():
        if key in body:
            v = body[key]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or not lo <= float(v) <= hi:
                bad.append(key)
    for key, choices in SETTING_CHOICES.items():
        if key in body and body[key] not in choices:
            bad.append(key)
    return bad


class Handler(BaseHTTPRequestHandler):
    store: Store
    lang = "both"
    update_job = updater.Job()
    surface_jobs = _SurfaceJobs()
    server_version = f"vulnscan/{__version__}"

    def log_message(self, fmt, *args):  # quiet
        pass

    # ----------------------------------------------------------------- helpers
    def _json(self, data, status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _text(self, text: str, ctype: str, filename: str | None = None, csp: str | None = None) -> None:
        body = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if csp:
            self.send_header("Content-Security-Policy", csp)
        if filename:
            self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{urllib.parse.quote(filename)}")
        self.end_headers()
        self.wfile.write(body)

    def _loopback_host(self) -> bool:
        """The Host header must name this machine. Defeats DNS rebinding: a page on attacker.example whose name
        is re-pointed at 127.0.0.1 is same-origin with itself, but its requests carry Host: attacker.example."""
        try:
            host = urllib.parse.urlsplit("//" + self.headers.get("Host", "")).hostname or ""
        except ValueError:
            return False
        return host in ("127.0.0.1", "localhost", "::1")

    def _same_origin(self) -> bool:
        """Reject cross-site requests: the UI is local-only and has no auth."""
        if not self._loopback_host():
            return False
        origin = self.headers.get("Origin") or self.headers.get("Referer")
        host = self.headers.get("Host", "")
        if not origin:
            return True
        return urllib.parse.urlparse(origin).netloc == host

    def _not_cross_site(self) -> bool:
        """Browsers label every request with Sec-Fetch-Site; anything a page on another site (or another local
        port) triggers, even a plain <img> GET, is refused. Clients that send no such header (curl, tests) pass."""
        return self.headers.get("Sec-Fetch-Site", "same-origin").strip().lower() in ("same-origin", "none")

    def _loopback_json(self) -> bool:
        """Extra guard for the update endpoints: a loopback Host (defeats DNS rebinding), not cross-site, and a JSON
        body type (a cross-site form cannot send one without a CORS preflight, which this server never grants)."""
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        return self._loopback_host() and self._not_cross_site() and ctype == "application/json"

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except ValueError:
            return {}

    def _drain(self, n: int, cap: int = 16 * MAX_JSON_BODY) -> None:
        """Read and discard up to ``cap`` bytes of a refused request body (bounded in size and time)."""
        try:
            self.connection.settimeout(5)
            left = min(n, cap)
            while left > 0:
                chunk = self.rfile.read(min(65536, left))
                if not chunk:
                    break
                left -= len(chunk)
        except OSError:
            pass

    def _small_json_body(self) -> dict | None:
        """The JSON object of a request to the 1.0 endpoints (triage, surface): at most MAX_JSON_BODY bytes and an
        object; None otherwise (the caller answers 400)."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if n < 0 or n > MAX_JSON_BODY:
            return None
        if n == 0:
            return {}
        try:
            data = json.loads(self.rfile.read(n).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    # --------------------------------------------------------------- routing
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/"):
            if not self._loopback_host():          # DNS rebinding would otherwise let a web page read scan results
                return self._json({"error": "forbidden"}, 403)
            if path.startswith("/api/update") and not self._not_cross_site():
                return self._json({"error": "forbidden"}, 403)   # e.g. <img src=".../api/update?force=1">
            if _is_pro_path(path) and not self._not_cross_site():
                return self._json({"error": "forbidden"}, 403)   # exports, compliance, surface, triage
            return self._api_get(path)
        return self._static(path)

    def do_POST(self):
        if not self._same_origin():
            return self._json({"error": "forbidden"}, 403)
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/scan":
            return self._start_scan(self._body())
        if path == "/api/upload":
            return self._upload()
        if path == "/api/settings":
            body = self._body()
            bad = invalid_settings(body if isinstance(body, dict) else {})
            if bad:
                return self._json({"error": "invalid setting", "fields": bad}, 400)
            return self._json(self.store.save_settings(body if isinstance(body, dict) else {}))
        parts = path.split("/")
        if len(parts) == 5 and parts[1:3] == ["api", "scans"] and parts[4] == "cancel":
            return self._cancel_scan(parts[3])
        if path in ("/api/update", "/api/update/restart"):
            if not self._loopback_json():
                return self._json({"error": "forbidden"}, 403)
            return self._update_apply() if path == "/api/update" else self._update_restart()
        if _is_pro_path(path):                  # these write files: JSON body only, never cross-site
            if not self._loopback_json():
                return self._json({"error": "forbidden"}, 403)
            try:
                declared = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                declared = -1
            if declared > MAX_JSON_BODY:
                self._drain(declared)          # so the client reads the answer instead of a connection reset
                self.close_connection = True
                return self._json({"error": "request too large"}, 413)
            body = self._small_json_body()
            if body is None:
                return self._json({"error": "bad request"}, 400)
            if path in ("/api/triage/set", "/api/triage/comment", "/api/triage/severity"):
                return self._triage_post(path.rsplit("/", 1)[1], body)
            parts = path.split("/")
            if len(parts) == 5 and parts[2] == "scans" and parts[4] == "surface":
                return self._surface_start(parts[3], body)
        return self._json({"error": "not found"}, 404)

    def do_DELETE(self):
        if not self._same_origin():
            return self._json({"error": "forbidden"}, 403)
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/scans/"):
            scan_id = path.split("/")[3]
            ok = self.store.delete_scan(scan_id)
            if ok and _ID.match(scan_id):
                (self.store.home / "surface" / f"{scan_id}.json").unlink(missing_ok=True)
            return self._json({"ok": ok}, 200 if ok else 404)
        return self._json({"error": "not found"}, 404)

    def _api_get(self, path: str):
        parts = path.split("/")
        if path == "/api/settings":
            return self._json(self.store.settings())
        if path == "/api/rules":
            from .taint import TAINT_RULES
            rules = [{"id": r.id, "severity": r.severity, "title": r.title, "title_ar": r.title_ar,
                      "cwe": r.cwe, "advice": r.advice,
                      "langs": sorted(r.langs) if r.langs else ["*"]} for r in RULES]
            from .scanner import ENTROPY_RULE
            from .semantic import CATALOGUE as SEM
            rules.append({**ENTROPY_RULE, "langs": ["*"]})
            rules += [{**r, "advice": "", "langs": [".py"]} for r in SEM]
            rules += [{**t, "langs": [".py .js .ts (تدفق بيانات)"]} for t in TAINT_RULES]
            from .vql import catalogue
            rules += [{**q, "langs": ["VQL"]} for q in catalogue()]
            for r in rules:
                r["advice_en"] = to_en(r.get("advice") or "")
                r["langs_en"] = [to_en(x) for x in r.get("langs") or []]
            return self._json(rules)
        if path == "/api/meta":
            return self._json({"version": __version__, "external_tools": available(), "jadx": jadx_available(),
                               "archive_exts": list(ARCHIVE_EXTS), "jadx_exts": list(JADX_EXTS), "home": str(self.store.home)})
        if path == "/api/scans":            # ?project=<id> keeps one project's scans
            return self._json(self.store.list_scans(self._query("project") or None))
        if path == "/api/projects":
            return self._json(self.store.list_projects())
        if len(parts) == 4 and parts[2] == "projects":
            proj = self.store.get_project(parts[3])
            return self._json(proj, 200) if proj else self._json({"error": "not found"}, 404)
        if path == "/api/update":
            return self._update_check()
        if path == "/api/update/status":
            return self._json(self.update_job.snapshot())
        if path == "/api/stats":
            return self._json(self._stats())
        if path == "/api/export/formats":
            from .exporters import list_formats
            return self._json(list_formats(self._lang_param(("en", "ar"), "en")))
        if path == "/api/compliance/frameworks":
            from . import compliance
            lang = self._lang_param(("en", "ar"), "en")
            return self._json([compliance.framework_info(fid, lang) for fid in compliance.FRAMEWORKS])
        if path == "/api/triage":
            return self._triage_get()
        if len(parts) == 5 and parts[2] == "projects" and parts[4] == "surface":
            proj = self.store.get_project(parts[3])
            if not proj:
                return self._json({"error": "not found"}, 404)
            if not proj.get("latest"):           # no completed scan yet: nothing to map
                return self._json({"status": "none", "scan": None, "available": False})
            return self._surface_get(proj["latest"])
        if len(parts) >= 4 and parts[2] == "scans":
            scan = self.store.get_scan(parts[3])
            if not scan:
                return self._json({"error": "not found"}, 404)
            if len(parts) == 4:
                return self._json(_with_english(scan))
            fmt = parts[4]
            if len(parts) == 5 and fmt == "export":
                return self._export(scan)
            if len(parts) == 5 and fmt == "compliance":
                return self._compliance(scan)
            if len(parts) == 5 and fmt == "audit.html":
                return self._audit_html(scan)
            if len(parts) == 5 and fmt == "surface":
                return self._surface_get(scan["id"])
            if len(parts) == 5 and fmt == "web":           # 1.1.0: grades, coverage, inventory, fixes, diff
                return self._web_view(scan)
            findings = [_dict_to_finding(d) for d in scan.get("findings") or [] if isinstance(d, dict) and "rule_id" in d]
            args = (findings, scan.get("target", ""), scan.get("files_scanned", 0), scan.get("notes") or [])
            web = scan.get("web") if isinstance(scan.get("web"), dict) else None   # a 1.1.0 web scan
            name = f"vulnscan-{scan['id']}"
            # ?lang=ar|en|both picks the report language (default both, as before)
            lang = (urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("lang") or ["both"])[0]
            lang = lang if lang in ("ar", "en", "both") else "both"
            if fmt == "report.md":
                return self._text(render_markdown(*args, lang=lang, web=web), "text/markdown", name + ".md")
            if fmt == "report.json":
                if web is not None:
                    web = {**web, "snapshot": scan.get("web_snapshot") or {}}
                return self._text(render_json(*args, web=web), "application/json", name + ".json")
            if fmt == "report.html":
                return self._text(render_html(*args, lang=lang, web=web), "text/html", name + ".html")
            if fmt == "report.sarif":             # SARIF 2.1.0 (code-scanning platforms); messages are English
                return self._text(render_sarif(*args, lang=lang, web=web), "application/sarif+json", name + ".sarif")
        return self._json({"error": "not found"}, 404)

    def _web_view(self, scan: dict):
        """GET /api/scans/<id>/web[?lang=ar|en]: the web scan panels of the UI (report.web_view); 404 for a scan
        that is not a 1.1.0 web scan."""
        web = scan.get("web") if isinstance(scan.get("web"), dict) else None
        if web is None:
            return self._json({"error": "not found"}, 404)
        findings = [_dict_to_finding(d) for d in _scan_findings(scan)]
        lang = self._lang_param(("ar", "en"), "ar")
        return self._json(_ui_web_view(web_view(findings, web, lang, compare_previous=_compare_asked(web, scan)),
                                       web, scan, lang))

    # ------------------------------------------------- 1.0: exports, compliance, attack surface, triage
    def _lang_param(self, allowed: tuple, default: str) -> str:
        lang = self._query("lang")
        return lang if lang in allowed else default

    def _export(self, scan: dict):
        """GET /api/scans/<id>/export?format=FMT[&lang=en|ar][&min_severity=..][&exposure=..][&aws_account_id=..
        &aws_region=..]: the scan in an export format, as a download named kashif-<scan id>.<ext>."""
        from .exporters import FORMATS, ExportError, export, format_info
        fmt = self._query("format")
        if fmt not in FORMATS:
            return self._json({"error": "unknown format", "formats": list(FORMATS)}, 400)
        lang = self._lang_param(("en", "ar"), "en")
        meta = {**_scan_meta(scan), "lang": lang}
        for key in ("min_severity", "exposure", "aws_account_id", "aws_region", "fail_on", "project", "repo_url", "ref"):
            value = self._query(key)
            if value:
                meta[key] = value[:500]
        findings = self._with_triage(scan, _scan_findings(scan))
        try:
            text = export(findings, fmt, meta)
        except ExportError as e:
            return self._json({"error": str(e)}, 400)
        info = format_info(fmt)
        # the file name comes from the server's own scan id and the format's extension, never from request text
        return self._text(text, info["mime"], f"kashif-{scan['id']}.{info['ext']}")

    def _with_triage(self, scan: dict, findings: list[dict]) -> list[dict]:
        """Copies of the findings annotated with the project's triage decisions (extra.triage), when it has any."""
        try:
            from . import triage
            path = triage_path(self.store, scan)
            if not path.is_file():
                return findings
            copies = [dict(d, extra=dict(d.get("extra") or {})) for d in findings]
            triage.apply(copies, triage.load(path), show="all")
            return copies
        except Exception:  # noqa: BLE001 - a malformed triage file must not break the download
            return findings

    def _frameworks(self) -> list | None:
        from . import compliance
        raw = self._query("framework")
        if not raw or raw == "all":
            return None
        out = []
        for name in raw.split(","):
            fid = compliance.resolve_framework(name)
            if fid is None:
                raise ValueError(name)
            out.append(fid)
        return out

    def _compliance(self, scan: dict):
        """GET /api/scans/<id>/compliance?framework=ID[,ID]&lang=en|ar: the compliance report as JSON
        (schema kashif-compliance/1: per-framework control tables and every finding with its controls)."""
        from . import compliance
        try:
            fids = self._frameworks()
        except ValueError:
            return self._json({"error": "unknown framework", "frameworks": list(compliance.FRAMEWORKS)}, 400)
        lang = self._lang_param(("en", "ar"), "en")
        return self._json(json.loads(compliance.render_json(_scan_findings(scan), _scan_meta(scan), lang, fids)))

    def _audit_html(self, scan: dict):
        """GET /api/scans/<id>/audit.html?framework=..&lang=..: the printable auditor report (no script). Source lines
        are included only for a local path this server scanned; secrets are always masked."""
        from . import compliance
        try:
            fids = self._frameworks()
        except ValueError:
            return self._json({"error": "unknown framework", "frameworks": list(compliance.FRAMEWORKS)}, 400)
        lang = self._lang_param(("en", "ar"), "en")
        root = local_root(scan)
        html_text = compliance.render_html(_scan_findings(scan), _scan_meta(scan), lang, fids,
                                           source_root=str(root) if root is not None and root.is_dir() else None,
                                           mask_secrets=True)
        return self._text(html_text, "text/html", f"kashif-{scan['id']}-audit.html",
                          csp="default-src 'none'; style-src 'unsafe-inline'; img-src data:")

    def _surface_get(self, scan_id: str):
        """GET /api/scans/<id>/surface?lang=en|ar (or /api/projects/<id>/surface: the project's latest scan)."""
        if not _ID.match(scan_id):
            return self._json({"error": "not found"}, 404)
        jobs = Handler.surface_jobs
        cache = self.store.home / "surface" / f"{scan_id}.json"
        with jobs.lock:
            running = scan_id in jobs.running
            error = jobs.errors.get(scan_id)
        if running:
            return self._json({"status": "running", "scan": scan_id}, 202)
        if cache.is_file():
            try:
                doc = json.loads(cache.read_text(encoding="utf-8"))
            except ValueError:
                doc = None
            if isinstance(doc, dict):
                lang = self._lang_param(("en", "ar"), "en")
                return self._json({"status": "done", "scan": scan_id, "engine": doc.get("engine"),
                                   "built_at": doc.get("built_at"), "surface": doc["surface"][lang],
                                   "mermaid": doc["mermaid"][lang], "openapi": doc.get("openapi")})
        if error:
            return self._json({"status": "error", "scan": scan_id, "error": error}, 200)
        scan = self.store.get_scan(scan_id)
        available = bool(scan) and local_root(scan) is not None
        # 200, not 404: "no map built yet" is a normal state of every project page, not a missing resource
        return self._json({"status": "none", "scan": scan_id, "available": available})

    def _surface_start(self, scan_id: str, body: dict):
        """POST /api/scans/<id>/surface {"engine": true}: build (or rebuild) the attack-surface map in the background."""
        scan = self.store.get_scan(scan_id)
        if not scan:
            return self._json({"error": "not found"}, 404)
        if scan.get("status") != "done":
            return self._json({"error": "scan not finished"}, 409)
        if local_root(scan) is None:
            return self._json({"error": "source not available",
                               "detail": "only a local folder or file scanned from this machine has a surface"}, 409)
        started = Handler.surface_jobs.start(self.store, scan, self.store.settings(), engine=body.get("engine", True) is not False)
        return self._json({"status": "running", "scan": scan["id"], "started": started}, 202)

    def _triage_scan(self, scan_id: str, project: str) -> dict | None:
        if scan_id:
            return self.store.get_scan(scan_id) if _ID.match(scan_id) else None
        if project and _ID.match(project):
            proj = self.store.get_project(project)
            if proj and (proj.get("latest") or (proj.get("last_scan") or {}).get("id")):
                return self.store.get_scan(proj.get("latest") or proj["last_scan"]["id"])
        return None

    def _triage_get(self):
        """GET /api/triage?scan=<id> (or ?project=<id>): the project's triage file, its statistics and the effective
        decision of every finding of that scan."""
        from . import triage
        scan = self._triage_scan(self._query("scan"), self._query("project"))
        if not scan:
            return self._json({"error": "not found"}, 404)
        lang = self._lang_param(("en", "ar"), "en")
        path = triage_path(self.store, scan)
        try:
            tri = triage.load(path)
        except triage.TriageError as e:
            return self._json({"error": e.message("en"), "error_ar": e.message("ar")}, 422)
        copies = [dict(d, extra=dict(d.get("extra") or {})) for d in _scan_findings(scan)]
        res = triage.apply(copies, tri, show="all", lang=lang)
        annotations = {d.get("fingerprint"): d["extra"].get("triage") for d in res.findings if d.get("fingerprint")}
        return self._json({"scan": scan["id"], "file": str(path), "in_project": local_root(scan) is not None,
                           "statuses": [{"id": st, "label": triage.status_label(st, lang),
                                         "label_en": triage.status_label(st, "en"),
                                         "label_ar": triage.status_label(st, "ar")} for st in triage.STATUSES],
                           "findings": tri.get("findings") or {}, "annotations": annotations,
                           "counts": res.counts, "stats": triage.stats(tri)})

    def _triage_post(self, action: str, body: dict):
        """POST /api/triage/set|comment|severity: record a decision for one finding of a scan."""
        from . import triage
        scan = self._triage_scan(str(body.get("scan") or ""), str(body.get("project") or ""))
        if not scan:
            return self._json({"error": "not found"}, 404)
        fp = str(body.get("fingerprint") or "")
        finding = next((d for d in _scan_findings(scan) if d.get("fingerprint") == fp), None)
        if finding is None:                       # only findings of this scan can be triaged from the UI
            return self._json({"error": "unknown fingerprint"}, 404)
        author = str(body.get("author") or "").strip() or _default_author()
        path = triage_path(self.store, scan)
        if unsafe_triage_target(scan, path):
            return self._json({"error": f"refusing to write the triage file {path}: it is a symbolic link or leads "
                                        "outside the project. Make .kashif a real folder inside the project and "
                                        "try again.",
                               "error_ar": f"رُفضت كتابة ملف الفرز {path}: فهو رابط رمزي أو يقود إلى خارج "
                                           "المشروع. اجعل ‎.kashif‎ مجلدًا حقيقيًا داخل المشروع ثم أعد المحاولة.",
                               "code": "unsafe_triage_path"}, 409)
        box: dict = {}

        def change(t: dict) -> None:
            if action == "set":
                box["entry"] = triage.set_status(t, fp, str(body.get("status") or ""), author=author,
                                                 justification=str(body.get("justification") or ""),
                                                 expires=body.get("expires") or None,
                                                 ticket=body.get("ticket") if isinstance(body.get("ticket"), str) else None,
                                                 comment=str(body.get("comment") or ""), finding=finding)
            elif action == "comment":
                box["entry"] = triage.add_comment(t, fp, str(body.get("text") or ""), author=author, finding=finding)
            else:
                sev = body.get("severity")
                box["entry"] = triage.override_severity(t, fp, None if sev in (None, "", "none") else str(sev),
                                                        reason=str(body.get("reason") or ""), author=author,
                                                        finding=finding)
        try:
            triage.update(path, change)
        except triage.TriageError as e:
            return self._json({"error": e.message("en"), "error_ar": e.message("ar")}, 400)
        except OSError as e:
            return self._json({"error": f"cannot write the triage file: {e.strerror or type(e).__name__}"}, 500)
        return self._json({"ok": True, "fingerprint": fp, "entry": box.get("entry"), "file": str(path)})

    # ----------------------------------------------------------------- update
    def _update_check(self):
        """GET /api/update[?force=1]: is a newer release out? Respects the "check_updates" setting unless forced."""
        force = (urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("force") or ["0"])[0] == "1"
        if not force and not self.store.settings().get("check_updates", True):
            info = updater.install_info()
            return self._json({"disabled": True, "current": __version__, "install_kind": info["kind"], "command": info["command"]})
        try:
            return self._json(updater.check(force=force, home=self.store.home))
        except updater.UpdateError as e:
            return self._json({**e.to_dict(), "current": __version__}, 502)

    def _update_apply(self):
        """POST /api/update: start installing the latest binary in the background; poll /api/update/status."""
        if updater.install_info()["kind"] != "binary":
            return self._json(updater.UpdateError("not_binary").to_dict(), 400)
        if self.update_job.running():
            return self._json(updater.UpdateError("busy").to_dict(), 409)
        if self.update_job.snapshot()["phase"] in ("done", "restarting"):
            return self._json(updater.UpdateError("restart_pending").to_dict(), 409)
        try:
            st = updater.check(force=False, home=self.store.home)
        except updater.UpdateError as e:
            return self._json(e.to_dict(), 502)
        if not st["newer"]:
            return self._json(updater.UpdateError("up_to_date").to_dict(), 409)
        if not st["can_self_update"]:
            return self._json(updater.UpdateError(st["reason"]).to_dict(), 409)
        if not self.update_job.start(home=self.store.home):
            return self._json(updater.UpdateError("busy").to_dict(), 409)
        return self._json(self.update_job.snapshot(), 202)

    def _update_restart(self):
        """POST /api/update/restart: after a successful update, replace this server with the new binary."""
        if not self.update_job.claim_restart():          # not updated yet, or a restart is already under way
            return self._json(updater.UpdateError("not_ready").to_dict(), 409)
        args = ["ui", "--port", str(self.server.server_address[1]), "--no-browser", "--lang", self.lang]
        job = self.update_job

        def go():
            try:
                updater.restart(args)
            except OSError as e:                           # exec failed: this server keeps running, the UI can retry
                job.restart_failed(str(e))
        threading.Timer(0.5, go).start()                   # answer first, then exec
        return self._json({"ok": True}, 202)

    def _query(self, name: str) -> str:
        return (urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get(name) or [""])[0]

    def _stats(self) -> dict:
        """GET /api/stats[?project=<id>]: the latest completed scan, the trend and the top rules / files, over
        every scan or over one project's scans."""
        scans = [s for s in self.store.list_scans(self._query("project") or None) if s.get("status") == "done"]
        latest = scans[0] if scans else None
        # .get: scan files from older versions may lack a key; the dashboard must still load
        trend = [{"id": s["id"], "target": s.get("target"), "at": s.get("finished_at") or s.get("started_at"),
                  **(s.get("summary") if isinstance(s.get("summary"), dict) else {})} for s in scans[:12]][::-1]
        top_files: dict[str, int] = {}
        top_rules: dict[str, dict] = {}
        if latest:
            full = self.store.get_scan(latest["id"]) or {}
            for f in full.get("findings") or []:
                if not isinstance(f, dict) or f.get("severity") not in SEVERITY_RANK:
                    continue
                top_files[f.get("file", "")] = top_files.get(f.get("file", ""), 0) + 1
                r = top_rules.setdefault(f.get("rule_id"), {"rule_id": f.get("rule_id"), "title": f.get("title", ""),
                                                            "title_ar": f.get("title_ar", ""), "severity": f["severity"],
                                                            "count": 0})
                r["count"] += 1
        return {"latest": latest, "total_scans": len(scans), "trend": trend,
                "top_files": sorted(top_files.items(), key=lambda kv: -kv[1])[:8],
                "top_rules": sorted(top_rules.values(), key=lambda r: (SEVERITY_RANK[r["severity"]], -r["count"]))[:8]}

    def _start_scan(self, body: dict):
        """POST /api/scan {target, kind?, authorized?, web options}: start a scan. The kind comes from the parsed scheme
        of the target (http/https: a web scan); a request that says kind "url" for anything else is refused with
        400 "invalid url" and never falls back to a path scan. A second URL scan of a target that is still being
        scanned is refused with 409."""
        target = body.get("target") if isinstance(body.get("target"), str) else ""
        target = target.strip()
        if not target:
            return self._json({"error": "target required"}, 400)
        kind = url_kind(target)
        if body.get("kind") == "url" and kind != "url":
            return self._json({"error": "invalid url"}, 400)
        settings = self.store.settings()
        if kind == "url":
            target = normalise_url(target)
            authorized = body.get("authorized") is True or authorized_target(target, settings)
            if not authorized:
                return self._json({"error": "authorization required"}, 403)
            running = JOBS.running_target(target)
            if running:
                return self._json({"error": "scan already running", "scan": running}, 409)
        else:
            authorized = False
        scan = self.store.new_scan(target, kind)
        if kind == "url":
            opts = web_scan_options(body, settings)
            scan["web_options"] = opts
            scan["deep"] = opts["profile"] == "deep"          # 1.0.x keys, read by older UIs
            scan["crawl"] = opts["crawl"]
            self.store.save_scan(scan)
        if not JOBS.begin(scan):                             # the same target started meanwhile
            self.store.delete_scan(scan["id"])
            return self._json({"error": "scan already running", "scan": JOBS.running_target(target)}, 409)
        reply = dict(scan)                       # the worker adds keys ("progress") while the reply is serialised
        threading.Thread(target=run_scan, args=(self.store, scan, settings, authorized), daemon=True).start()
        return self._json(reply, 202)

    def _cancel_scan(self, scan_id: str):
        """POST /api/scans/<id>/cancel: stop a running scan between two steps (a web scan sends no further request);
        the scan ends with status "cancelled" and keeps no partial result."""
        if not _ID.match(scan_id):
            return self._json({"error": "not found"}, 404)
        scan = self.store.get_scan(scan_id)
        if not scan:
            return self._json({"error": "not found"}, 404)
        if scan.get("status") != "running" or not JOBS.request_cancel(scan_id):
            return self._json({"error": "scan not running", "status": scan.get("status")}, 409)
        return self._json({"ok": True, "status": "cancelling"}, 202)

    def _upload(self):
        """Accepts one archive (zip/apk/jar/tar…) or any number of loose files.

        A single archive is scanned as an archive; several files are written
        into one temporary folder (keeping relative paths from a folder
        upload) and scanned as a project.
        """
        ctype = self.headers.get("Content-Type", "")
        length = int(self.headers.get("Content-Length") or 0)
        if "multipart/form-data" not in ctype or length <= 0 or length > MAX_UPLOAD:
            return self._json({"error": "bad upload"}, 400)
        files = parse_multipart(self.rfile.read(length), ctype)
        if not files:
            return self._json({"error": "file required"}, 400)
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="vulnscan-upload-"))
        root = tmp / "upload"
        root.mkdir()
        written = []
        base = root.resolve()
        for name, data in files:
            dest = _upload_dest(base, name)
            if dest is None:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            written.append(dest)
        if not written:
            shutil.rmtree(tmp, ignore_errors=True)  # nosec - operates on the user's own scan target / our temp dir by design
            return self._json({"error": "file required"}, 400)
        if len(written) == 1 and written[0].name.lower().endswith(ARCHIVE_EXTS):
            target, label = written[0], written[0].name
        else:
            target, label = root, f"{len(written)} ملف مرفوع"
        scan = self.store.new_scan(str(target), "upload")
        scan["label"] = label
        scan["tmp_root"] = str(tmp)
        self.store.save_scan(scan)
        JOBS.begin(scan)
        reply = dict(scan)
        threading.Thread(target=run_scan, args=(self.store, scan, self.store.settings(), False), daemon=True).start()
        return self._json(reply, 202)

    def _static(self, path: str):
        if path in ("/", ""):
            path = "/index.html"
        file = (UI_DIR / path.lstrip("/")).resolve()
        # is_relative_to, not a string prefix: "/…/ui-old/x" starts with "/…/ui" but is outside the UI directory
        if not file.is_relative_to(UI_DIR.resolve()) or not file.is_file():
            self.send_response(404)
            self.end_headers()
            return
        body = file.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(file.name)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(body)


def serve(port: int = 8765, open_browser: bool = True, home: pathlib.Path | None = None, lang: str = "both") -> None:
    Handler.store = Store(home)
    Handler.lang = lang
    updater.cleanup_stale()                       # the backup left by a previous in-app update (binary only)
    # Right after an in-app update the previous process may still hold the port for a moment.
    tries = 40 if os.environ.pop("VULNSCAN_UPDATE_RESTART", "") else 1
    for attempt in range(tries):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            if attempt == tries - 1:
                raise
            time.sleep(0.25)
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print({"en": f"Kashif UI: {url}   (Ctrl+C to stop)", "ar": f"واجهة كاشِف: {url}   (Ctrl+C للإيقاف)"}.get(
        lang, f"واجهة كاشِف: {url}   (Ctrl+C للإيقاف)\nKashif UI: {url}   (Ctrl+C to stop)"))   # "both": both lines
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
