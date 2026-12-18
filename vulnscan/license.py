"""Kashif Pro and Team licenses: a signed file, checked offline.

Kashif itself stays free and open source (AGPL-3.0). A license is for the paid plans (Pro, Team): it is a small JSON file signed by the
Kashif license key with Ed25519. Kashif checks the signature against the public keys below and the dates against the
local clock; it never contacts a server, so a license works offline and nothing about it leaves the machine.

    kashif license status             # the installed license, its plan, holder and expiry
    kashif license install FILE       # check FILE and install it (into ~/.vulnscan/license.json)
    kashif license remove             # remove the installed license

File format (version 1): a JSON object with these fields, plus "signature":
    kashif_license  1
    id              license id, e.g. "KSF-2026-0001"
    holder          the buyer's name or company (shown by `kashif license status`)
    plan            "pro" or "team"
    seats           users the license covers (pro: 1, team: up to 10)
    period          "monthly" or "yearly"
    issued, expires ISO dates (YYYY-MM-DD); the license is valid through `expires`, then GRACE_DAYS more
The signature is Ed25519 over the canonical JSON of every other field (sorted keys, no spaces, UTF-8), base64.
"""

from __future__ import annotations

import argparse
import base64
import datetime as _dt
import json
import os
import pathlib
import sys
from dataclasses import dataclass

from . import ed25519

FORMAT_VERSION = 1
PLANS = ("pro", "team")
PERIODS = ("monthly", "yearly")
MAX_SEATS = {"pro": 1, "team": 10}
GRACE_DAYS = 7
MAX_FILE_BYTES = 16 * 1024

# Trusted license-signing public keys (raw 32-byte Ed25519 keys, base64). More than one allows rotating the key:
# licenses signed by an older key stay valid while its public key is listed.
PUBLIC_KEYS: tuple[str, ...] = (
    "oH57Oyj7aW29itj0qqdil0i92oUFhmPTtK/zPvJ8Tw8=",  # key 1, 2026-12-17; a PUBLIC key, not a secret  # nosec
)

_FIELDS = ("kashif_license", "id", "holder", "plan", "seats", "period", "issued", "expires")


class LicenseError(ValueError):
    """A license file that cannot be used; the message says why (English), `ar` says it in Arabic."""

    def __init__(self, en: str, ar: str):
        super().__init__(en)
        self.ar = ar


@dataclass(frozen=True)
class License:
    id: str
    holder: str
    plan: str
    seats: int
    period: str
    issued: _dt.date
    expires: _dt.date

    def state(self, today: _dt.date | None = None) -> str:
        """'active', 'grace' (expired less than GRACE_DAYS ago: still works) or 'expired'."""
        today = today or _dt.date.today()
        if today <= self.expires:
            return "active"
        if (today - self.expires).days <= GRACE_DAYS:
            return "grace"
        return "expired"

    def valid(self, today: _dt.date | None = None) -> bool:
        return self.state(today) != "expired"


def canonical(fields: dict) -> bytes:
    """The bytes a license signature covers: every field except "signature", as canonical JSON."""
    body = {k: v for k, v in fields.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _date(value, name: str) -> _dt.date:
    if isinstance(value, str) and len(value) == 10:
        try:
            return _dt.date.fromisoformat(value)
        except ValueError:
            pass
    raise LicenseError(f"the license's {name} date is not a YYYY-MM-DD date",
                       f"تاريخ {name} في الترخيص ليس بصيغة YYYY-MM-DD")


def parse(text: str, keys: tuple[str, ...] | None = None) -> License:
    """Check a license file's content and return the License; raise LicenseError if it cannot be used.
    The signature must verify with one of `keys` (default: PUBLIC_KEYS). Expiry is not an error here."""
    try:
        data = json.loads(text)
    except ValueError:
        raise LicenseError("not a Kashif license file (not JSON)", "ليس ملف ترخيص Kashif (ليس JSON)") from None
    if not isinstance(data, dict) or data.get("kashif_license") is None:
        raise LicenseError("not a Kashif license file", "ليس ملف ترخيص Kashif")
    if data.get("kashif_license") != FORMAT_VERSION:
        raise LicenseError("this license file needs a newer Kashif: run `kashif update`",
                           "ملف الترخيص هذا يحتاج إصدارًا أحدث من Kashif: شغّل ‎`kashif update`")
    unknown = set(data) - set(_FIELDS) - {"signature"}
    missing = [f for f in _FIELDS if f not in data]
    if missing or unknown:
        raise LicenseError("the license file is incomplete or has unknown fields",
                           "ملف الترخيص ناقص أو فيه حقول غير معروفة")
    trusted = PUBLIC_KEYS if keys is None else keys
    if not trusted:
        raise LicenseError("this Kashif build has no license key yet: update Kashif",
                           "هذا الإصدار من Kashif لا يحمل مفتاح التراخيص بعد: حدّث Kashif")
    try:
        sig = base64.b64decode(data.get("signature") or "", validate=True)
    except ValueError:
        sig = b""
    msg = canonical(data)
    if not any(ed25519.verify(base64.b64decode(k), msg, sig) for k in trusted):
        raise LicenseError("the license signature is not valid: the file was changed or was not issued by Kashif",
                           "توقيع الترخيص غير صالح: عُدِّل الملف أو لم يصدره Kashif")
    plan, period, seats = data["plan"], data["period"], data["seats"]
    if plan not in PLANS or period not in PERIODS or not isinstance(seats, int) or isinstance(seats, bool) \
            or not 1 <= seats <= MAX_SEATS[plan]:
        raise LicenseError("the license plan, period or seats are not valid",
                           "الخطة أو المدة أو عدد المستخدمين في الترخيص غير صالح")
    if not isinstance(data["id"], str) or not isinstance(data["holder"], str) or not data["id"] or not data["holder"]:
        raise LicenseError("the license id or holder is missing", "رقم الترخيص أو اسم صاحبه مفقود")
    issued, expires = _date(data["issued"], "issued"), _date(data["expires"], "expires")
    if expires < issued:
        raise LicenseError("the license expires before it was issued", "ينتهي الترخيص قبل تاريخ إصداره")
    return License(data["id"], data["holder"], plan, seats, period, issued, expires)


def home(environ=None) -> pathlib.Path:
    env = os.environ if environ is None else environ
    root = env.get("KASHIF_HOME") or env.get("VULNSCAN_HOME")
    return pathlib.Path(root) if root else pathlib.Path.home() / ".vulnscan"


def license_path(environ=None) -> pathlib.Path:
    return home(environ) / "license.json"


def _read(path: pathlib.Path) -> str:
    with open(path, "rb") as fh:
        raw = fh.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise LicenseError("not a Kashif license file (too large)", "ليس ملف ترخيص Kashif (حجمه كبير جدًا)")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise LicenseError("not a Kashif license file (not UTF-8 text)", "ليس ملف ترخيص Kashif (ليس نصًّا)") from None


def current(today: _dt.date | None = None, environ=None) -> License | None:
    """The installed license if it verifies and has not expired (grace included), else None. Never raises."""
    try:
        lic = parse(_read(license_path(environ)))
    except (OSError, LicenseError):
        return None
    return lic if lic.valid(today) else None


def install(src: pathlib.Path, environ=None) -> License:
    """Verify `src` and copy it to the license path (atomically). Raises LicenseError or OSError."""
    text = _read(src)
    lic = parse(text)
    dest = license_path(environ)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, dest)
    return lic


# ---------------------------------------------------------------------------------------------- command line

_T = {
    "en": {
        "none": "No Kashif license installed. Kashif is free; a license is only for the Pro and Team plans.",
        "plan": {"pro": "Pro", "team": "Team"},
        "period": {"monthly": "monthly", "yearly": "yearly"},
        "state": {"active": "active", "grace": "expired, in the {n}-day grace period",
                  "expired": "expired: renew to keep the Pro features"},
        "line": "{plan} license {id} for {holder} ({seats} user(s), {period}), expires {expires}: {state}",
        "installed": "✔ Installed: ",
        "removed": "✔ License removed.",
        "nothing": "No license to remove.",
        "bad": "✖ Cannot use this license: ",
        "unreadable": "✖ Cannot read the license file: ",
        "desc": "Manage your Kashif Pro or Team license (checked offline; nothing is sent anywhere).",
    },
    "ar": {
        "none": "لا يوجد ترخيص Kashif مثبّت. Kashif مجاني؛ الترخيص لخطتي Pro وTeam فقط.",
        "plan": {"pro": "Pro", "team": "Team"},
        "period": {"monthly": "شهري", "yearly": "سنوي"},
        "state": {"active": "ساري", "grace": "منتهٍ، ضمن مهلة {n} أيام", "expired": "منتهٍ: جدّده لتبقى ميزات Pro"},
        "line": "ترخيص {plan} رقم {id} باسم {holder} ({seats} مستخدم، {period})، ينتهي في {expires}: {state}",
        "installed": "✔ ثُبِّت: ",
        "removed": "✔ أُزيل الترخيص.",
        "nothing": "لا يوجد ترخيص لإزالته.",
        "bad": "✖ لا يمكن استخدام هذا الترخيص: ",
        "unreadable": "✖ تعذّرت قراءة ملف الترخيص: ",
        "desc": "إدارة ترخيص Kashif Pro أو Team (يُتحقق منه دون اتصال؛ لا يُرسَل شيء إلى أي مكان).",
    },
}


def describe(lic: License, lang: str = "en", today: _dt.date | None = None) -> str:
    t = _T[lang]
    state = t["state"][lic.state(today)].format(n=GRACE_DAYS)
    return t["line"].format(plan=t["plan"][lic.plan], id=lic.id, holder=lic.holder, seats=lic.seats,
                            period=t["period"][lic.period], expires=lic.expires.isoformat(), state=state)


def _parser(lang: str = "en") -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="kashif license [--lang en|ar]", description=_T[lang]["desc"])
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("status")
    ins = sub.add_parser("install")
    ins.add_argument("file")
    sub.add_parser("remove")
    return p


def _take_lang(argv: list[str]) -> tuple[list[str], str]:
    """Remove every --lang X / --lang=X (Kashif forwards one after the sub-command); "ar" if the last says ar."""
    rest, lang, i = [], "en", 0
    while i < len(argv):
        if argv[i] == "--lang" and i + 1 < len(argv):
            lang, i = argv[i + 1], i + 2
        elif argv[i].startswith("--lang="):
            lang, i = argv[i].split("=", 1)[1], i + 1
        else:
            rest.append(argv[i])
            i += 1
    return rest, "ar" if lang == "ar" else "en"


def main(argv: list[str] | None = None) -> int:
    argv, lang = _take_lang(list(sys.argv[1:] if argv is None else argv))
    args = _parser(lang).parse_args(argv)
    t = _T[lang]
    cmd = args.cmd or "status"
    path = license_path()
    if cmd == "install":
        try:
            lic = install(pathlib.Path(args.file))
        except LicenseError as e:
            print(t["bad"] + (e.ar if lang == "ar" else str(e)), file=sys.stderr)
            return 2
        except OSError as e:
            print(t["unreadable"] + (e.strerror or str(e)), file=sys.stderr)
            return 2
        print(t["installed"] + describe(lic, lang))
        return 0 if lic.valid() else 1
    if cmd == "remove":
        try:
            path.unlink()
        except FileNotFoundError:
            print(t["nothing"])
            return 0
        print(t["removed"])
        return 0
    try:
        lic = parse(_read(path))
    except FileNotFoundError:
        print(t["none"])
        return 0
    except (OSError, LicenseError) as e:
        print(t["bad"] + (e.ar if lang == "ar" and isinstance(e, LicenseError) else str(e)), file=sys.stderr)
        return 2
    print(describe(lic, lang))
    return 0 if lic.valid() else 1
