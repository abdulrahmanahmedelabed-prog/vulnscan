"""Signed reports: checking that a Kashif Pro report was not changed after it was made.

Kashif Pro signs each PDF report with an Ed25519 key kept on the machine that made it. The signature is the
last line of the file, after the PDF's own ``%%EOF`` (PDF readers ignore it)::

    %KASHIF-SIGNATURE 1 <public key, base64> <signature, base64>

The signature covers ``DOMAIN`` followed by every byte before that line. The report prints the key's
fingerprint on its cover, so a reader can check both that the file is intact and which key signed it.
Verification is free and part of Kashif (``kashif verify-report FILE``): an auditor does not need a license.
Nothing here touches the network.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import pathlib
import re
import sys

from . import ed25519

DOMAIN = b"kashif-signed-report/1\n"
MARK = b"%KASHIF-SIGNATURE 1 "
MAX_BYTES = 256 * 1024 * 1024
_LINE = re.compile(rb"%KASHIF-SIGNATURE 1 ([A-Za-z0-9+/=]{40,48}) ([A-Za-z0-9+/=]{84,92})\r?\n?\Z")


def fingerprint(public_key: bytes) -> str:
    """A short, readable name for a signing key: 20 hex digits of its SHA-256 in groups of four."""
    digest = hashlib.sha256(public_key).hexdigest()[:20].upper()
    return "-".join(digest[i:i + 4] for i in range(0, 20, 4))


def signature_line(public_key: bytes, signature: bytes) -> bytes:
    return MARK + base64.b64encode(public_key) + b" " + base64.b64encode(signature) + b"\n"


def split(data: bytes) -> tuple[bytes, bytes, bytes] | None:
    """``(signed bytes, public key, signature)`` of a signed report, or None when the file carries no
    well-formed signature line."""
    start = data.rfind(MARK)
    if start <= 0:
        return None
    m = _LINE.match(data, start)
    if not m:
        return None
    try:
        key = base64.b64decode(m.group(1), validate=True)
        sig = base64.b64decode(m.group(2), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(key) != 32 or len(sig) != 64:
        return None
    return data[:start], key, sig


class Result:
    def __init__(self, status: str, key: bytes | None = None):
        self.status = status            # valid | invalid | unsigned
        self.key = key
        self.fingerprint = fingerprint(key) if key else ""

    @property
    def valid(self) -> bool:
        return self.status == "valid"


def verify(data: bytes) -> Result:
    parts = split(data)
    if parts is None:
        return Result("unsigned")
    body, key, sig = parts
    return Result("valid" if ed25519.verify(key, DOMAIN + body, sig) else "invalid", key)


def _norm_fp(text: str) -> str:
    return re.sub(r"[^0-9A-F]", "", text.upper())


_T = {
    "en": {
        "desc": "Check the signature of a Kashif Pro report (free; no license needed).",
        "file": "the signed report (PDF)", "expect": "fail unless the report was signed by the key with this "
        "fingerprint (as printed on the report or given by its author)",
        "valid": "✔ {f}: signature valid. The file has not changed since it was signed.\n  Signing key: {fp}",
        "invalid": "✖ {f}: signature INVALID. The file was changed after it was signed, or the signature is forged.",
        "unsigned": "✖ {f}: no Kashif signature found in this file.",
        "other_key": "✖ {f}: the signature is valid, but it was made by key {fp}, not {want}.",
        "read": "✖ {f}: cannot read the file: {e}", "big": "✖ {f}: the file is larger than 256 MB",
    },
    "ar": {
        "desc": "التحقق من توقيع تقرير Kashif Pro (مجاني، لا يحتاج ترخيصًا).",
        "file": "التقرير الموقّع (PDF)", "expect": "يفشل التحقق ما لم يكن التقرير موقّعًا بالمفتاح صاحب هذه البصمة "
        "(كما تظهر على التقرير أو كما يعطيها صاحبه)",
        "valid": "✔ {f}: التوقيع صحيح. لم يتغيّر الملف منذ توقيعه.\n  مفتاح التوقيع: {fp}",
        "invalid": "✖ {f}: التوقيع غير صحيح. عُدّل الملف بعد توقيعه أو التوقيع مزوَّر.",
        "unsigned": "✖ {f}: لا يوجد توقيع Kashif في هذا الملف.",
        "other_key": "✖ {f}: التوقيع صحيح، لكنه صادر عن المفتاح {fp} لا عن {want}.",
        "read": "✖ {f}: تعذّرت قراءة الملف: {e}", "big": "✖ {f}: حجم الملف أكبر من 256 ميغابايت",
    },
}


def main(argv: list[str] | None = None) -> int:
    """``kashif verify-report FILE [--expect FINGERPRINT]``: 0 valid, 1 valid but signed by another key,
    2 invalid, unsigned or unreadable."""
    argv = list(sys.argv[1:] if argv is None else argv)
    lang = "en"
    for i, a in enumerate(argv):
        if a == "--lang" and i + 1 < len(argv):
            lang = "ar" if argv[i + 1] == "ar" else "en"
        elif a.startswith("--lang="):
            lang = "ar" if a == "--lang=ar" else "en"
    T = _T[lang]
    ap = argparse.ArgumentParser(prog="kashif verify-report", description=T["desc"])
    ap.add_argument("file", help=T["file"])
    ap.add_argument("--expect", metavar="FINGERPRINT", help=T["expect"])
    ap.add_argument("--lang", choices=("en", "ar", "both"), default="en", help=argparse.SUPPRESS)
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)
    path = pathlib.Path(args.file)
    try:
        if path.stat().st_size > MAX_BYTES:
            print(T["big"].format(f=args.file), file=sys.stderr)
            return 2
        data = path.read_bytes()
    except OSError as e:
        print(T["read"].format(f=args.file, e=e.strerror or e), file=sys.stderr)
        return 2
    r = verify(data)
    if not r.valid:
        print(T[r.status].format(f=args.file), file=sys.stderr)
        return 2
    if args.expect and _norm_fp(args.expect) != _norm_fp(r.fingerprint):
        print(T["other_key"].format(f=args.file, fp=r.fingerprint, want=args.expect), file=sys.stderr)
        return 1
    print(T["valid"].format(f=args.file, fp=r.fingerprint))
    return 0


if __name__ == "__main__":
    sys.exit(main())
