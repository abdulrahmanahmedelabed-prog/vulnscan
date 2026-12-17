#!/usr/bin/env python3
"""Issue Kashif Pro/Team license files (the seller's side). Standard library only.

    python tools/license/issue.py keygen                      # new signing key: prints the PUBLIC key, writes
                                                              # the private key to KEYFILE (default kashif-license.key)
    python tools/license/issue.py issue --holder "Acme Ltd" --plan pro --period yearly [--seats 1]
                                        [--id KSF-2026-0001] [--start 2026-12-17] [--key KEYFILE] [-o FILE]

The private key never belongs in this repository. Keep it in a password manager or as a CI secret
(KASHIF_LICENSE_PRIVATE_KEY, base64 of the 32-byte seed); `issue` reads that variable when --key is not given.
The public key goes into vulnscan/license.py PUBLIC_KEYS.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import pathlib
import secrets
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from vulnscan import ed25519 as _e  # noqa: E402  (curve arithmetic shared with the verifier)
from vulnscan.license import MAX_SEATS, PERIODS, PLANS, canonical  # noqa: E402


def _compress(p) -> bytes:
    zinv = pow(p[2], _e._P - 2, _e._P)
    x, y = p[0] * zinv % _e._P, p[1] * zinv % _e._P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _expand(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed: bytes) -> bytes:
    a, _ = _expand(seed)
    return _compress(_e._mul(a, _e._G))


def sign(seed: bytes, message: bytes) -> bytes:
    """Ed25519 signature (RFC 8032 5.1.6) of `message` with the 32-byte private seed."""
    a, prefix = _expand(seed)
    pub = _compress(_e._mul(a, _e._G))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _e._L
    big_r = _compress(_e._mul(r, _e._G))
    k = int.from_bytes(hashlib.sha512(big_r + pub + message).digest(), "little") % _e._L
    s = (r + k * a) % _e._L
    return big_r + int.to_bytes(s, 32, "little")


def _add_months(d: dt.date, months: int) -> dt.date:
    m = d.month - 1 + months
    y, m = d.year + m // 12, m % 12 + 1
    for day in (d.day, 30, 29, 28):
        try:
            return dt.date(y, m, day)
        except ValueError:
            continue
    raise ValueError(d)


def make_license(seed: bytes, *, holder: str, plan: str, period: str, seats: int, lic_id: str,
                 start: dt.date) -> dict:
    if plan not in PLANS or period not in PERIODS or not 1 <= seats <= MAX_SEATS[plan]:
        raise ValueError("plan, period or seats out of range")
    expires = _add_months(start, 1 if period == "monthly" else 12)
    body = {"kashif_license": 1, "id": lic_id, "holder": holder, "plan": plan, "seats": seats,
            "period": period, "issued": start.isoformat(), "expires": expires.isoformat()}
    body["signature"] = base64.b64encode(sign(seed, canonical(body))).decode("ascii")
    return body


def _load_seed(path: str | None) -> bytes:
    raw = pathlib.Path(path).read_text().strip() if path else os.environ.get("KASHIF_LICENSE_PRIVATE_KEY", "")
    seed = base64.b64decode(raw.strip() or "", validate=True)
    if len(seed) != 32:
        sys.exit("✖ no private key: pass --key FILE or set KASHIF_LICENSE_PRIVATE_KEY (base64 of 32 bytes)")
    return seed


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="issue.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    kg = sub.add_parser("keygen")
    kg.add_argument("--out", default="kashif-license.key")
    iss = sub.add_parser("issue")
    iss.add_argument("--holder", required=True)
    iss.add_argument("--plan", choices=PLANS, required=True)
    iss.add_argument("--period", choices=PERIODS, required=True)
    iss.add_argument("--seats", type=int)
    iss.add_argument("--id")
    iss.add_argument("--start", type=dt.date.fromisoformat, default=dt.date.today())
    iss.add_argument("--key")
    iss.add_argument("-o", "--output")
    a = p.parse_args(argv)
    if a.cmd == "keygen":
        out = pathlib.Path(a.out)
        if out.exists():
            sys.exit(f"✖ {out} exists; not overwriting a signing key")
        seed = secrets.token_bytes(32)
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(base64.b64encode(seed).decode() + "\n")
        print(base64.b64encode(public_key(seed)).decode())
        return 0
    seed = _load_seed(a.key)
    seats = a.seats or MAX_SEATS[a.plan]
    lic_id = a.id or f"KSF-{a.start:%Y%m%d}-{secrets.token_hex(3).upper()}"
    lic = make_license(seed, holder=a.holder, plan=a.plan, period=a.period, seats=seats, lic_id=lic_id,
                       start=a.start)
    text = json.dumps(lic, ensure_ascii=False, indent=2) + "\n"
    if a.output:
        pathlib.Path(a.output).write_text(text, encoding="utf-8")
        print(f"✔ {a.output}: {lic['id']} {lic['plan']} {lic['period']} until {lic['expires']}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
