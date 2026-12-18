"""1.7.0: the Kashif Pro loader, `-f pdf` / `--audit-report x.pdf` without Pro, and the free verify-report."""
import base64
import hashlib
import sys
import types

import pytest

from vulnscan import cli, compliance, ed25519, pro, signed_report
from vulnscan import license as L

SEED = bytes(range(32))


def _sign(msg: bytes) -> tuple[bytes, bytes]:
    """Test-only Ed25519 signer built on the verifier's internals (RFC 8032)."""
    h = hashlib.sha512(SEED).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    enc = ed25519._encode if hasattr(ed25519, "_encode") else None
    pub = _enc(ed25519._mul(a, ed25519._G))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % ed25519._L
    big_r = _enc(ed25519._mul(r, ed25519._G))
    k = int.from_bytes(hashlib.sha512(big_r + pub + msg).digest(), "little") % ed25519._L
    return pub, big_r + ((r + k * a) % ed25519._L).to_bytes(32, "little")


def _enc(p):
    P = ed25519._P
    zi = pow(p[2], P - 2, P)
    x, y = p[0] * zi % P, p[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def signed(body: bytes) -> bytes:
    pub, sig = _sign(signed_report.DOMAIN + body)
    return body + signed_report.signature_line(pub, sig)


PDF = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"


def test_signer_matches_the_verifier():
    pub, sig = _sign(b"abc")
    assert ed25519.verify(pub, b"abc", sig)


def test_verify_valid_tampered_unsigned():
    data = signed(PDF)
    r = signed_report.verify(data)
    assert r.valid and len(r.fingerprint) == 24
    assert signed_report.verify(data.replace(b"obj", b"obJ", 1)).status == "invalid"
    assert signed_report.verify(PDF).status == "unsigned"
    assert signed_report.verify(data[:-10] + b"\n").status == "unsigned"       # a truncated signature line
    assert signed_report.verify(data + b"extra").status == "unsigned"            # the line must be the last one


def test_verify_report_cli(tmp_path, capsys):
    f = tmp_path / "r.pdf"
    f.write_bytes(signed(PDF))
    fp = signed_report.verify(f.read_bytes()).fingerprint
    assert signed_report.main([str(f)]) == 0
    assert signed_report.main([str(f), "--expect", fp.lower().replace("-", "")]) == 0
    assert signed_report.main([str(f), "--expect", "0000-0000"]) == 1
    f.write_bytes(signed(PDF).replace(b"endobj", b"endobJ"))
    assert signed_report.main([str(f), "--lang", "ar"]) == 2
    assert "التوقيع غير صحيح" in capsys.readouterr().err
    assert signed_report.main([str(tmp_path / "missing.pdf")]) == 2


def test_verify_report_is_a_subcommand(tmp_path):
    f = tmp_path / "r.pdf"
    f.write_bytes(signed(PDF))
    assert cli.main(["verify-report", str(f)]) == 0


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KASHIF_HOME", str(tmp_path))
    monkeypatch.delenv("VULNSCAN_HOME", raising=False)
    return tmp_path


def test_no_license(home):
    with pytest.raises(pro.ProUnavailable) as e:
        pro.load()
    assert e.value.reason == "no-license" and "kashif license install" in e.value.en and e.value.ar


def _install_license(home, monkeypatch, days=30):
    import datetime as dt
    import json
    today = dt.date.today()
    fields = {"kashif_license": 1, "id": "KSF-20261218-TEST01", "holder": "Test", "plan": "pro", "seats": 1,
              "period": "yearly", "issued": (today - dt.timedelta(days=400)).isoformat(),
              "expires": (today + dt.timedelta(days=days)).isoformat()}
    pub, sig = _sign(L.canonical(fields))
    fields["signature"] = base64.b64encode(sig).decode()
    monkeypatch.setattr(L, "PUBLIC_KEYS", (base64.b64encode(pub).decode(),))
    (home / "license.json").write_text(json.dumps(fields), encoding="utf-8")


def test_valid_license_without_package(home, monkeypatch):
    _install_license(home, monkeypatch)
    monkeypatch.setitem(sys.modules, "kashif_pro", None)          # import fails
    with pytest.raises(pro.ProUnavailable) as e:
        pro.load()
    assert e.value.reason == "not-installed"


def test_expired_license(home, monkeypatch):
    _install_license(home, monkeypatch, days=-30)
    with pytest.raises(pro.ProUnavailable) as e:
        pro.load()
    assert e.value.reason == "expired"


def test_incompatible_package(home, monkeypatch):
    _install_license(home, monkeypatch)
    monkeypatch.setitem(sys.modules, "kashif_pro", types.SimpleNamespace(API_VERSION=99, __version__="9.0"))
    with pytest.raises(pro.ProUnavailable) as e:
        pro.load()
    assert e.value.reason == "incompatible"


def test_compatible_package_gets_the_report_document(home, monkeypatch):
    _install_license(home, monkeypatch)
    seen = {}

    def render_pdf(doc, license):
        seen["doc"], seen["license"] = doc, license
        return b"%PDF-fake"
    monkeypatch.setitem(sys.modules, "kashif_pro", types.SimpleNamespace(API_VERSION=1, render_pdf=render_pdf))
    findings = [{"rule_id": "SEC004", "severity": "critical", "cwe": "CWE-798", "title": "secret", "file": "a.py",
                 "line": 1, "snippet": 'KEY = "sk_live_abcdefghijklmnop"'}]
    assert compliance.render_pdf(findings, {"target": "x"}, "ar") == b"%PDF-fake"
    doc = seen["doc"]
    assert doc["lang"] == "ar" and doc["strings"]["report_title"] and seen["license"].holder == "Test"
    assert "sk_live" not in str(doc["findings"])                  # secrets masked before Kashif Pro sees them


def test_compliance_pdf_without_pro_exits_2(home, tmp_path, capsys):
    report = tmp_path / "r.json"
    report.write_text('{"findings": []}', encoding="utf-8")
    assert compliance.main([str(report), "-o", str(tmp_path / "x.pdf")]) == 2
    assert "Kashif Pro" in capsys.readouterr().err and not (tmp_path / "x.pdf").exists()
    assert compliance.main([str(report), "-f", "pdf"]) == 2                  # a PDF needs -o


def test_scan_audit_report_pdf_refused_before_the_scan(home, tmp_path, capsys):
    (tmp_path / "a.py").write_text("x = 1\n")
    assert cli.main([str(tmp_path), "--no-deps", "--no-external", "--audit-report", str(tmp_path / "r.pdf")]) == 2
    assert not (tmp_path / "r.pdf").exists()


def test_html_audit_report_still_free(home, tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    cli.main([str(tmp_path), "--no-deps", "--no-external", "--audit-report", str(tmp_path / "r.html")])
    assert (tmp_path / "r.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_formula_license_follows_the_version():
    import importlib.util, pathlib
    spec = importlib.util.spec_from_file_location("uf", pathlib.Path(__file__).resolve().parents[1] / "packaging" / "update_formula.py")
    uf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(uf)
    sums = "".join(f"{'a' * 64}  {n}\n" for n, _ in uf.ASSETS.values())
    assert 'license "MIT"' in uf.render("v1.6.0", sums)
    assert 'license "AGPL-3.0-only"' in uf.render("v1.7.0", sums)


def test_broken_license_file(home):
    (home / "license.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(pro.ProUnavailable) as e:
        pro.load()
    assert e.value.reason == "bad-license"
