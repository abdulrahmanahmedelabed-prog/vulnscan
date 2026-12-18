"""Kashif 1.6: offline Pro/Team licenses (vulnscan/license.py, vulnscan/ed25519.py, tools/license/issue.py)."""

import base64
import datetime as dt
import importlib.util
import json
import pathlib

import pytest

from vulnscan import ed25519, license as lic_mod

ROOT = pathlib.Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("kashif_issue", ROOT / "tools" / "license" / "issue.py")
issue = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(issue)

SEED = bytes(range(32))
OTHER = bytes(range(1, 33))
PUB = base64.b64encode(issue.public_key(SEED)).decode()
KEYS = (PUB,)


def make(**over):
    kw = dict(holder="Acme Ltd", plan="pro", period="yearly", seats=1, lic_id="KSF-1", start=dt.date(2026, 1, 31))
    kw.update(over)
    return issue.make_license(SEED, **kw)


def text(d):
    return json.dumps(d, ensure_ascii=False)


# --- Ed25519 -------------------------------------------------------------------------------------------------

RFC = [  # RFC 8032 section 7.1, tests 1-3: (secret seed, public key, message, signature)
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe"
     "24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb430"
     "2aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed2"
     "8dc027beceea1ec40a"),
]


@pytest.mark.parametrize("seed,pub,msg,sig", RFC)
def test_rfc8032_vectors_sign_and_verify(seed, pub, msg, sig):
    seed, pub, msg, sig = (bytes.fromhex(x) for x in (seed, pub, msg, sig))
    assert issue.public_key(seed) == pub
    assert issue.sign(seed, msg) == sig
    assert ed25519.verify(pub, msg, sig)


@pytest.mark.parametrize("seed,pub,msg,sig", RFC)
def test_rfc8032_vectors_reject_changes(seed, pub, msg, sig):
    pub, msg, sig = bytes.fromhex(pub), bytes.fromhex(msg), bytes.fromhex(sig)
    assert not ed25519.verify(pub, msg + b"x", sig)
    assert not ed25519.verify(pub, msg, sig[:63] + bytes([sig[63] ^ 1]))
    assert not ed25519.verify(pub, msg, sig[:5] + bytes([sig[5] ^ 0x10]) + sig[6:])
    assert not ed25519.verify(pub[:31] + bytes([pub[31] ^ 1]), msg, sig)


def test_non_canonical_s_is_rejected():
    _, pub, msg, sig = (bytes.fromhex(x) for x in RFC[1])
    s = int.from_bytes(sig[32:], "little") + ed25519._L          # same point, S + L: must be refused
    assert not ed25519.verify(pub, msg, sig[:32] + s.to_bytes(32, "little"))


def test_wrong_lengths_are_rejected():
    assert not ed25519.verify(b"\0" * 31, b"", b"\0" * 64)
    assert not ed25519.verify(b"\0" * 32, b"", b"\0" * 63)


# --- license files -------------------------------------------------------------------------------------------

def test_valid_license_parses():
    lic = lic_mod.parse(text(make()), KEYS)
    assert (lic.plan, lic.seats, lic.period, lic.holder) == ("pro", 1, "yearly", "Acme Ltd")
    assert lic.issued == dt.date(2026, 1, 31) and lic.expires == dt.date(2027, 1, 31)


def test_monthly_end_of_month():
    assert lic_mod.parse(text(make(period="monthly")), KEYS).expires == dt.date(2026, 2, 28)


def test_arabic_holder_round_trips():
    assert lic_mod.parse(text(make(holder="شركة النور")), KEYS).holder == "شركة النور"


@pytest.mark.parametrize("field,value", [("plan", "team"), ("seats", 10), ("expires", "2099-01-01"),
                                         ("holder", "Someone Else"), ("period", "monthly")])
def test_any_changed_field_breaks_the_signature(field, value):
    d = make()
    d[field] = value
    with pytest.raises(lic_mod.LicenseError, match="signature"):
        lic_mod.parse(text(d), KEYS)


def test_key_order_and_spacing_do_not_matter():
    d = make()
    again = json.dumps(dict(reversed(list(d.items()))), indent=4, ensure_ascii=True)
    assert lic_mod.parse(again, KEYS).id == "KSF-1"


def test_signed_by_another_key_is_refused():
    d = issue.make_license(OTHER, holder="x", plan="pro", period="yearly", seats=1, lic_id="K",
                           start=dt.date(2026, 1, 1))
    with pytest.raises(lic_mod.LicenseError):
        lic_mod.parse(text(d), KEYS)


def test_key_rotation_accepts_any_listed_key():
    d = issue.make_license(OTHER, holder="x", plan="pro", period="yearly", seats=1, lic_id="K",
                           start=dt.date(2026, 1, 1))
    assert lic_mod.parse(text(d), (PUB, base64.b64encode(issue.public_key(OTHER)).decode())).id == "K"


def test_no_trusted_key_means_no_license():
    with pytest.raises(lic_mod.LicenseError, match="no license key"):
        lic_mod.parse(text(make()), ())


@pytest.mark.parametrize("mutate", [
    lambda d: d.pop("signature"),
    lambda d: d.update(signature="!!notbase64"),
    lambda d: d.update(extra="x"),
    lambda d: d.pop("holder"),
])
def test_malformed_files_are_refused(mutate):
    d = make()
    mutate(d)
    with pytest.raises(lic_mod.LicenseError):
        lic_mod.parse(text(d), KEYS)


def test_signed_but_out_of_range_seats_is_refused():
    body = {k: v for k, v in make().items() if k != "signature"}
    body["seats"] = 11
    body["plan"] = "team"
    body["signature"] = base64.b64encode(issue.sign(SEED, lic_mod.canonical(body))).decode()
    with pytest.raises(lic_mod.LicenseError, match="seats"):
        lic_mod.parse(text(body), KEYS)


def test_signed_bool_seats_is_refused():
    body = {k: v for k, v in make().items() if k != "signature"}
    body["seats"] = True
    body["signature"] = base64.b64encode(issue.sign(SEED, lic_mod.canonical(body))).decode()
    with pytest.raises(lic_mod.LicenseError):
        lic_mod.parse(text(body), KEYS)


def test_newer_format_asks_for_update():
    d = make()
    d["kashif_license"] = 2
    with pytest.raises(lic_mod.LicenseError, match="newer Kashif"):
        lic_mod.parse(text(d), KEYS)


def test_not_json_and_not_a_license():
    for t in ("hello", "[]", "{}"):
        with pytest.raises(lic_mod.LicenseError):
            lic_mod.parse(t, KEYS)


# --- expiry and grace ----------------------------------------------------------------------------------------

def test_state_active_grace_expired():
    lic = lic_mod.parse(text(make()), KEYS)                  # expires 2027-01-31
    assert lic.state(dt.date(2027, 1, 31)) == "active"
    assert lic.state(dt.date(2027, 2, 7)) == "grace"
    assert lic.valid(dt.date(2027, 2, 7))
    assert lic.state(dt.date(2027, 2, 8)) == "expired"
    assert not lic.valid(dt.date(2027, 2, 8))


# --- install / current / CLI ---------------------------------------------------------------------------------

@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNSCAN_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("KASHIF_HOME", raising=False)
    monkeypatch.setattr(lic_mod, "PUBLIC_KEYS", KEYS)
    return tmp_path


def test_install_then_current(home):
    f = home / "my.license"
    f.write_text(text(make(start=dt.date.today())), encoding="utf-8")
    assert lic_mod.install(f).plan == "pro"
    assert lic_mod.current().id == "KSF-1"


def test_current_ignores_a_tampered_installed_file(home):
    f = home / "my.license"
    f.write_text(text(make(start=dt.date.today())), encoding="utf-8")
    lic_mod.install(f)
    p = lic_mod.license_path()
    d = json.loads(p.read_text(encoding="utf-8"))
    d["plan"], d["seats"] = "team", 10
    p.write_text(json.dumps(d), encoding="utf-8")
    assert lic_mod.current() is None


def test_current_is_none_when_expired(home):
    f = home / "my.license"
    f.write_text(text(make(start=dt.date(2020, 1, 1))), encoding="utf-8")
    lic_mod.install(f)
    assert lic_mod.current() is None


def test_install_refuses_and_keeps_the_old_one(home):
    good = home / "good.license"
    good.write_text(text(make(start=dt.date.today())), encoding="utf-8")
    lic_mod.install(good)
    bad = home / "bad.license"
    d = make(start=dt.date.today(), lic_id="KSF-2")
    d["holder"] = "Mallory"
    bad.write_text(text(d), encoding="utf-8")
    with pytest.raises(lic_mod.LicenseError):
        lic_mod.install(bad)
    assert lic_mod.current().id == "KSF-1"


def test_large_file_is_refused(home):
    f = home / "big.license"
    f.write_text(" " * (lic_mod.MAX_FILE_BYTES + 1) + text(make()), encoding="utf-8")
    with pytest.raises(lic_mod.LicenseError, match="too large"):
        lic_mod.install(f)


def test_cli_status_install_remove(home, capsys):
    from vulnscan.cli import main
    assert main(["license", "status"]) == 0
    assert "No Kashif license" in capsys.readouterr().out
    f = home / "my.license"
    f.write_text(text(make(start=dt.date.today(), plan="team", seats=5)), encoding="utf-8")
    assert main(["license", "install", str(f)]) == 0
    out = capsys.readouterr().out
    assert "Team license KSF-1 for Acme Ltd (5 user(s), yearly)" in out and "active" in out
    assert main(["--lang", "ar", "license", "status"]) == 0
    assert "ترخيص Team رقم KSF-1" in capsys.readouterr().out
    assert main(["license", "remove"]) == 0
    assert main(["license", "status"]) == 0
    assert "No Kashif license" in capsys.readouterr().out


def test_cli_install_bad_file_exit_2(home, capsys):
    from vulnscan.cli import main
    f = home / "x.license"
    f.write_text("{}", encoding="utf-8")
    assert main(["license", "install", str(f)]) == 2
    assert main(["--lang", "ar", "license", "install", str(f)]) == 2
    assert "ليس ملف ترخيص" in capsys.readouterr().err


def test_cli_status_expired_exit_1(home, capsys):
    from vulnscan.cli import main
    f = home / "old.license"
    f.write_text(text(make(start=dt.date(2020, 1, 1))), encoding="utf-8")
    assert main(["license", "install", str(f)]) == 1
    assert "expired" in capsys.readouterr().out
    assert main(["license", "status"]) == 1


def test_license_module_never_opens_the_network():
    src = (ROOT / "vulnscan" / "license.py").read_text(encoding="utf-8")
    for word in ("urllib", "http.client", "socket", "requests"):
        assert word not in src


def test_shipped_public_keys_are_valid_ed25519_points():
    assert lic_mod.PUBLIC_KEYS, "Kashif ships at least one license key"
    for k in lic_mod.PUBLIC_KEYS:
        raw = base64.b64decode(k, validate=True)
        assert len(raw) == 32 and ed25519._decompress(raw) is not None


def test_shipped_key_rejects_a_license_signed_by_another_key():
    with pytest.raises(lic_mod.LicenseError, match="signature"):
        lic_mod.parse(text(make()))                       # signed with the test seed, not the real key
