"""Passwords and codes in PL/SQL made with a fast hash or a predictable generator (1.9.0)."""

import pytest

from vulnscan import scanner


def _ids(tmp_path, line, name="p.pkb"):
    (tmp_path / name).write_text(f"begin\n  {line}\nend;\n/\n", encoding="utf-8")
    return sorted(f.rule_id for f in scanner.scan_path(tmp_path)[0] if f.rule_id in ("CRY012", "CRY013"))


@pytest.mark.parametrize("line", [
    "select standard_hash(p_password, 'MD5') into h from dual;", "select standard_hash(p_password) into h from dual;",
    "select standard_hash(:P1_PASSWORD, 'SHA256') into h from dual;",
    "h := dbms_crypto.hash(utl_raw.cast_to_raw(p_password), dbms_crypto.hash_sh256);",
])
def test_fast_unsalted_password_hash(tmp_path, line):
    assert _ids(tmp_path, line) == ["CRY012"]


@pytest.mark.parametrize("line", [
    "l_verification_code := dbms_random.string('A', 20);", ":P210_PDF_PASS := dbms_random.string('X', 20);",
    "v_seed := DBMS_RANDOM.STRING('x', 32) ||", "l_secret := l_secret || substr(c, dbms_random.value(1, 9), 1);",
    "l_reset_token := sys.dbms_random.string('X', 30);",
])
def test_predictable_secret(tmp_path, line):
    assert _ids(tmp_path, line) == ["CRY013"]


@pytest.mark.parametrize("line", [
    "select standard_hash(l_key, 'SHA256') into h from dual;", "select standard_hash(p_password || l_salt, 'SHA512') into h from dual;",
    "h := dbms_crypto.hash(utl_raw.cast_to_raw(p_password || l_salt), 4);", "-- h := standard_hash(p_password, 'MD5');",
    "-- l_password := dbms_random.string('x', 10);", "l_passport_number := dbms_random.string('x', 10);",
    "l_code := trunc(dbms_random.value(1, 9));", "l_token := x; y := dbms_random.value(1, 9);", "dbms_random.seed(20240101);",
    "l_token := rawtohex(dbms_crypto.randombytes(32));", "x := round(dbms_random.value(1, 4)); -- token",
])
def test_not_reported(tmp_path, line):
    assert _ids(tmp_path, line) == []


def test_inside_an_apex_export(tmp_path):
    text = """begin
wwv_flow_imp.import_begin (p_default_application_id=>1);
end;
/
begin
wwv_flow_imp_page.create_page_process(
 p_id=>wwv_flow_imp.id(9)
,p_process_type=>'NATIVE_PLSQL'
,p_process_sql_clob=>wwv_flow_string.join(wwv_flow_t_varchar2(
' -- l_password := utl_raw.cast_to_raw(DBMS_RANDOM.string(''x'',10)); ',
' select standard_hash(:P1_PASSWORD, ''MD5'') into l_password from dual;',
''))
);
end;
/
"""
    (tmp_path / "f1.sql").write_text(text, encoding="utf-8")
    [f] = [f for f in scanner.scan_path(tmp_path)[0] if f.rule_id in ("CRY012", "CRY013")]
    d = f.to_dict()
    assert (f.rule_id, f.line) == ("CRY012", 11) and d["advice_en"].isascii() and d["title"].isascii()
