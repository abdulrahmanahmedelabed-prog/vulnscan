"""False positives found by reviewing real public APEX applications by hand (1.7.1). Each safe case has a twin that
must still be reported."""
import pytest

from vulnscan.scanner import scan_path
from vulnscan.taint import analyze_project

PROC = "create or replace procedure r(p_v varchar2) is %s begin %s end;\n/\n"
FN = ("create or replace procedure r is function f(p varchar2, q varchar2 default null) return varchar2 is "
      "l varchar2(99); begin %s end; begin %s end;\n/\n")


def _sql(code):
    return [f.rule_id for f in analyze_project({"a.sql": code})]


@pytest.mark.parametrize("decl,body", [
    ("n number;", "n := :P1_X; execute immediate 'x '||n;"),
    ("n number(10,2);", "n := :P1_X; htp.p('<b>'||n);"),
    ("d date := :P1_X;", "htp.p('<b>'||d);"),
    ("", "htp.p('<b>'||to_char(:P1_X, 'DD-MON-YYYY'));"),
    ("l xmltype;", "l := xmltype.createxml(:P1_X);"),
])
def test_typed_values_carry_no_injected_text(decl, body):
    assert _sql(PROC % (decl, body)) == []


@pytest.mark.parametrize("decl,body", [
    ("n varchar2(9);", "n := :P1_X; htp.p('<b>'||n);"),
    ("n t.a%type;", "n := :P1_X; htp.p('<b>'||n);"),
    ("", "htp.p('<b>'||to_char(:P1_X));"),
    ("", "htp.p('<b>'||to_char(sysdate, :P1_X));"),
    ("n number;", "declare n varchar2(9); begin n := :P1_X; htp.p('<b>'||n); end;"),       # inner scope hides it
    ("n varchar2(9);", "declare n number; begin null; end; n := :P1_X; htp.p('<b>'||n);"),  # and ends with its block
])
def test_text_variables_are_still_reported(decl, body):
    assert _sql(PROC % (decl, body)) == ["DF013"]


@pytest.mark.parametrize("fn", [
    "return apex_escape.html(p);",
    "l := apex_escape.html(p); l := substr(l,1,9)||'<br>'; return replace(l, chr(10), '<br>');",
])
def test_a_function_that_escapes_its_argument(fn):
    assert _sql(FN % (fn, "htp.p(f(:P1_X));")) == []


@pytest.mark.parametrize("fn,use,rule", [
    ("return p;", "htp.p(f(:P1_X));", "DF013"),
    ("return apex_escape.html(p)||p;", "htp.p(f(:P1_X));", "DF013"),
    ("return apex_escape.html(p)||q;", "htp.p(f('a', :P1_Y));", "DF013"),
    ("if q = '1' then return apex_escape.html(p); end if; return p;", "htp.p(f(:P1_X));", "DF013"),
    ("if q = '1' then return p; end if; return apex_escape.html(p);", "htp.p(f(:P1_X));", "DF013"),
    ("return apex_escape.html(p);", "execute immediate 'x '||f(:P1_X);", "DF004"),          # wrong context
])
def test_partial_or_wrong_escaping_is_still_reported(fn, use, rule):
    assert _sql(FN % (fn, use)) == [rule]


PY = ("from flask import request\nimport html\ndef g(p):\n    %s\n@app.route('/')\ndef s():\n"
      "    return '<b>' + g(request.args['x'])\n")


def test_escaping_wrappers_in_other_languages():
    assert analyze_project({"a.py": PY % "return html.escape(p)"}) == []
    assert [f.rule_id for f in analyze_project({"a.py": PY % "return html.escape(p) + p"})] == ["DF013"]


def _scan(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    fs, _ = scan_path(tmp_path, notes=[])
    return {f.rule_id for f in fs if f.severity in ("high", "critical")}


HEXES = "EAA8322B" * 25


def test_static_file_bytes_are_not_tokens(tmp_path):
    assert _scan(tmp_path, "a.sql", f"begin\nwwv_flow_imp.g_varchar2_table(5) := '{HEXES}';\ni(9) := ''{HEXES}'';\nend;\n/\n") == set()


def test_a_meta_token_is_still_reported(tmp_path):
    tok = "EAACEdEose0cBA" + "Zq9XkR3mVt7LpWn2" * 6
    assert "SEC007" in _scan(tmp_path, "a.sql", f"begin\n x := '{tok}';\nend;\n/\n")


def test_uuid_names_and_documented_examples(tmp_path):
    assert _scan(tmp_path, "a.xml", "<physical_model_2BE2275B-103C-65C0-526F-07C50F0ECDB4_Oracle_Database_12cR2>\n") == set()
    assert _scan(tmp_path, "b.sql", 'h varchar2(9); -- headers e.g. {"file_id": "F1", "access_token": "A456789"}\n') == set()


def test_a_password_template_placeholder(tmp_path):
    assert _scan(tmp_path, "p.py", "create(password='${user_password}')\n") == set()
    assert "vql/hardcoded-password-kwarg" in _scan(tmp_path, "p.py", "create(password='Hunter22!x')\n")


def test_apex_26_component_hashes_are_not_secrets(tmp_path):
    h = "TfuKU1efzrQyyT5kq6uujEOmAS3Cx0sVmQZTkLuMIF8"
    assert _scan(tmp_path, "a.sql", f",p_version_scn=>'SH256:{h}'\n") == set()
    assert "SEC011" in _scan(tmp_path, "a.sql", f",p_attribute_01=>'{h}'\n")


@pytest.mark.parametrize("decl,rules", [
    ("p number", []), ("p in number", []), ("p t.id%type", []), ("p in s.t.id%type", []),
    ("p varchar2", ["DF004"]), ("p t.v%type", ["DF004"]), ("p u.id%type", ["DF004"]), ("p t%rowtype", ["DF004"]),
])
def test_parameter_types_from_the_scanned_tables(decl, rules):
    fs = analyze_project({
        "ddl.sql": 'create table "S"."T" (id number(10) not null, v varchar2(99) default \'a,b(\', constraint c check (id > 0));\n',
        "a.sql": f"create or replace procedure q({decl}) is begin execute immediate 'x '||p; end;\n/\n"
                 "create or replace procedure r is begin q(:P1_X); end;\n/\n"})
    assert [f.rule_id for f in fs] == rules


def test_columns_of_an_install_script_and_of_two_schemas():
    from vulnscan import plsql_frontend as pf
    script = "'create table t (',\n'  id number not null,',\n'  v varchar2(9) default ''x'')',\n'/',"
    assert pf.table_columns(script) == [("T", "ID", True), ("T", "V", False)]
    assert pf.inert_columns([script, "create table z.t (id varchar2(9), n date);"]) == {("T", "N")}


def test_file_names_in_install_manifests(tmp_path):
    assert _scan(tmp_path, "a.sql", "--     INSTALL: INSTALL-av_p0600_not_used_auth_schemes_v\n") == set()
