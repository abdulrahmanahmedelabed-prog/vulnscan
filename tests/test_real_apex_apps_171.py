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


# --- found on the larger set of public applications -------------------------------------------------------------------
MIME = "create or replace procedure r is begin %s end;\n/\n"


@pytest.mark.parametrize("body,rules", [
    ("owa_util.mime_header('text/csv'); htp.p(:P1_X);", []),
    ("sys.owa_util.mime_header(ccontent_type => 'application/octet-stream'); sys.htp.p(:P1_X);", []),
    ("owa_util.mime_header('text/html'); htp.p(:P1_X);", ["DF013"]),
    ("owa_util.mime_header('image/svg+xml'); htp.p(:P1_X);", ["DF013"]),
    ("owa_util.mime_header(:P1_T); htp.p(:P1_X);", ["DF013"]),                       # the type is not known
    ("htp.p(:P1_X); owa_util.mime_header('text/csv');", ["DF013"]),
    ("if :P1_D = 'Y' then owa_util.mime_header('text/csv'); end if; htp.p(:P1_X);", ["DF013"]),
    ("if :P1_D = 'Y' then owa_util.mime_header('text/csv'); htp.p(:P1_X); end if;", []),
    ("owa_util.mime_header('text/csv', false); htp.p('X: '||:P1_X); owa_util.http_header_close;", ["DF008"]),
])
def test_what_a_file_download_writes_is_not_a_page(body, rules):
    assert _sql(MIME % body) == rules


EXPORTER = "create or replace package body x_pkg is procedure dump(p varchar2) is begin htp.p('i '||p); end; end;\n/\n"


@pytest.mark.parametrize("callers,rules", [
    (["owa_util.mime_header('text/plain'); x_pkg.dump(:P1_X);"], []),
    (["x_pkg.dump(:P1_X);"], ["DF013"]),
    (["owa_util.mime_header('text/html'); x_pkg.dump(:P1_X);"], ["DF013"]),
    (["owa_util.mime_header('text/plain'); x_pkg.dump(:P1_X);", "x_pkg.dump(:P1_X);"], ["DF013"]),   # also from a page
])
def test_a_routine_called_only_to_write_a_file(callers, rules):
    code = EXPORTER + "".join(f"create or replace procedure c{i} is begin {c} end;\n/\n" for i, c in enumerate(callers))
    assert sorted(set(_sql(code))) == rules


B64 = "SLT4frHjBEFJ8XSX87372C8A1Qr9Ax5gsWGYU7QBAK4x7gTnGLOS6xJPOd8w5NsM"


def test_base64_content_in_pieces_is_not_a_secret(tmp_path):
    q = "'"
    assert _scan(tmp_path, "a.sql", f"  f(1, {q}H4sIAAAAAAAAC81Tuw3CMBC94FQMgMQOLAGVGzNCGtc0{q}\n"
                                    f"    || {q}{B64}{q}\n    || {q}{B64[::-1]}{q} );\n") == set()
    assert _scan(tmp_path, "b.sql", f"  l_clob(4) := l_clob(4) || q'!H4sIAAAAAAAAA81ZCTiU699RVlOjhSJo5HsRkqR!';\n"
                                    f"  l_clob(4) := l_clob(4) || q'!{B64}!';\n") == set()
    assert _scan(tmp_path, "c.sql", f"'a{{background:url(''data:image/svg+xml;base64,{B64}'\n"
                                    f"||'{B64}'');width:1px'\n") == set()
    assert "SEC011" in _scan(tmp_path, "d.sql", f"    x || {q}{B64}{q}\n    || {q}{B64[::-1]}{q};\n")       # nothing says so
    assert "SEC011" in _scan(tmp_path, "e.sql", f"  f({q}H4sIAAAAAAAAC81Tuw3CMBC94FQMgMQOLAGVGzNCGtc0{q});\n"
                                                f"  commit;\n  x := {q}{B64}{q};\n")                         # after it ended
    assert "SEC011" in _scan(tmp_path, "g.sql", f"  f({q}H4sIAAAAAAAAC81Tuw3CMBC94FQMgMQOLAGVGzNCGtc0{q}\n"
                                                f"  l_api_token := {q}{B64}{q};\n")                          # a named secret


def test_the_address_of_a_public_picture_is_not_a_secret(tmp_path):
    u = f"https://th.example.net/th/id/x?rik=5&ehk={B64}"
    assert _scan(tmp_path, "a.md", f'<img src="{u}">\n') == set()
    assert "SEC011" in _scan(tmp_path, "b.md", f'<a href="{u}">\n')


@pytest.mark.parametrize("name,text,sev", [
    (".env.example", "API_TOKEN=\n", None), (".env.sample", "", None), (".env.template", "", None),
    (".env", "SKIP_TESTS=true\nPORT=80\n", "low"), (".env", "DB_PASSWORD=x\n", "high"),
    (".env.production", "STRIPE_KEY=x\n", "high"), (".env", "URL=postgres://u:pw@h/db\n", "high"),
    (".env", "DB_PASSWORD=$DB_PASSWORD\nA_KEY=${A_KEY}\n", "low"), (".env", "DB_PASSWORD=$ecret!1\n", "high"),
    (".env", "garbage\n", "high"), ("id_rsa.pub", "ssh-rsa AAAA\n", None),
])
def test_environment_files(tmp_path, name, text, sev):
    (tmp_path / name).write_text(text)
    got = [f.severity for f in scan_path(tmp_path)[0] if f.rule_id.startswith("FILE")]
    assert got == ([sev] if sev else [])


@pytest.mark.parametrize("line,found", [
    ("os.system('cls' if os.name == 'nt' else 'clear')", False), ("os.system('clear')", False),
    ("os.system('cls' if os.name == 'nt' else cmd)", True), ("os.system('rm ' + p)", True), ("os.system(cmd)", True),
    ("os.system(f'ls {p}')", True),
])
def test_a_command_chosen_among_literals(tmp_path, line, found):
    assert ("EXE004" in _scan(tmp_path, "a.py", f"import os\n{line}\n")) is found


def test_a_routine_that_only_clears_a_notice_is_no_authorization_check():
    from vulnscan import plsql_authz as pa
    assert not pa._looks_auth("app.clear_auth_notice") and not pa._looks_auth("delete_user_role")
    assert pa._looks_auth("app.check_auth") and pa._looks_auth("assert_admin_role")


def test_names_of_enclosing_functions_are_collected_once(monkeypatch):
    from vulnscan import flow
    calls = []
    real = flow._bound_names
    monkeypatch.setattr(flow, "_bound_names", lambda fn: calls.append(1) or real(fn))
    inner = "".join(f"function f{i}(a){{ var b = a; el{i}.innerHTML = b; }}\n" for i in range(60))
    analyze_project({"lib.js": "(function(){\n" + inner + "})();\n"})
    assert len(calls) <= 5, len(calls)


@pytest.mark.parametrize("decl,rules", [
    ("c char(1)", []), ("c varchar2(1 char)", []), ("c varchar2(1)", []), ("c varchar2(10)", ["DF013"]), ("c char", ["DF013"]),
    ("c t.f%type", []), ("c t.g%type", ["DF013"]),
])
def test_a_one_character_flag_holds_no_markup(decl, rules):
    fs = analyze_project({"ddl.sql": "create table t (f varchar2(1 char) default 'Y', g varchar2(11));\n",
                          "a.sql": PROC % (decl + ";", "c := :P1_X; htp.p('<b>'||c);")})
    assert [f.rule_id for f in fs] == rules


@pytest.mark.parametrize("line,found", [
    ("-- plain &ITEM. substitution", False), ("-- was &P1_ID. before", True), ("x := '&ITEM.';", True),
    ("x := 'a--b' || '&ITEM.';", True),
])
def test_a_comment_that_explains_the_substitution_syntax(line, found):
    from vulnscan.apex_export import Block, _subst_findings
    assert bool(_subst_findings(Block(kind="plsql", unit="u", code=line, line=1, label="x"), "f.sql")) is found


def test_names_that_are_not_secrets(tmp_path):
    k = "BEzndqPTDk3xW9vR7yQ2mL5tH8sJ4uN6bC1aZ0eF3gK9pX2wV5rY8qM7dT4oS6iU1h"
    assert _scan(tmp_path, "a.py", '"app.xml": "ISO-IEC29500-4_2016/shared-documentPropertiesExtended9x.xsd",\n') == set()
    assert _scan(tmp_path, "a.apx", f"        publicKey: {k}\n") == set()
    assert _scan(tmp_path, "c.apx", "    pushNotificationsCredentials: @App_105_Push_Notifications_Credentials\n") == set()
    assert "SEC011" in _scan(tmp_path, "b.apx", f"        privateKey: {k}\n")


HELPER = ("create or replace package body x_pkg is\n"
          "function enc(p varchar2) return varchar2 is\nbegin htp.p('cannot encode '||p); return p; end enc;\n"
          "procedure dump(p varchar2) is\nbegin htp.p(enc(p)); end dump;\n%s\nend;\n/\n")


@pytest.mark.parametrize("more,caller,rules", [
    ("", "owa_util.mime_header('text/plain'); x_pkg.dump(:P1_X);", []),
    ("procedure show(p varchar2) is\nbegin htp.p(htf.escape_sc(enc(p))); end show;",                 # also for a page
     "owa_util.mime_header('text/plain'); x_pkg.dump(:P1_X); x_pkg.show(:P1_X);", ["DF013"]),
    ("", "owa_util.mime_header('text/plain'); x_pkg.dump(:P1_X); end;\n/\n"
         "create or replace procedure d is begin htp.p(htf.escape_sc(x_pkg.enc(:P1_X)));", ["DF013"]),
])
def test_a_helper_that_only_the_file_writer_calls(more, caller, rules):
    if "show" in more:                                # `show` is called outside the download
        caller = caller.replace(" x_pkg.show(:P1_X);", " end;\n/\ncreate or replace procedure e is begin x_pkg.show(:P1_X);")
    assert sorted(set(_sql(HELPER % more + f"create or replace procedure c is begin {caller} end;\n/\n"))) == rules


def test_the_path_starts_at_the_dangerous_value_not_at_an_escaped_one():
    fs = analyze_project({
        "t.sql": "create table caj (id number, st varchar2(20), nom varchar2(20));\ncreate or replace procedure w is begin\n"
                 "insert into caj(id, st, nom) values (1, :P1_X, :P1_Y); end;\n/\n",
        "a.sql": "create or replace procedure r is\nv char(1);\nn varchar2(20);\nw varchar2(99);\nbegin\n"
                 "select c.st, c.nom into v, n from caj c;\nw := v || 'x';\nw := w || n;\nhtp.p(w);\nend;\n/\n"})
    assert [f.rule_id for f in fs] == ["DF024"]
    assert "CAJ.NOM" in (fs[0].extra.get("path") or fs[0].extra.get("trace"))[0]["text"]


def test_minified_copies_in_an_export_are_not_analysed_twice():
    from vulnscan.taint import _is_bundle
    line = "eval(location.hash);"
    assert _is_bundle("f.sql!p/a.min.js", line, {"f.sql!p/a.js": "", "f.sql!p/a.min.js": line})
    assert not _is_bundle("f.sql!p/a.min.js", line, {"f.sql!p/a.min.js": line})
    assert not _is_bundle("f.sql!p/a.js", line, {"f.sql!p/a.js": line})
    assert _is_bundle("f.sql!p/lib.js", line * 20_000, {})


@pytest.mark.parametrize("text,found", [
    ("registry=https://registry.npmjs.org/\nsave-exact=true\n", False), ("//r.io/:_authToken=${NPM_TOKEN}\n", False),
    ("//r.io/:_authToken=npm_x1\n", True), ("_auth = dTpw\n", True), ("registry=https://u:pw@r.io/\n", True),
    ("# _auth=x\n", False),
])
def test_npmrc_with_and_without_a_login(tmp_path, text, found):
    assert ("FILE004" in _scan(tmp_path, ".npmrc", text)) is found
