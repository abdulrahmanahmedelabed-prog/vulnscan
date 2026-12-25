"""APEXlang (.apx, APEX 26.1+) and what comparing it with the .sql form of the same applications showed (1.8.0).
Each safe case has a twin that must still be reported."""
import pytest

from vulnscan.scanner import scan_path

APP = """app SHOP (
    name: Shop
    availability {
        status: available
    }
    authentication {
        scheme: @accounts
    }
    security {
        %s
    }
)
"""
AUTH = """authentication accounts (
    name: Accounts
    type: oracleApexAccounts
    sessionSharing {
        type: custom
        cookieName: SHOP
        secure: %s
    }
)
"""
PAGE = """page 5 (
    name: Orders
    security {
        pageAccessProtection: %s
        %s
    }

    region orders (
        name: Orders
        type: %s
        source {
            %s
        }
    )

    pageItem P5_ID (
        type: hidden
        layout {
            region: @orders
        }
        %s
    )

    process save (
        name: Save
        type: executeCode
        source {
            plsqlCode:
                ```plsql
                begin
                  %s
                end;
                ```
        }
    )
)
"""
HTML = "plsqlFunctionBody:\n                ```plsql\n                return '<b>' || %s;\n                ```"


def _page(prot="argumentsMustHaveChecksum", sec="authorizationScheme: @admins", rtype="staticContent",
          source="htmlCode: Hello", item="", code="null;"):
    return PAGE % (prot, sec, rtype, source, item, code)


def _scan(tmp_path, page, app=APP % "authorizationScheme: @admins", auth=AUTH % "true"):
    (tmp_path / "pages").mkdir(parents=True)
    (tmp_path / "shared-components").mkdir()
    (tmp_path / "deployments").mkdir()
    (tmp_path / "application.apx").write_text(app, encoding="utf-8")
    (tmp_path / "shared-components" / "authentications.apx").write_text(auth, encoding="utf-8")
    (tmp_path / "deployments" / "default.json").write_text('{"app": {"id": 100}}', encoding="utf-8")
    (tmp_path / "pages" / "p00005-orders.apx").write_text(page, encoding="utf-8")
    found = scan_path(tmp_path, notes=[])[0]
    return {(f.rule_id, f.file.rsplit("/", 1)[-1], f.line) for f in found if f.file.endswith(".apx")}


def _rules(*a, **k):
    return {r for r, _f, _l in _scan(*a, **k)}


@pytest.mark.parametrize("code,rules", [
    ("delete from t where id = :P5_ID;", set()),
    ("execute immediate 'delete from t where id = ' || :P5_ID;", {"DF004"}),
    ("delete from t where id = &P5_ID.;", {"APX001"}),
])
def test_code_of_a_process(tmp_path, code, rules):
    assert _rules(tmp_path, _page(code=code)) == rules


def test_the_reported_line_is_the_line_of_the_file(tmp_path):
    page = _page(code="execute immediate 'delete from t where id = ' || :P5_ID;")
    line = next(i for i, ln in enumerate(page.split("\n"), 1) if "execute immediate" in ln)
    assert _scan(tmp_path, page) == {("DF004", "p00005-orders.apx", line)}


@pytest.mark.parametrize("value,rules", [("apex_escape.html(:P5_ID)", set()), (":P5_ID", {"DF013"})])
def test_dynamic_content(tmp_path, value, rules):
    assert _rules(tmp_path, _page(rtype="dynamicContent", source=HTML % value)) == rules


@pytest.mark.parametrize("prot,rules", [("argumentsMustHaveChecksum", set()), ("noUrlAccess", set()),
                                        ("noArgumentsSupported", set()), ("unrestricted", {"APX018"})])
def test_page_access_protection(tmp_path, prot, rules):
    assert _rules(tmp_path, _page(prot=prot)) == rules


def test_the_cookie_of_the_scheme_in_use(tmp_path):
    assert _rules(tmp_path / "a", _page(), auth=AUTH % "false") == {"APX013"}
    other = AUTH % "true" + (AUTH % "false").replace("authentication accounts", "authentication old")
    assert _rules(tmp_path / "b", _page(), auth=other) == set()


def test_public_page_that_writes(tmp_path):
    code = "delete from t where id = :P5_ID;"
    assert _rules(tmp_path / "a", _page(sec="authentication: public", code=code)) == {"APX016"}
    assert _rules(tmp_path / "b", _page(code=code)) == set()


def test_a_damaged_file_is_not_an_error(tmp_path):
    assert _rules(tmp_path, "page 5 (\n    name: Orders\n    region a (\n        source {\n   ```plsql\n begin") == set()


# ------------------------------------------------------------ the same gaps in the .sql form
def _sql(tmp_path, *calls):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "f100.sql").write_text("begin\n" + "\n".join(calls) + "\nend;\n/\n", encoding="utf-8")
    return sorted({f.rule_id for f in scan_path(tmp_path, notes=[])[0]
                   if f.file.endswith(".sql")})


FLOW = ("wwv_flow_imp.import_begin(\n p_default_application_id=>100\n);\n%s.create_flow(\n p_id=>100\n,p_name=>'Shop'\n,p_flow_status=>'%s'\n,p_security_scheme=>'1'\n"
        ",p_authentication_id=>wwv_flow_imp.id(7)\n%s);")


@pytest.mark.parametrize("package", ["wwv_imp_workspace", "wwv_flow_imp", "wwv_flow_api"])
def test_application_settings_in_every_package(tmp_path, package):
    assert "APX009" in _sql(tmp_path / "a", FLOW % (package, "AVAILABLE_W_EDIT_LINK", ""))
    assert _sql(tmp_path / "b", FLOW % (package, "AVAILABLE", "")) == []


ITEM = "wwv_flow_imp_page.create_page_item(\n p_id=>wwv_flow_imp.id(3)\n,p_name=>'P5_ID'\n,p_display_as=>'NATIVE_HIDDEN'\n%s);"
SQLPAGE = "wwv_flow_imp_page.create_page(\n p_id=>5\n,p_name=>'Orders'\n%s);"
ATTRS = ",p_attributes=>wwv_flow_t_plugin_attributes(wwv_flow_t_varchar2(\n  %s)).to_clob\n"


@pytest.mark.parametrize("prot,item,rules", [
    (",p_protection_level=>'C'\n", "", []),
    (",p_protection_level=>'U'\n", "", []),                                  # U: the page takes no arguments
    (",p_protection_level=>'D'\n", "", []),
    ("", "", ["APX018"]),                                                    # unrestricted is not written in the export
    ("", ",p_protection_level=>'S'\n", []),                                  # its only item has a checksum of its own
])
def test_page_protection_codes(tmp_path, prot, item, rules):
    assert _sql(tmp_path, SQLPAGE % prot, ITEM % item) == rules


def test_named_attributes(tmp_path):
    page = SQLPAGE % ",p_protection_level=>'C'\n"
    assert _sql(tmp_path / "a", page, ITEM % (ATTRS % "'value_protected', 'N'")) == ["APX019"]
    assert _sql(tmp_path / "b", page, ITEM % (ATTRS % "'value_protected', 'Y'")) == []
    action = ("wwv_flow_imp_page.create_page_da_action(\n p_id=>wwv_flow_imp.id(4)\n,p_event_id=>wwv_flow_imp.id(5)\n"
              ",p_action=>'NATIVE_EXECUTE_PLSQL_CODE'\n" + ATTRS + ");")
    assert _sql(tmp_path / "c", page, action % "'plsql_code', 'execute immediate ''x'' || :P5_ID;',\n  'language', 'PLSQL'") == ["DF004"]
    assert _sql(tmp_path / "d", page, action % "'plsql_code', 'execute immediate ''x'' using :P5_ID;',\n  'language', 'PLSQL'") == []


def test_links_in_named_attributes_are_not_code(tmp_path):
    region = ("wwv_flow_imp_page.create_page_plug(\n p_id=>wwv_flow_imp.id(2)\n,p_plug_name=>'Chart'\n,p_query_type=>'SQL'\n"
              ",p_plug_source=>'select 1 value from dual'\n,p_plug_source_type=>'%s'\n" + ATTRS + ");")
    page = SQLPAGE % ",p_protection_level=>'C'\n"
    assert _sql(tmp_path / "a", page, region % ("PLUGIN_BAR", "'attribute_03', 'f?p=&APP_ID.:4:&SESSION.::::P4_ID:&NAME.'")) == []
    assert _sql(tmp_path / "b", page, region % ("NATIVE_JSTREE", "'tree_link', 'javascript:pick(&NAME.);'")) == ["APX002"]


@pytest.mark.parametrize("rtype,source,rules", [
    ("", "Welcome", []),
    ("", "Welcome &P5_NAME.", ["APX004"]),
    (",p_plug_source_type=>'PLUGIN_CARDS'\n", "select a from t", ["APX004"]),
    (",p_plug_source_type=>'NATIVE_IR'\n", "select a from t", []),
])
def test_escaping_off_where_it_cannot_matter(tmp_path, rtype, source, rules):
    region = (f"wwv_flow_imp_page.create_page_plug(\n p_id=>wwv_flow_imp.id(2)\n,p_plug_name=>'R'\n"
              f",p_escape_on_http_output=>'N'\n,p_plug_source=>'{source}'\n{rtype});")
    assert _sql(tmp_path, SQLPAGE % ",p_protection_level=>'C'\n", region) == rules


# ------------------------------------------------------------ false positives of the reviewed applications
def _db(tmp_path, code):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "a.sql").write_text(code, encoding="utf-8")
    return sorted({f.rule_id for f in scan_path(tmp_path, notes=[])[0]})


REQ = "create or replace procedure p(x varchar2) is\n  u varchar2(999); r clob;\nbegin\n  u := %s;\n" \
      "  r := apex_web_service.make_rest_request(p_url => u, p_http_method => 'GET');\nend;\n/\n"


@pytest.mark.parametrize("url,rules", [
    ("'https://api.example.com/v1/' || :P1_X", []),
    ("settings.base_url || '/jobs/' || :P1_X", []),
    ("'https://' || :P1_X || '/v1'", ["DF010"]),
    ("'https://api.example.com' || :P1_X", ["DF010"]),                       # `.evil.com`: still chooses the server
    (":P1_X || '/v1'", ["DF010"]),
])
def test_a_value_after_the_host_does_not_choose_the_server(tmp_path, url, rules):
    assert _db(tmp_path, REQ % url) == rules


def test_sqlplus_variables_belong_to_whoever_runs_the_script(tmp_path):
    body = "begin\n  execute immediate 'create user u identified by ' || :PWD;\nend;\n/\n"
    assert _db(tmp_path / "a", "variable PWD varchar2(99)\n" + body) == []
    assert _db(tmp_path / "b", body) == ["DF004"]


def test_application_substitution_strings_are_constants(tmp_path):
    proc = ("wwv_flow_imp_page.create_page_process(\n p_id=>wwv_flow_imp.id(6)\n,p_process_type=>'NATIVE_PLSQL'\n,p_process_name=>'x'\n"
            ",p_process_sql_clob=>'execute immediate ''begin '' || :G_CALL;'\n);")
    page = SQLPAGE % ",p_protection_level=>'C'\n"
    const = ",p_substitution_string_01=>'%s'\n,p_substitution_value_01=>'pkg.run'\n"
    assert _sql(tmp_path / "a", FLOW % ("wwv_imp_workspace", "AVAILABLE", const % "G_CALL"), page, proc) == []
    assert "DF004" in _sql(tmp_path / "b", FLOW % ("wwv_imp_workspace", "AVAILABLE", const % "G_OTHER"), page, proc)


def test_arguments_added_to_a_fixed_program(tmp_path):
    code = "import subprocess, sys\ndef run(a):\n    subprocess.run(%s + a)\nrun(sys.argv[1:])\n"
    out = {}
    for name, head in (("a", '["soffice"]'), ("b", '["sh", "-c"]')):
        (tmp_path / name).mkdir()
        (tmp_path / name / "m.py").write_text(code % head, encoding="utf-8")
        out[name] = [f.rule_id for f in scan_path(tmp_path / name, notes=[])[0]
                     if f.rule_id.startswith("DF")]
    assert out == {"a": ["DF009"], "b": ["DF003"]}


@pytest.mark.parametrize("args,rules", [
    ("apex_escape.html(:P1_A), apex_escape.html(:P1_B)", []),
    ("apex_escape.html(:P1_A), :P1_B", ["DF013"]),
    (":P1_A, apex_escape.html(:P1_B)", ["DF013"]),
])
def test_an_escaped_argument_does_not_hide_the_next(tmp_path, args, rules):
    assert _db(tmp_path / "a", f"begin htp.p(apex_lang.message('X', {args})); end;\n/\n") == rules
    fn = "create or replace function f(a varchar2, b varchar2) return varchar2 is begin return a || b; end;\n/\n"
    assert _db(tmp_path / "b", fn + f"begin htp.p(f({args})); end;\n/\n") == rules


def test_a_workspace_export_keeps_its_password_findings(tmp_path):
    call = "wwv_imp_workspace.create_password_history(\n p_id=>1,\n p_user_id=>2,\n p_password=>'AB3F09C1D2E4F5061728394A5B6C7D8E');"
    (tmp_path / "w1.sql").write_text(f"begin\n{call}\nend;\n/\n", encoding="utf-8")
    assert [f.severity for f in scan_path(tmp_path, notes=[])[0]][:1] == ["high"]


def test_a_json_writer_runs_no_sql(tmp_path):
    assert _db(tmp_path / "a", "begin apex_json.write(:P1_X); end;\n/\n") == []
    assert _db(tmp_path / "b", "declare c sys_refcursor; begin open c for :P1_X; apex_json.write(c); end;\n/\n") == ["DF004"]


# ---------------------------------------------------------------- causes found in applications Kashif had not seen

def _ids(d, name, text):
    d.mkdir(parents=True)
    p = d / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return [f.rule_id for f in scan_path(d, notes=[])[0]]


def test_doubled_quotes_keep_text_inside_its_literal(tmp_path):
    code = ("create or replace package body p as\nfunction q(p_q varchar2) return varchar2 is l varchar2(4000);\nbegin\n"
            " l := %s;\n return 'select 1 from t where n = ''' || l || '''';\nend;\n"
            "procedure go is s varchar2(4000);\nbegin\n s := q(v('P5_Q'));\n execute immediate s;\nend;\nend;\n/\n")
    assert "DF004" not in _ids(tmp_path / "a", "a.sql", code % "replace(substr(p_q, 1, 200), '''', '''''')")
    assert "DF004" in _ids(tmp_path / "b", "a.sql", code % "replace(substr(p_q, 1, 200), '''', '\"')")
    assert "DF004" in _ids(tmp_path / "c", "a.sql", code % "substr(p_q, 1, 200)")


def test_facts_about_a_password_are_not_the_password(tmp_path):
    code = "create or replace procedure s(%s varchar2) is n number;\nbegin\n %s\nend;\n/\n"
    assert "APX015" not in _ids(tmp_path / "a", "a.sql", code % (
        "p_password_change_period", "update c set password_change_period = p_password_change_period where id = 1;"))
    assert "APX015" in _ids(tmp_path / "b", "a.sql", code % (
        "p_password", "select 1 into n from users where user_password = p_password;"))


def test_sql_exec_and_shell_exec(tmp_path):
    assert "EXE005" not in _ids(tmp_path / "a", "a.js", "this.db.exec(`savepoint ${name}`);\n")
    assert "EXE005" in _ids(tmp_path / "b", "a.js", "exec(`ls ${name}`);\n")
    assert "EXE005" in _ids(tmp_path / "c", "a.js", "cp.exec(`ls ${name}`);\n")


def test_a_repository_opens_no_url(tmp_path):
    code = ("public class C : Controller {\n  [HttpGet] public async Task<IActionResult> A(string id) {\n"
            "    var x = await %s.GetAsync(id);\n    return Ok(x);\n  }\n}\n")
    assert "DF010" not in _ids(tmp_path / "a", "C.cs", code % "_userRepository")
    assert "DF010" in _ids(tmp_path / "b", "C.cs", code % "_httpClient")


def test_item_names_and_node_headers_are_no_secrets(tmp_path):
    assert "SEC011" not in _ids(tmp_path / "a", "a.json", '{"targetKey": "P1600_HORIZONTAL"}\n')
    macro = "#define sk_ASN1_UTF8STRING_is_sorted(sk) OPENSSL_sk_is_sorted(ossl_check_const_ASN1_UTF8STRING_sk_type(sk))\n"
    assert _ids(tmp_path / "b", "node20/include/node/openssl/asn1.h", macro) == []
