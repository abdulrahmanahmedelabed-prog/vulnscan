"""What six readers of a real signed report found wrong with it (1.8.2)."""
import pytest

from vulnscan import apex_export as ax
from vulnscan import compliance, scanner, signed_report


def _page(query, column, alias="COL", extra=""):
    q = ",\n".join("'" + ln.replace("'", "''") + "'" for ln in query.split("\n"))
    return f"""wwv_flow_imp_page.create_page(p_id=>7,p_name=>'Orders');
wwv_flow_imp_page.create_report_region(
 p_id=>wwv_flow_imp.id(1)
,p_name=>'Orders'
,p_source_type=>'NATIVE_SQL_REPORT'
,p_query_type=>'SQL'
,p_source=>wwv_flow_string.join(wwv_flow_t_varchar2(
{q}))
);
wwv_flow_imp_page.create_report_columns(
 p_id=>wwv_flow_imp.id(2)
,p_query_column_id=>1
,p_column_alias=>'{alias}'
{column}
);
{extra}"""


OFF = ",p_display_as=>'WITHOUT_MODIFICATION'"


def _apx004(query):
    return [f.severity for f in ax.extract_full(_page(query, OFF), "f1/application/pages/page_00007.sql")[1] if f.rule_id == "APX004"]


@pytest.mark.parametrize("expr", [
    "APEX_ITEM.HIDDEN(2, doc.ID_DETALLE)",
    "apex_item.text(p_idx => 1, p_value => 0, p_size => 10)",
    "APEX_ITEM.HIDDEN(4, d.QTY - NVL((SELECT SUM(x.QTY) FROM x), 0))",
    "case when d.name = 'x' then '<b>Late</b>' else null end",
    "'<a href=\"'||apex_page.get_url(p_page=>9, p_items=>'P9_ID', p_values=>to_char(d.id))||'\">Open</a>'",
    "'<b>'||apex_escape.html(d.name)||'</b>'",
    "decode(nvl(d.flag, 'N'), 'N', 'No', 'Yes')",
    "to_char(d.created, 'DD-MON-YYYY')",
])
def test_a_column_that_carries_no_typed_text_is_not_reported(expr):
    assert _apx004(f"select {expr} as COL,\n d.other\nfrom d") == []


@pytest.mark.parametrize("expr", [
    "d.name", "'<b>'||d.name||'</b>'", "nvl(d.name, '-')", "case when d.id = 1 then d.name else 'x' end",
    "decode(d.id, 1, d.name, 'x')", "'<a href=\"'||apex_page.get_url(p_page=>9, p_items=>'P9_N', p_values=>d.name)||'\">Open</a>'",
    "my_pkg.badge(d.id)", "(select max(x.title) from x)", "to_char(d.id)||d.name", "apex_escape.html(d.a)||d.b",
    "apex_item.hidden(1, d.id)||d.name",
])
def test_a_column_that_can_carry_typed_text_is_reported(expr):
    assert _apx004(f"select {expr} as COL from d") == ["medium"]


def test_a_form_field_with_typed_text_gets_its_own_advice():
    found = [f for f in ax.extract_full(_page("select apex_item.text(1, d.name) as COL from d", OFF), "p.sql")[1] if f.rule_id == "APX004"]
    assert [f.severity for f in found] == ["low"] and "html_attribute" in found[0].advice
    assert "apex_escape.html_attribute" in found[0].to_dict()["advice_en"] and found[0].to_dict()["advice_en"].isascii()


@pytest.mark.parametrize("query", ["select * from d", "select a.COL from (select d.id as COL from d) a",
                                   "select d.id as COL from d union all select d.name from d"])
def test_an_unknown_column_is_reported(query):
    assert _apx004(query) == ["medium"]


def test_raw_substitution_of_a_generated_link():
    html = ",p_column_html_expression=>'&COL!RAW.'"
    link = "select '<a href=\"'||apex_page.get_url(p_page=>9, p_values=>to_char(d.id))||'\">x</a>' as COL from d"
    rules = [[f.rule_id for f in ax.extract_full(_page(q, html), "p.sql")[1]].count("APX003") for q in (link, "select d.name as COL from d")]
    assert rules == [0, 1]


def _stored(tmp_path, item):
    (tmp_path / "f1.sql").write_text(f"""wwv_flow_imp_page.create_page(p_id=>5,p_name=>'Edit');
wwv_flow_imp_page.create_page_plug(p_id=>wwv_flow_imp.id(50),p_plug_name=>'F',p_query_type=>'TABLE',p_query_table=>'OFFICES',p_plug_source_type=>'NATIVE_FORM');
wwv_flow_imp_page.create_page_item(p_id=>wwv_flow_imp.id(51),p_name=>'P5_NAME',p_item_plug_id=>wwv_flow_imp.id(50),
p_item_source_plug_id=>wwv_flow_imp.id(50),p_source=>'NAME',p_source_type=>'REGION_SOURCE_COLUMN',{item});
wwv_flow_imp_page.create_page(p_id=>6,p_name=>'Show');
wwv_flow_imp_page.create_page_plug(p_id=>wwv_flow_imp.id(60),p_plug_name=>'R',p_plug_source_type=>'NATIVE_PLSQL',
p_plug_source=>wwv_flow_string.join(wwv_flow_t_varchar2('declare v varchar2(99); begin','select name into v from offices where id = 1;','htp.p(v); end;')));
""", encoding="utf-8")
    return [f for f in scanner.scan_path(tmp_path)[0] if f.rule_id == "DF024"]


def test_a_protected_hidden_item_does_not_write_the_column(tmp_path):
    a, b, c = (tmp_path / x for x in "abc")
    for d in (a, b, c):
        d.mkdir()
    assert _stored(a, "p_display_as=>'NATIVE_TEXT_FIELD'")
    assert not _stored(b, "p_display_as=>'NATIVE_HIDDEN',p_attribute_01=>'Y'")
    assert _stored(c, "p_display_as=>'NATIVE_HIDDEN',p_attribute_01=>'N'")


def test_identical_copies_of_an_export_are_reported_once(tmp_path):
    text = _page("select d.name as COL from d", OFF)
    for top in ("work", "reference"):
        d = tmp_path / top / "f1" / "application" / "pages"
        d.mkdir(parents=True)
        (d / "page_00007.sql").write_text(text, encoding="utf-8")
    found = [f for f in scanner.scan_path(tmp_path)[0] if f.rule_id == "APX004"]
    assert len(found) == 1 and len(found[0].extra["copies"]) == 1
    other = tmp_path / "work" / "f1" / "application" / "pages" / "page_00007.sql"
    other.write_text(text.replace("Orders", "Sales"), encoding="utf-8")     # the same component, in a file that differs elsewhere
    found = [f for f in scanner.scan_path(tmp_path)[0] if f.rule_id == "APX004"]
    assert len(found) == 1 and len(found[0].extra["copies"]) == 1
    other.write_text(text.replace("COL", "NAME"), encoding="utf-8")         # another component: both are reported
    assert len([f for f in scanner.scan_path(tmp_path)[0] if f.rule_id == "APX004"]) == 2


def test_assistant_folders_are_not_the_application():
    assert scanner.path_kind(".claude/skills/docx/scripts/accept.py") == "tooling"
    assert scanner.path_kind("src/claude/app.py") is None


def test_english_report_has_no_arabic_labels():
    f = {"rule_id": "APX004", "severity": "medium", "cwe": "CWE-79", "title": "t", "title_ar": "ت", "file": "f1.sql!ملف إضافة/x.js", "line": 3,
         "snippet": "x", "advice": "a", "extra": {"apex_component": "صفحة 7 › عمود: COL",
                                                  "path": [{"file": "f1.sql!ملف إضافة/x.js", "line": 1, "text": "a"}]}}
    en, ar = (compliance.report_document([f], {"target": "t"}, lang)["findings"][0] for lang in ("en", "ar"))
    assert en["component"] == "Page 7 › Column: COL" and en["file"].isascii() and en["flow"][0]["file"].isascii()
    assert ar["component"] == "صفحة 7 › عمود: COL" and ar["file"] == "f1.sql!ملف إضافة/x.js"


def test_log_injection_is_not_about_protecting_audit_logs():
    f = {"rule_id": "DF016", "severity": "medium", "cwe": "CWE-117", "title": "log", "file": "a.py", "line": 1, "extra": {}}
    rows = compliance.report_document([f], {"target": "t"}, "en", ["pci-dss-4.0"])["frameworks"]["pci-dss-4.0"]["rows"]
    hit = {r["control"] for r in rows if r["total"]}
    assert "6.2.4-injection" in hit and not any(r["control"] == "10.3.2" for r in rows)


def test_the_report_does_not_decide_that_a_control_failed():
    assert compliance.STR["en"]["st_fail"] == "Open findings" and compliance.STR["ar"]["st_fail"] == "نتائج مفتوحة"


@pytest.mark.parametrize("data", [b"", b"%KASHIF-SIGNATURE 2 1 1 x y\n", b"a" * 50 + signed_report.MARK2 + b"9999999999 9 "
                                  + b"A" * 43 + b"= " + b"A" * 86 + b"==\nstartxref\n0\n%%EOF\n"])
def test_malformed_signature_lines(data):
    assert signed_report.verify(data).status == "unsigned"


def test_lock_file_versions_match_their_archives():
    """A release bump must touch the extension's own version only, never a dependency's."""
    import json
    import pathlib
    lock = json.loads((pathlib.Path(__file__).parents[1] / "editors/vscode/package-lock.json").read_text(encoding="utf-8"))
    from vulnscan import __version__
    assert lock["version"] == lock["packages"][""]["version"] == __version__
    for name, p in lock["packages"].items():
        if name and "resolved" in p and p["resolved"].endswith(".tgz"):
            assert p["resolved"].endswith(f"-{p['version']}.tgz"), name
    trc = lock["packages"]["node_modules/typed-rest-client"]
    assert trc["version"] == "1.8.11" and trc["integrity"].startswith("sha512-")
