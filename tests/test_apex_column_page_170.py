"""1.7.0: a report column in a wwv_flow_api export (APEX 4.x/5.x) is labelled with its page, through its region."""
from vulnscan import apex_export

EXPORT = """set define off
begin
wwv_flow_api.create_page(
 p_id=>40
,p_flow_id=>wwv_flow.g_flow_id
,p_name=>'Tasks'
);
end;
/
begin
wwv_flow_api.create_page_plug(
 p_id=>wwv_flow_api.id(5001)
,p_flow_id=>wwv_flow.g_flow_id
,p_page_id=>40
,p_plug_name=>'Tasks'
,p_plug_source=>'select action_to_take from tasks'
,p_plug_source_type=>'NATIVE_SQL_REPORT'
);
end;
/
begin
wwv_flow_api.create_page(
 p_id=>41
,p_flow_id=>wwv_flow.g_flow_id
,p_name=>'Other'
);
end;
/
begin
wwv_flow_api.create_report_columns(
 p_id=>wwv_flow_api.id(5002)
,p_region_id=>wwv_flow_api.id(5001)
,p_flow_id=>wwv_flow.g_flow_id
,p_column_alias=>'ACTION_TO_TAKE'
,p_display_condition_type=>'PLSQL_EXPRESSION'
,p_display_condition=>'&ACTION_TO_TAKE. = ''Y'''
);
end;
/
"""


def test_report_column_gets_its_regions_page():
    _blocks, findings, _files = apex_export.extract(EXPORT, "f140.sql")
    apx = [f for f in findings if f.rule_id == "APX001"]
    assert apx, [f.rule_id for f in findings]
    assert apx[0].extra.get("apex_component", "").startswith("صفحة 40 ›"), apx[0].extra


IG_COLUMN = """set define off
begin
wwv_flow_api.create_page(
 p_id=>12
,p_flow_id=>wwv_flow.g_flow_id
,p_name=>'Actions'
);
wwv_flow_api.create_page_plug(
 p_id=>wwv_flow_api.id(7001)
,p_page_id=>12
,p_plug_name=>'Actions'
,p_query_type=>'SQL'
,p_plug_source=>'select action_to_take from actions'
,p_plug_source_type=>'NATIVE_IG'
);
wwv_flow_api.create_region_column(
 p_id=>wwv_flow_api.id(50622769812880444)
,p_region_id=>wwv_flow_api.id(7001)
,p_name=>'ACTION_TO_TAKE'
,p_source_type=>'DB_COLUMN'
,p_source_expression=>'ACTION_TO_TAKE'
,p_item_type=>'NATIVE_HTML_EXPRESSION'
,p_attribute_01=>'%s'
,p_display_condition_type=>'NEVER'
);
end;
/
"""


def test_ig_html_expression_column_is_html_not_plsql():
    _b, findings, _f = apex_export.extract(IG_COLUMN % "&ACTION_TO_TAKE.", "f140.sql")
    assert not [f for f in findings if f.rule_id == "APX001"], [(f.rule_id, f.title) for f in findings]


def test_ig_html_expression_raw_is_still_reported():
    _b, findings, _f = apex_export.extract(IG_COLUMN % "&ACTION_TO_TAKE!RAW.", "f140.sql")
    apx = [f for f in findings if f.rule_id == "APX003"]
    assert apx and apx[0].extra["apex_component"].startswith("صفحة 12 ›")
