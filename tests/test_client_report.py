"""The client report: comparison of two scans, the reviewer's decisions, the review sheet, and the page checks behind it."""

import csv
import io
import json
import os
import pathlib
import subprocess
import sys

import pytest

from vulnscan import cli, clientreport, compliance, pro, scanner, triage


def _f(fp, rule="APX016", sev="high", file="f1/application/pages/page_00002.sql", line=5, comp="صفحة 2 › عملية: Save", snippet="x", cwe="CWE-306",
       **extra):
    return {"rule_id": rule, "severity": sev, "cwe": cwe, "title": "t", "title_ar": "ت", "file": file, "line": line, "snippet": snippet,
            "advice": "a", "source": "apex", "fingerprint": fp, "extra": {"apex_component": comp, **extra}}


def _meta(version="1.9.0", **hashes):
    return {"tool_version": version, "source": {"files": 1, "sha256": "s" + str(sorted(hashes.items())), "hashes": hashes}}


A = "f1/application/pages/page_00002.sql"


def test_fixed_needs_changed_code(tmp_path):
    gone = [_f("a:0")]
    src = tmp_path / A
    src.parent.mkdir(parents=True)
    src.write_text("new", encoding="utf-8")
    same = clientreport.file_hash(src)
    cmp = lambda before, after=None: clientreport.compare(gone, after or [], before, _meta(), tmp_path)  # noqa: E731
    assert [f["fingerprint"] for f in cmp(_meta(**{A: "0" * 64}))["fixed"]] == ["a:0"]
    r = cmp(_meta("1.8.0", **{A: same}))                      # same file, another version of the tool: not a fix
    assert not r["fixed"] and len(r["analysis"]) == 1 and not r["same_tool"]
    assert len(cmp(_meta(**{A: same}))["unknown"]) == 1
    assert len(cmp({})["unknown"]) == 1                       # an old report without file hashes proves nothing
    src.unlink()
    assert len(cmp(_meta(**{A: same}))["removed"]) == 1


def test_a_file_on_the_path_counts_and_paths_cannot_escape(tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "page.sql").write_text("p", encoding="utf-8")
    (tmp_path / "in" / "fn.sql").write_text("escaped", encoding="utf-8")
    (tmp_path / "secret").write_text("x", encoding="utf-8")
    same = clientreport.file_hash(tmp_path / "in" / "page.sql")
    f = _f("a:0", file="page.sql", path=[{"file": "fn.sql", "line": 1, "text": "t"}])
    r = clientreport.compare([f], [], _meta(**{"page.sql": same, "fn.sql": "0" * 64}), _meta(), tmp_path / "in")
    assert len(r["fixed"]) == 1
    r = clientreport.compare([_f("a:0", file="../secret")], [], _meta(**{"../secret": "0" * 64}), _meta(), tmp_path / "in")
    assert len(r["unknown"]) == 1


def test_moved_and_weakened_findings_stay_open():
    moved = clientreport.compare([_f("a:0", file="old/" + A)], [_f("b:0", file="new/" + A)])
    assert moved["remaining"] and not moved["new"] and not moved["unknown"]
    stored = _f("a:0", rule="DF024", cwe="CWE-79", snippet="s1")
    plain = _f("b:0", rule="DF013", sev="medium", cwe="CWE-79", snippet="s2")
    r = clientreport.compare([stored], [plain], _meta(**{A: "0" * 64}), _meta(**{A: "1" * 64}))
    assert len(r["remaining"]) == 1 and not r["fixed"] and not r["new"]
    assert r["before"]["high"] == 1 and r["after"]["medium"] == 1


def test_false_positives_are_left_out_of_both_sides():
    r = clientreport.compare([_f("a:0"), _f("b:0", comp="z")], [_f("a:0")], ignore={"a:0"})
    assert r["before"]["high"] == 1 and sum(r["after"].values()) == 0 and not r["remaining"]


def test_client_section_shows_confirmed_and_counts_the_rest():
    t = triage.new_triage()
    items = [_f("aaaaaaaaaaaaaaaa:0"), _f("bbbbbbbbbbbbbbbb:0"), _f("cccccccccccccccc:0"), _f("dddddddddddddddd:0")]
    triage.set_status(t, items[0]["fingerprint"], "confirmed", author="R", justification="seen")
    triage.set_status(t, items[1]["fingerprint"], "false_positive", author="R", justification="not used")
    triage.set_status(t, items[2]["fingerprint"], "accepted_risk", author="R", justification="ok", expires="2999-01-01")
    doc = compliance.report_document(items, {"target": "t"}, "en", client={"style": "client", "triage": t, "company": "C"})
    c = doc["client"]
    assert [f["fingerprint"] for f in doc["findings"]] == [items[0]["fingerprint"]] and c["reviewed_only"]
    assert doc["findings"][0]["note"] == "seen" and c["not_reviewed"]["high"] == 1
    assert c["decisions"]["false_positive"][0]["justification"] == "not used" and c["decisions"]["accepted_risk"][0]["expires"]
    audit = compliance.report_document(items, {"target": "t"}, "en", client={"style": "audit", "triage": t})
    assert len(audit["findings"]) == 2                        # confirmed and not reviewed
    assert "triage" not in items[0]["extra"]                  # the caller's findings are not changed


def test_tooling_folders_are_left_out_and_said():
    items = [_f("a:0"), _f("b:0", file=".claude/skills/x.py")]
    doc = compliance.report_document(items, {"target": "t"}, "en")
    assert len(doc["findings"]) == 1 and any("coding assistants" in n for n in doc["scope"]["notes"])
    assert "client" not in doc


def test_json_report_identifies_its_source(tmp_path):
    (tmp_path / "a.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
    out = tmp_path / "r.json"
    cli.main([str(tmp_path), "--no-deps", "--no-external", "--no-policy", "-f", "json", "-o", str(out), "--exclude", "r.json"])
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["tool_version"] and doc["source"]["files"] == 1 and len(doc["source"]["sha256"]) == 64
    assert doc["source"]["hashes"] == {"a.py": clientreport.file_hash(tmp_path / "a.py")}
    assert str(tmp_path) not in json.dumps(doc["source"])


def test_client_options_need_a_pdf_and_a_recent_pro(tmp_path, capsys, monkeypatch):
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps({"findings": [_f("a:0")]}), encoding="utf-8")
    assert compliance.main([str(rep), "--client", "-o", str(tmp_path / "x.html")]) == 2
    assert compliance.main([str(rep), "--lang", "es", "-o", str(tmp_path / "x.pdf")]) == 2
    assert compliance.main([str(rep), "--client", "--before", str(tmp_path / "no.json"), "-o", str(tmp_path / "x.pdf")]) == 2
    assert "no.json" in capsys.readouterr().err
    seen = {}
    old = type("M", (), {"__version__": "1.1.0", "render_pdf": staticmethod(lambda doc, license: b"%PDF")})
    monkeypatch.setattr(pro, "load", lambda: (old, None))
    assert compliance.main([str(rep), "--client", "-o", str(tmp_path / "x.pdf")]) == 2
    assert "1.2" in capsys.readouterr().err
    new = type("M", (), {"FEATURES": ("client-report",), "render_pdf": staticmethod(lambda doc, license: seen.update(doc) or b"%PDF")})
    monkeypatch.setattr(pro, "load", lambda: (new, None))
    assert compliance.main([str(rep), "--client", "--lang", "es", "--company", "C", "-o", str(tmp_path / "x.pdf")]) == 0
    assert seen["lang"] == "es" and seen["client"]["company"] == "C" and seen["client"]["style"] == "client"


def test_logo_must_be_a_picture(tmp_path):
    p = tmp_path / "logo.png"
    p.write_bytes(b"<svg>")
    with pytest.raises(ValueError):
        clientreport.read_logo(p)
    p.write_bytes(b"\x89PNG\r\n\x1a\n rest")
    assert clientreport.read_logo(p)


# --- the review sheet ------------------------------------------------------------------------------------------------
def _fill(text, *cells):
    rows = list(csv.reader(io.StringIO(text)))
    for n, values in enumerate(cells, 1):
        rows[n][:len(values)] = values
    buf = io.StringIO()
    csv.writer(buf, delimiter=";").writerows(rows)            # as Excel writes it with a decimal comma
    return buf.getvalue()


def test_sheet_round_trip(tmp_path):
    items = [_f(c * 16 + ":0", snippet="=cmd()") for c in "abcd"]
    text = triage.write_sheet(items, triage.new_triage())
    assert "'=cmd()" in text and "صفحة" not in text
    p = tmp_path / "s.csv"
    p.write_text(_fill(text, ["confirmado", ""], ["Falso positivo", "It is\nnot used"], ["accepted risk", "ok", "2999-01-01"]), encoding="utf-8-sig")
    t = triage.new_triage()
    assert triage.apply_sheet(t, triage.read_sheet(p), author="R") == 3
    got = {fp[0]: e["status"] for fp, e in t["findings"].items()}
    assert got == {"a": "confirmed", "b": "false_positive", "c": "accepted_risk"}
    assert triage.apply_sheet(t, triage.read_sheet(p), author="R") == 0        # importing it again records nothing
    again = list(csv.reader(io.StringIO(triage.write_sheet(items, t))))
    assert again[1][0] == "confirmed" and again[2][0] == "false positive"


@pytest.mark.parametrize("cells, word", [(["maybe"], "maybe"), (["false positive", ""], "reason"), (["confirmed", ""] + [""] * 12 + ["zz zz"], "fingerprint")])
def test_sheet_errors_name_the_row_and_record_nothing(tmp_path, capsys, cells, word):
    p, store = tmp_path / "s.csv", tmp_path / "t.json"
    p.write_text(_fill(triage.write_sheet([_f("a" * 16 + ":0")], triage.new_triage()), cells), encoding="utf-8")
    assert triage.main(["import-sheet", str(p), "--file", str(store), "--author", "R"]) == 2
    err = capsys.readouterr().err
    assert "row 2" in err and word in err and not store.exists()


# --- pages -------------------------------------------------------------------------------------------------------------
def _page(pid, name, alias, role=""):
    return f"""begin
wwv_flow_imp.import_begin (p_default_application_id=>1);
end;
/
begin
wwv_flow_imp_page.create_page(
 p_id=>{pid}
,p_name=>'{name}'
,p_alias=>'{alias}'
{",p_required_role=>" + role if role else ""}
,p_page_is_public_y_n=>'Y'
);
wwv_flow_imp_page.create_page_process(
 p_id=>wwv_flow_imp.id(9)
,p_process_point=>'AFTER_SUBMIT'
,p_process_type=>'NATIVE_FORM_DML'
,p_process_name=>'Save'
);
end;
/
"""


@pytest.mark.parametrize("name, alias, role, variant", [
    ("Restablecer Clave", "RESET-PASSWORD", "", "open"), ("Forgot your password", "P5", "", "open"), ("Sign up", "SIGN-UP", "", "open"),
    ("Offices", "OFFICES", "'!'||wwv_flow_imp.id(7)", "inverted"), ("Offices", "OFFICES", "", ""), ("Password policy", "POLICY", "", ""),
    ("Customer activities", "ACT", "", ""),
])
def test_public_page_advice(tmp_path, name, alias, role, variant):
    (tmp_path / "f1.sql").write_text(_page(5, name, alias, role), encoding="utf-8")
    f = next(f for f in scanner.scan_path(tmp_path)[0] if f.rule_id == "APX016")
    assert f.extra.get("variant", "") == variant
    d = f.to_dict()
    assert d["advice_en"].isascii()
    assert ("do not require authentication" in d["advice_en"]) == (variant == "open")


@pytest.mark.parametrize("extra, use, severity", [
    ("", "", "info"), ("", "x := :p5_key;", "medium"), ("", "x := v('P5_KEY');", "medium"), (",p_source=>'ID'", "", "medium")])
def test_hidden_item_nobody_reads_is_information(tmp_path, extra, use, severity):
    item = f"""begin
wwv_flow_imp_page.create_page_item(
 p_id=>wwv_flow_imp.id(3)
,p_name=>'P5_KEY'
{extra}
,p_display_as=>'NATIVE_HIDDEN'
,p_attributes=>wwv_flow_t_plugin_attributes(wwv_flow_t_varchar2(
  'value_protected', 'N')).to_clob
);
end;
/
"""
    (tmp_path / "f1.sql").write_text(_page(5, "Orders", "ORDERS") + item, encoding="utf-8")
    (tmp_path / "pkg.sql").write_text(f"create or replace procedure p is x varchar2(9); begin {use} null; end;\n/\n", encoding="utf-8")
    f = next(f for f in scanner.scan_path(tmp_path)[0] if f.rule_id == "APX019")
    assert f.severity == severity and "item" not in f.extra and f.to_dict()["advice_en"].isascii()


def test_the_totals_of_a_comparison_add_up_and_severity_changes_are_listed():
    before = [_f("a:0", rule="DF024", cwe="CWE-79", snippet="s1"), _f("b:0", comp="gone"), _f("c:0", comp="kept")]
    after = [_f("d:0", rule="DF013", sev="medium", cwe="CWE-79", snippet="s2"), _f("c:0", comp="kept"), _f("e:0", comp="new")]
    c = compliance.report_document(after, {"target": "t"}, "en", client={"before": before})["client"]["comparison"]
    gone = sum(len(c[k]) for k in ("fixed", "removed", "analysis", "unknown"))
    assert sum(c["before"].values()) - gone == c["remaining"] == 2
    assert c["remaining"] + len(c["new"]) == sum(c["after"].values()) == 3
    assert [(f["severity_before"], f["severity"], f["rule_before"], f["rule_id"]) for f in c["changed"]] == [("high", "medium", "DF024", "DF013")]


def test_final_needs_a_decision_for_every_finding(tmp_path, capsys, monkeypatch):
    new = type("M", (), {"FEATURES": ("client-report",), "render_pdf": staticmethod(lambda doc, license: b"%PDF")})
    monkeypatch.setattr(pro, "load", lambda: (new, None))
    rep, tri, out = tmp_path / "r.json", tmp_path / "t.json", tmp_path / "x.pdf"
    items = [_f(c * 16 + ":0") for c in "ab"]
    rep.write_text(json.dumps({"findings": items}), encoding="utf-8")
    base = [str(rep), "--client", "--final", "-o", str(out)]
    assert compliance.main(base) == 1 and "--triage" in capsys.readouterr().err
    t = triage.new_triage()
    triage.set_status(t, items[0]["fingerprint"], "confirmed", author="R")
    triage.save(t, tri)
    assert compliance.main([*base, "--triage", str(tri)]) == 1 and "1 finding" in capsys.readouterr().err and not out.exists()
    triage.set_status(t, items[1]["fingerprint"], "wont_fix", author="R", justification="old")
    triage.save(t, tri)
    assert compliance.main([*base, "--triage", str(tri)]) == 0 and out.exists()


def test_own_text(tmp_path, capsys, monkeypatch):
    seen = {}
    new = type("M", (), {"FEATURES": ("client-report",), "render_pdf": staticmethod(lambda doc, license: seen.update(doc) or b"%PDF")})
    monkeypatch.setattr(pro, "load", lambda: (new, None))
    rep, intro = tmp_path / "r.json", tmp_path / "intro.txt"
    rep.write_text(json.dumps({"findings": [_f("a:0")]}), encoding="utf-8")
    intro.write_text("Hello\n\nWorld", encoding="utf-8-sig")
    args = [str(rep), "--client", "--intro", str(intro), "-o", str(tmp_path / "x.pdf")]
    assert compliance.main(args) == 0 and seen["client"]["intro"] == "Hello\n\nWorld"
    intro.write_text("x" * 7000, encoding="utf-8")
    assert compliance.main(args) == 2 and "intro.txt" in capsys.readouterr().err


def test_the_line_where_the_value_enters_the_html(tmp_path):
    (tmp_path / "fn.sql").write_text("a\nv_html := v_html || r.name\n || r.n;\nc\n", encoding="utf-8")
    path = [{"file": "fn.sql", "line": 1, "text": "r.name = بيانات مخزّنة في T.NAME"}, {"file": "fn.sql", "line": 3, "text": "v_html = …"}]
    show = lambda **k: compliance.report_document([_f("a:0", rule="DF024", cwe="CWE-79", **k)], {"target": "t"}, "en",  # noqa: E731
                                                  source_root=tmp_path)["findings"][0]["written_at"]
    got = show(path=path)
    assert got["line"] == 2 and [c["text"] for c in got["code"] if c["hit"]] == ["v_html := v_html || r.name"]
    assert show(path=[{**s, "file": "../fn.sql"} for s in path]) is None and show() is None
    (tmp_path / "into.sql").write_text("select a, b\n into v, w\n from t;\nh := '<b>' || w\n || '</b>';\n", encoding="utf-8")
    got = show(path=[{"file": "into.sql", "line": 1, "text": "w = …"}, {"file": "into.sql", "line": 5, "text": "h = …"}])
    assert got["line"] == 4                                  # not the INTO list, which also names the value


def test_the_result_does_not_depend_on_the_hash_seed(tmp_path):
    """Two scans that are compared must differ only when the code does: strings hash differently in every process."""
    (tmp_path / "a.py").write_text("""import os
from flask import request
def join(one, two, three, four):
    return one + two + three + four
def view():
    a = request.args["a"]
    b = request.form["b"]
    c = request.cookies["c"]
    d = request.headers["d"]
    os.system(join(a, b, c, d))
""", encoding="utf-8")
    code = ("import sys, json, pathlib; from vulnscan import scanner; "
            "print(json.dumps([[f.rule_id, f.line, f.extra.get('path')] for f in scanner.scan_path(pathlib.Path(sys.argv[1]))[0]]))")
    root = pathlib.Path(cli.__file__).resolve().parents[1]
    got = {subprocess.run([sys.executable, "-c", code, str(tmp_path)], cwd=root, capture_output=True, text=True, check=True,
                          env={**os.environ, "PYTHONHASHSEED": str(seed)}).stdout for seed in range(4)}
    assert len(got) == 1 and "DF" in got.pop()


# --- what the reviewer adds ----------------------------------------------------------------------------------------------
def _sheet(tmp_path, items, t, edit):
    """Write the sheet, let ``edit`` change its rows (dicts by column) and read it back."""
    rows = list(csv.DictReader(io.StringIO(triage.write_sheet(items, t))))
    edit(rows)
    p = tmp_path / "s.csv"
    with open(p, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, triage.SHEET_COLUMNS, restval="")
        w.writeheader()
        w.writerows(rows)
    return triage.apply_sheet(t, triage.read_sheet(p), author="R")


def test_a_new_row_in_the_sheet_is_a_finding_of_the_reviewer(tmp_path):
    items, t = [_f("a" * 16 + ":0")], triage.new_triage()
    row = {"decision": "yes", "severity": "alta", "issue": "Any user sees every order", "where": "Page 5", "rule": "CWE-639",
           "own impact": "Orders leak", "own fix": "Filter by :APP_USER", "reason": "Tried with two accounts"}
    assert _sheet(tmp_path, items, t, lambda rows: rows.append(row)) == 1
    [m] = triage.manual_findings(t)
    assert (m["severity"], m["title"], m["cwe"]) == ("high", "Any user sees every order", "CWE-639")
    doc = compliance.report_document(items, {"target": "t"}, "en", client={"style": "client", "triage": t})
    [f] = doc["findings"]
    assert f["manual"] and f["own"]["impact"] == "Orders leak" and f["advice"] == "Filter by :APP_USER" and f["component"] == "Page 5"
    # exported again it keeps its key, so correcting the title changes it instead of adding another one
    assert _sheet(tmp_path, items, t, lambda rows: None) == 0
    assert _sheet(tmp_path, items, t, lambda rows: [r.update(issue="Any user can read every order") for r in rows if r["issue"].startswith("Any")]) == 1
    assert [m["title"] for m in triage.manual_findings(t)] == ["Any user can read every order"]
    triage.sync(items, t)                                    # a scan never closes a finding that no scan can see
    assert t["findings"][m["fingerprint"]]["status"] == "confirmed"
    assert triage.loads(triage.dumps(t))["findings"].keys() == t["findings"].keys()
    assert _sheet(tmp_path, items, t, lambda rows: [r.update(decision="delete") for r in rows if r["rule"] == "CWE-639"]) == 1
    assert not triage.manual_findings(t)


def test_manual_findings_are_not_part_of_the_comparison(tmp_path):
    item, t = _f("a" * 16 + ":0"), triage.new_triage()
    triage.set_status(t, item["fingerprint"], "confirmed", author="R")
    triage.add_manual(t, title="Mine", severity="critical", author="R")
    fixed = triage.add_manual(t, title="Closed", severity="high", author="R")
    triage.set_status(t, fixed, "fixed", author="R")
    c = compliance.report_document([item], {"target": "t"}, "en", client={"style": "client", "triage": t, "before": [item]})["client"]
    assert sum(c["comparison"]["after"].values()) == c["comparison"]["remaining"] == 1 and not c["comparison"]["new"]
    assert sorted(f["manual"] for f in c["decisions"]["confirmed"]) == [False, True]
    assert [f["title"] for f in c["manual_fixed"]] == ["Closed"] and sum(c["not_reviewed"].values()) == 0


def test_own_text_and_severity_replace_those_of_the_program(tmp_path):
    items, t = [_f("a" * 16 + ":0")], triage.new_triage()
    edit = {"decision": "yes", "reason": "Internal only", "new severity": "low", "own title": "The grid is open", "own fix": "Close it"}
    assert _sheet(tmp_path, items, t, lambda rows: rows[0].update(edit)) == 1
    f = compliance.report_document(items, {"target": "t"}, "en", client={"style": "audit", "triage": t})["findings"][0]
    assert (f["severity"], f["title"], f["rule_title"], f["advice"]) == ("low", "The grid is open", "The grid is open", "Close it")
    assert _sheet(tmp_path, items, t, lambda rows: None) == 0
    assert _sheet(tmp_path, items, t, lambda rows: rows[0].update({"new severity": "", "own title": ""})) == 1
    f = compliance.report_document(items, {"target": "t"}, "en", client={"style": "audit", "triage": t})["findings"][0]
    assert f["severity"] == "high" and f["title"] != "The grid is open" and f["advice"] == "Close it"


@pytest.mark.parametrize("row, word", [
    ({"decision": "yes", "issue": "x"}, "severity"), ({"decision": "yes", "severity": "huge", "issue": "x"}, "huge"),
    ({"decision": "wont fix", "severity": "low", "issue": "x"}, "reason")])
def test_a_bad_new_row_is_named_and_nothing_is_recorded(tmp_path, row, word):
    t = triage.new_triage()
    with pytest.raises(triage.TriageError) as e:
        _sheet(tmp_path, [], t, lambda rows: rows.append(row))
    assert "row 2" in str(e.value) and word in str(e.value) and not t["findings"]


def test_text_without_a_decision_is_not_lost_silently(tmp_path):
    with pytest.raises(triage.TriageError):
        _sheet(tmp_path, [_f("a" * 16 + ":0")], triage.new_triage(), lambda rows: rows[0].update({"own title": "x"}))


def test_add_and_text_commands(tmp_path, capsys):
    store = ["--file", str(tmp_path / "t.json"), "--author", "R"]
    add = ["add", "Mine", "--severity", "high", "--where", "Page 1", *store]
    assert triage.main(add) == 0 and triage.main(add) == 0
    [m] = triage.manual_findings(triage.load(tmp_path / "t.json"))
    assert triage.main(["text", m["fingerprint"], "--fix", "Do this", *store]) == 0
    assert triage.load(tmp_path / "t.json")["findings"][m["fingerprint"]]["text"] == {"fix": "Do this"}
    with pytest.raises(triage.TriageError):
        triage.loads(json.dumps({"schema": triage.SCHEMA, "findings": {"manual:1": {"status": "open", "text": "x"}}}))


def test_the_setting_that_opens_a_page_is_shown(tmp_path):
    (tmp_path / "f1.sql").write_text(_page(5, "Offices", "OFFICES"), encoding="utf-8")
    found = [f.to_dict() for f in scanner.scan_path(tmp_path)[0] if f.rule_id == "APX016"]
    at = compliance.report_document(found, {"target": "t"}, "en", source_root=tmp_path)["findings"][0]["written_at"]
    assert [c["text"] for c in at["code"] if c["hit"]] == [",p_page_is_public_y_n=>'Y'"]
