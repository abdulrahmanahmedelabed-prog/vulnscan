"""Oracle APEX export reader.  (vulnscan: ignore-file)

An APEX application, page or plug-in export (``f100.sql``, ``application/pages/page_00010.sql``,
``plugin_*.sql``) is PL/SQL that *calls* ``wwv_flow_imp*.create_…`` procedures; the application's own code
lives inside their string arguments (``wwv_flow_string.join(wwv_flow_t_varchar2('line', 'line'))``, older
``'…'||unistr('\\000a')||'…'`` concatenations, and hex-encoded static files). This module:

1. walks every ``create_…`` call, decodes its arguments and classifies each code-bearing one by the
   component's type attributes (PL/SQL block, function body, function body returning SQL, PL/SQL
   expression, SQL query, JavaScript, HTML, AI prompt);
2. returns the code with its exact line in the export and a component label ("Page 10 › Process: Save")
   so the PL/SQL and JavaScript frontends can analyse it and findings point back into the export;
3. reports APEX-specific issues that are not data flow: ``&ITEM.`` substitution strings inside SQL /
   PL/SQL / JavaScript / AI prompts, ``!RAW`` substitutions in HTML, and disabled output escaping;
4. decodes plug-in / application static JavaScript files so they are analysed as well.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .model import Finding
from .plsql_frontend import tokenize

# not a workspace export (its users, credentials …), which is read as plain PL/SQL
_DETECT = re.compile(r"wwv_(?:flow_(?:imp|api)(?:_page|_shared)?\s*\.\s*create_|imp_workspace\s*\.\s*create_flow\s*\()", re.I)
_SUBST = re.compile(r"&([A-Z][A-Z0-9_$#]*)(?:!([A-Z]+))?\.")
BUILTIN_SUBST = {"APP_ID", "APP_PAGE_ID", "APP_SESSION", "APP_ALIAS", "APP_PAGE_ALIAS", "APP_IMAGES", "IMAGE_PREFIX",
                 "WORKSPACE_IMAGES", "THEME_IMAGES", "THEME_DB_IMAGES", "APP_FILES", "WORKSPACE_FILES", "APEX_FILES",
                 "APP_VERSION", "APP_TITLE", "DEBUG", "PRINTER_FRIENDLY", "WORKSPACE_ID", "HOME_LINK", "LOGIN_URL",
                 "LOGOUT_URL", "APP_DATE_TIME_FORMAT", "APP_NLS_DECIMAL_SEPARATOR", "APP_NLS_GROUP_SEPARATOR",
                 "JET_BASE_DIRECTORY", "JET_CSS_DIRECTORY", "APP_TEXT$", "APEX_CSP_NONCE_VALUE", "APP_BUILDER_SESSION",
                 "THEME_STYLE_CSS", "APP_UNIQUE_PAGE_ID", "FLOW_ID", "FLOW_PAGE_ID", "SESSION"}

COMPONENT_AR = {"page_process": "عملية", "flow_process": "عملية تطبيق", "page_plug": "منطقة", "page_item": "عنصر",
                "page_validation": "تحقق", "page_computation": "حساب", "flow_computation": "حساب تطبيق",
                "page_branch": "تفرّع", "page_da_event": "إجراء ديناميكي", "page_da_action": "إجراء ديناميكي",
                "plugin": "إضافة", "list_of_values": "قائمة قيم", "authentication": "مصادقة",
                "security_scheme": "تفويض", "page": "صفحة", "report_columns": "عمود", "worksheet_column": "عمود",
                "region_column": "عمود", "flow_item": "عنصر تطبيق", "ai_config": "إعداد الذكاء الاصطناعي",
                "ai_config_rag_source": "مصدر RAG", "web_source_module": "مصدر ويب", "page_button": "زر",
                "plugin_file": "ملف إضافة", "app_static_file": "ملف ثابت للتطبيق", "workspace_static_file": "ملف ثابت لمساحة العمل",
                "theme_file": "ملف سمة", "install_script": "سكربت كائنات الدعم",
                "upgrade_script": "سكربت ترقية كائنات الدعم", "deinstall_script": "سكربت إزالة كائنات الدعم"}
APEX_RULES = [
    {"id": "APX001", "severity": "high", "cwe": "CWE-89", "title": "Substitution string inside SQL / PL/SQL",
     "title_ar": "سلسلة استبدال &ITEM. داخل SQL أو PL/SQL (حقن)", "advice": "استخدم متغير الربط :ITEM بدل &ITEM."},
    {"id": "APX002", "severity": "medium", "cwe": "CWE-79", "title": "Substitution string inside JavaScript without !JS",
     "title_ar": "سلسلة استبدال داخل JavaScript دون مرشّح !JS", "advice": "استخدم &ITEM!JS. أو apex.item().getValue()."},
    {"id": "APX003", "severity": "medium", "cwe": "CWE-79", "title": "Unescaped !RAW substitution in HTML",
     "title_ar": "استبدال غير مُهرَّب !RAW في HTML", "advice": "أزل !RAW أو هرّب القيمة."},
    {"id": "APX004", "severity": "medium", "cwe": "CWE-79", "title": "Output escaping disabled",
     "title_ar": "تهريب المخرجات معطّل", "advice": "أعد تفعيل Escape special characters."},
    {"id": "APX005", "severity": "high", "cwe": "CWE-1427", "title": "User-controlled item substituted into an AI prompt",
     "title_ar": "عنصر يتحكم به المستخدم يُستبدل داخل تعليمات المساعد الذكي", "advice": "لا تضع قيم المستخدم في تعليمات النظام."},
]
# configuration checks (what APEX Advisor / APEX-SERT look at), read from the export itself
CONFIG_RULES = {
    "APX006": ("high", "CWE-472", "Session State Protection is disabled", "حماية حالة الجلسة (Session State Protection) معطّلة",
               "فعّلها من Shared Components › Security Attributes؛ دونها يمكن تغيير أي عنصر عبر الرابط."),
    "APX007": ("high", "CWE-384", "Rejoin Sessions enabled for all sessions", "إعادة الانضمام للجلسات مفعّلة لكل الجلسات (تثبيت الجلسة)",
               "اجعل Rejoin Sessions = Disabled أو للصفحات العامة فقط."),
    "APX008": ("medium", "CWE-1021", "Application may be embedded in frames from any site", "يمكن تضمين التطبيق في إطار من أي موقع (Clickjacking)",
               "اضبط Embed in Frames على Deny أو Allow from same origin."),
    # only a developer signed in to App Builder sees the edit links / toolbar: information exposure, not an attack path
    "APX009": ("low", "CWE-489", "Application runs with developer edit links / toolbar", "التطبيق يعمل بروابط تعديل المطوّر في بيئة التشغيل",
               "اجعل Status = Available في الإنتاج."),
    "APX010": ("low", "CWE-328", "Weak checksum hash for bookmarks / URLs", "خوارزمية checksum ضعيفة للروابط",
               "استخدم SH512 في Bookmark Hash Function."),
    "APX011": ("medium", "CWE-79", "Basic HTML escaping mode", "وضع تهريب HTML أساسي (Basic)", "اجعل HTML Escaping Mode = Extended."),
    "APX012": ("medium", "CWE-862", "Runtime API may modify this or other applications", "واجهة APEX وقت التشغيل يمكنها تعديل التطبيقات",
               "أزل صلاحية Modify This Application / Modify Other Applications من Runtime API Usage."),
    "APX013": ("medium", "CWE-614", "Authentication cookie not marked Secure", "كوكي المصادقة غير مقيّد بـ HTTPS (Secure)",
               "فعّل Secure في إعدادات كوكي الجلسة لمخطط المصادقة."),
    "APX014": ("high", "CWE-306", "Current authentication scheme is 'No Authentication'", "مخطط المصادقة الحالي «بلا مصادقة»",
               "استخدم مخطط مصادقة حقيقيًا للتطبيق."),
    "APX015": ("high", "CWE-256", "Password compared in plain text", "مقارنة كلمة المرور كنص صريح",
               "خزّن تجزئة مملّحة (dbms_crypto / apex_util.get_hash مع ملح) وقارن التجزئة، لا النص."),
    "APX016": ("high", "CWE-306", "Public page changes data", "صفحة عامة (بلا تسجيل دخول) تعدّل البيانات",
               "اجعل الصفحة تتطلب المصادقة أو أزل العمليات التي تكتب البيانات منها."),
    "APX017": ("medium", "CWE-862", "Page changes data without an authorization scheme", "صفحة تعدّل البيانات بلا مخطط تفويض",
               "أسند Authorization Scheme للصفحة أو للتطبيق؛ المصادقة وحدها تسمح لأي مستخدم مسجّل."),
    "APX018": ("low", "CWE-639", "Page access protection is unrestricted", "حماية الوصول للصفحة غير مقيّدة (يمكن تمرير أي قيم عبر الرابط)",
               "اضبط Page Access Protection على Arguments Must Have Checksum."),
    "APX019": ("medium", "CWE-472", "Hidden item value is not protected", "قيمة العنصر المخفي غير محمية (يمكن التلاعب بها)",
               "فعّل Value Protected للعنصر المخفي، خصوصًا للمفاتيح والمعرّفات."),
    "APX020": ("medium", "CWE-862", "On-demand application process without authorization", "عملية تطبيق عند الطلب (AJAX) بلا تفويض",
               "أسند Authorization Scheme للعملية؛ يمكن لأي جلسة استدعاؤها عبر apex.server.process."),
    "APX021": ("low", "CWE-94", "Substitutions without the trailing dot are allowed", "يُسمح بالاستبدال دون النقطة الختامية (&ITEM)",
               "اجعل Substitutions = Exact substitutions only."),
    "APX022": ("info", "CWE-656", "Wrapped PL/SQL unit: its code cannot be scanned", "وحدة PL/SQL ملفوفة (wrapped): لا يمكن فحص الكود فيها",
               "افحص الكود المصدري قبل لفّه (wrap)؛ اللفّ إخفاء لا حماية، ويمكن فكّه."),
    "APX023": ("low", "CWE-561", "Plug-in defined but not used by any component", "إضافة (Plug-in) معرَّفة لا يستخدمها أي مكوّن في التطبيق",
               "احذف الإضافة غير المستخدمة من Shared Components › Plug-ins، أو تأكّد أنها مستخدمة في تطبيق آخر يشترك فيها."),
    # plain PL/SQL packages too (vulnscan/plsql_authz.py); the advice of each finding names the routine and the guard
    "APX024": ("medium", "CWE-862", "Package routine does not check authorization while its sibling routines do",
               "روتين في حزمة PL/SQL لا يتحقق من الصلاحية بينما تتحقق منها الروتينات الشقيقة",
               "أضف في بداية الروتين التحقق نفسه الذي تستدعيه الروتينات الشقيقة في الحزمة؛ فأي كود في المخطط نفسه يمكنه استدعاؤه مباشرة."),
}
for _rid, (_sev, _cwe, _t, _ta, _adv) in CONFIG_RULES.items():
    APEX_RULES.append({"id": _rid, "severity": _sev, "cwe": _cwe, "title": _t, "title_ar": _ta, "advice": _adv})
_PLAIN_PASSWORD = re.compile(r"\b(\w*pass(?:word|wd)?\w*)\s*=\s*(?:upper|lower|trim)?\s*\(?\s*(?::?p_pass\w*|p_password|:P\d+_PASSWORD|password)\b", re.I)
# facts about a password, not the password: password_change_period, password_last_changed
_ABOUT_PASSWORD = re.compile(r"chang|period|expir|_(?:date|days|hint|policy|length|count|attempts?|id|iv|flag|yn)$", re.I)
_HASHING = re.compile(r"hash|crypto|digest|sha\d|md5|bcrypt|pbkdf|encrypt|apex_util\.get_hash|standard_hash|toolkit", re.I)


def password_findings(code: str, rel: str, base_line: int, label: str = "") -> list:
    """Plain-text password comparison in authentication code (custom authentication functions)."""
    out = []
    lines = code.split("\n")
    for k, ln in enumerate(lines):
        near = [x for x in lines[max(0, k - 1):k + 2] if not re.match(r"\s*(create\b|function\b|procedure\b|end\b)", x, re.I)]
        m = _PLAIN_PASSWORD.search(ln)
        if m and not _ABOUT_PASSWORD.search(m.group(1)) and not _HASHING.search(" ".join(near)):
            sev, cwe, t, ta, adv = CONFIG_RULES["APX015"]
            out.append(_finding("APX015", sev, t, ta, rel, base_line + k, ln, adv, cwe, label))
    return out


def wrapped_findings(text: str, rel: str) -> list:
    """One informational finding per unit obfuscated by Oracle's wrap utility: its text cannot be analysed (and is not
    a secret, whatever its entropy). The pattern rules skip the wrapped lines (scanner._scan_bytes)."""
    from .plsql_frontend import wrapped_units
    out = []
    lines = text.split("\n")
    for start, end, kind, name in wrapped_units(text):
        sev, cwe, t, ta, adv = CONFIG_RULES["APX022"]
        f = _finding("APX022", sev, t, ta, rel, start, lines[start - 1] if 0 < start <= len(lines) else name, adv, cwe, "")
        f.extra.update({"wrapped_unit": name, "unit_type": kind, "end_line": end})
        out.append(f)
    return out


# ============================================================ components defined but never used (plug-ins)
_PLUGIN_DEF = re.compile(r"\bwwv_flow_(?:imp|api)(?:_shared)?\s*\.\s*create_plugin\s*\(", re.I)
_PLUGIN_NAME = re.compile(r"\bp_name\s*=>\s*'([^'\n]+)'", re.I)
_NEXT_CALL = re.compile(r"\bwwv_flow_(?:imp|api)(?:_page|_shared)?\s*\.\s*create_\w+\s*\(", re.I)
# 'PLUGIN_<internal name>' (regions, items, columns, processes, dynamic actions, authentication / authorization
# schemes …) and 'TMPL_<internal name>' (template component plug-ins, APEX 23.2+)
_PLUGIN_REF = re.compile(r"'(?:PLUGIN|TMPL)_([^'\n]+)'")
# since APEX 22 the application itself is created by wwv_imp_workspace, its components by wwv_flow_imp*
_FLOW_DEF = re.compile(r"\bwwv_(?:flow_(?:imp|api)|imp_workspace)\s*\.\s*create_flow\s*\(", re.I)
_PAGE_DEF = re.compile(r"\bwwv_flow_(?:imp|api)(?:_page)?\s*\.\s*create_page\s*\(", re.I)


_APP_ID = re.compile(r"\bp_default_application_id\s*=>\s*(\d+)", re.I)


def application_id(text: str) -> str | None:
    """The application an export (or one file of a split export) belongs to: import_begin's p_default_application_id."""
    m = _APP_ID.search(text[:200_000])
    return m.group(1) if m else None


def plugin_usage(text: str) -> tuple[list, set, set]:
    """Plug-ins an export defines [(name, line of p_name, component label)], the plug-ins its components use
    (`p_plug_source_type` / `p_display_as` / `p_process_type` / `p_action` … => 'PLUGIN_<NAME>'), and what of the
    application it holds: {"flow"} (the application definition) and/or {"page"} (pages). Only a scan that holds both
    can say a plug-in is unused: a plug-in export, or a few pages, alone use nothing or not everything."""
    defs = []
    holds = ({"flow"} if _FLOW_DEF.search(text) else set()) | ({"page"} if _PAGE_DEF.search(text) else set())
    if "plugin" not in text.lower():
        return defs, set(), holds
    for m in _PLUGIN_DEF.finditer(text):
        nxt = _NEXT_CALL.search(text, m.end())
        stop = nxt.start() if nxt else len(text)
        nm = _PLUGIN_NAME.search(text, m.end(), stop)
        if nm:
            name = nm.group(1).strip()
            defs.append((name, text.count("\n", 0, nm.start()) + 1, f"{COMPONENT_AR['plugin']}: {name}"))
    refs = {r.upper() for r in _PLUGIN_REF.findall(text)}
    return defs, refs, holds


def unused_plugin_findings(defs_by_file: dict, refs: set, lines_by_file: dict) -> tuple[list, set]:
    """APX023 for every plug-in defined but used by no region, item, process, dynamic action, authorization or other
    component of the scanned application; returns (findings, {(file, component label)} of the unused plug-ins)."""
    out, labels = [], set()
    sev, cwe, t, ta, adv = CONFIG_RULES["APX023"]
    for rel, defs in defs_by_file.items():
        lines = lines_by_file.get(rel) or []
        for name, line, label in defs:
            if name.upper() in refs or re.match(r"THEME_\d+\$", name, re.I):       # the theme brings its own components
                continue
            labels.add((rel, label))
            f = _finding("APX023", sev, t, ta, rel, line, lines[line - 1] if 0 < line <= len(lines) else name, adv, cwe, label)
            f.extra["unused_component"] = label
            out.append(f)
    return out, labels


# A page that must work before sign-in: a password reset, an account activation, a registration. Telling its owner to
# require authentication would break it. Words of the page's name and alias, in English, Spanish, Portuguese, French,
# German, Italian and Arabic.
_BEFORE_SIGN_IN = re.compile(
    r"(?:reset|forgot|recover|restablec|recuper|olvid|cambi\w*|esquec|redefin|oubli|r[ée]initialis|vergessen|zur[üu]cksetz|"
    r"dimenticat|reimposta|استعادة|نسيت|إعادة تعيين).{0,30}(?:passw|contrase|clave|senha|mot.de.passe|passwort|kennwort|كلمة)|"
    r"(?:passw|contrase|clave|senha|passwort|kennwort).{0,30}(?:reset|forgot|recover|restablec|recuper|olvid|vergessen|"
    r"zur[üu]cksetz)|"
    r"sign.?up|self.?regist|registr(?:o|ation|ierung|azione|arse)|activat|activaci|verif\w*.{0,12}(?:e?mail|correo)|"
    r"إنشاء حساب|تفعيل الحساب", re.I)
_OPEN_PAGE_ADVICE = ("تبدو هذه الصفحة مخصّصة لمن لم يسجّل الدخول بعد (استعادة كلمة مرور أو تسجيل أو تفعيل)، فلا تشترط الدخول لها. تأكّد أن "
                     "الرمز المرسَل عشوائي وينتهي سريعًا ويُستخدم مرة واحدة، وأن المحاولات محدودة، وأن الرسالة لا تكشف هل الحساب موجود.")
UNUSED_ITEM_ADVICE = "لا يقرأ هذا العنصرَ أيُّ كود في الملفات المفحوصة، فلا أثر لتغييره. احذفه، أو فعّل Value Protected قبل أن تستخدمه."
_INVERTED_ADVICE = ("شرط الصلاحية في هذه الصفحة معكوس (Not): يدخلها من لا يحقق مخطط الصلاحية، ومنهم الزائر بلا تسجيل دخول. "
                    "اجعل الصفحة تتطلب المصادقة واختر المخطط نفسه لا نفيه، إلا إن كان النفي مقصودًا.")


class _ConfigChecks:
    """Security attributes of the application, pages, items, processes and authentication schemes."""

    def __init__(self, rel, lines):
        self.rel, self.lines = rel, lines
        self.out: list = []
        self.app = None
        self.auth: dict = {}             # scheme id raw -> (decoded, label)
        self.pages: dict = {}            # page -> {"public", "role", "prot", "line", "label", "dml": [...], "login"}
        self.app_scheme = False
        self.auth_ref = ""               # the current authentication scheme the application names (upper case)
        self.login_refs: set = set()     # page ids / aliases the application's login URL points to

    def _f(self, rid, line, label, snippet=None):
        sev, cwe, t, ta, adv = CONFIG_RULES[rid]
        text = snippet if snippet is not None else (self.lines[line - 1] if 0 < line <= len(self.lines) else "")
        self.out.append(_finding(rid, sev, t, ta, self.rel, line, text, adv, cwe, label))

    def collect(self, fname, decoded, pg, label, name):
        def raw(p):
            return (decoded.get(p, (None, 0, ""))[2] or "").strip().upper()

        def line(p):
            return decoded.get(p, (None, 0, ""))[1]
        if fname == "create_flow":
            self.app = (decoded, label)
            self.app_scheme = bool(raw("p_security_scheme")) and raw("p_security_scheme") not in ("MUST_NOT_BE_PUBLIC_USER",)
            if raw("p_page_protection_enabled_y_n") == "N":
                self._f("APX006", line("p_page_protection_enabled_y_n"), "التطبيق")
            if raw("p_rejoin_existing_sessions") == "Y":
                self._f("APX007", line("p_rejoin_existing_sessions"), "التطبيق")
            if raw("p_browser_frame") == "A":
                self._f("APX008", line("p_browser_frame"), "التطبيق")
            if raw("p_flow_status") in ("AVAILABLE_W_EDIT_LINK", "AVAILABLE_W_DEV_TOOLBAR", "DEVELOPERS_ONLY_W_EDIT_LINK"):
                self._f("APX009", line("p_flow_status"), "التطبيق")
            if raw("p_bookmark_checksum_function") in ("MD5", "SH1"):
                self._f("APX010", line("p_bookmark_checksum_function"), "التطبيق")
            if raw("p_html_escaping_mode") == "B":
                self._f("APX011", line("p_html_escaping_mode"), "التطبيق")
            if "W" in raw("p_runtime_api_usage").replace(":", " ").split():
                self._f("APX012", line("p_runtime_api_usage"), "التطبيق")
            if raw("p_exact_substitutions_only") == "N":
                self._f("APX021", line("p_exact_substitutions_only"), "التطبيق")
        elif fname == "create_authentication":
            self.auth[raw("p_id")] = (decoded, label)
            code = decoded.get("p_plsql_code", (None,))[0]
            if code:
                self.out.extend(password_findings(code, self.rel, line("p_plsql_code"), label))
        elif fname in ("create_user_interface", "create_flow") and raw("p_login_url"):
            self.login_refs |= _login_page_refs(decoded.get("p_login_url", (None,))[0] or raw("p_login_url"))
        elif fname == "create_page":
            alias = (decoded.get("p_alias", (None,))[0] or "").strip().upper()
            self.pages[pg] = {"public": raw("p_page_is_public_y_n") == "Y", "role": bool(raw("p_required_role")),
                              "prot": raw("p_protection_level"), "line": line("p_id") or line("p_name"), "label": label,
                              "dml": [], "alias": alias, "open_items": 0,
                              "inverted": raw("p_required_role").startswith("!"),
                              "before_sign_in": bool(_BEFORE_SIGN_IN.search(
                                  re.sub(r"[-_]+", " ", (decoded.get("p_name", (None,))[0] or "") + " | " + alias))),
                              "login": "LOGIN" in (decoded.get("p_name", (None,))[0] or "").upper() or alias in LOGIN_ALIASES}
            self.pages[pg]["prot_line"] = line("p_protection_level")
        elif fname == "create_page_process":
            ptype = raw("p_process_type")
            point = raw("p_process_point")
            code = (decoded.get("p_process_sql_clob", (None,))[0] or decoded.get("p_process_sql", (None,))[0] or "")
            writes = bool(re.search(r"\b(insert\s+into|update\s+\w+\s+set|delete\s+from|merge\s+into|execute\s+immediate|"
                                    r"apex_collection\.)", code, re.I))
            signs_in = "LOGIN" in ptype or "LOGOUT" in ptype or bool(_LOGIN_CALL.search(_strip_comments(code)))
            if signs_in and pg in self.pages:
                self.pages[pg]["login"] = True           # the sign-in page: public by design, its login process is not DML
            if (not signs_in or writes) and point in ("", "AFTER_SUBMIT", "ON_SUBMIT_BEFORE_COMPUTATION") and \
                    any(x in ptype for x in ("PLSQL", "FORM_DML", "DML", "IG_DML", "INVOKE_API", "EXECUTE")) and pg in self.pages:
                # a process that signs in and also writes a table (`insert into …; apex_authentication.login(…)`) writes
                real_dml = "FORM_DML" in ptype or "IG_DML" in ptype or writes
                self.pages[pg]["dml"].append((line("p_process_name") or line("p_id"), label, real_dml))
        elif fname == "create_page_item":
            if pg in self.pages and raw("p_protection_level") in ("", "N"):
                self.pages[pg]["open_items"] += 1            # a value in the page's URL reaches this item
            if raw("p_display_as") in ("NATIVE_HIDDEN", "HIDDEN") and raw("p_attribute_01") == "N":
                self._f("APX019", line("p_attribute_01"), label)
                if name and not any(raw(k) for k in ("p_source", "p_item_source_plug_id", "p_form_region_id")):
                    self.out[-1].extra["item"] = name    # nothing is loaded into it: vulnscan.taint checks if anything reads it
        elif fname == "create_flow_process":
            if raw("p_process_point") == "ON_DEMAND" and not raw("p_security_scheme"):
                self._f("APX020", line("p_process_point"), label)

    def current_authentication(self, cur: str) -> bool:
        """Report the scheme the application uses (its other schemes do not run); False: it is not in this file."""
        if cur not in self.auth:
            return False
        sd, slabel = self.auth[cur]
        if (sd.get("p_scheme_type", (None, 0, ""))[2] or "").upper() == "NATIVE_DAD":
            self._f("APX014", sd.get("p_scheme_type", (None, 0))[1], slabel)
        if (sd.get("p_use_secure_cookie_yn", (None, 0, ""))[2] or "").upper() == "N":
            self._f("APX013", sd.get("p_use_secure_cookie_yn", (None, 0))[1], slabel)
            if not sd.get("p_cookie_name", (None, 0, ""))[2]:
                self.out[-1].severity = "low"        # the setting shows only with Session Sharing: Custom; nobody chose this
        return True

    def finish(self) -> list:
        if self.app:
            decoded, _ = self.app
            cur = (decoded.get("p_authentication_id", (None, 0, ""))[2] or "").strip().upper()
            self.auth_ref = cur
            self.current_authentication(cur)
        for pg, info in self.pages.items():
            if str(pg).upper() in self.login_refs or info.get("alias") in self.login_refs and info.get("alias"):
                info["login"] = True                           # the page the application's login URL opens
            # C: checksum, U: no arguments supported, D: no URL access; an unrestricted page (N) has no level in the export
            if info["prot"] in ("", "N") and not info["login"] and info["open_items"] and str(pg) != "0":
                self._f("APX018", info.get("prot_line") or info["line"], info["label"])
            real = [d for d in info["dml"] if d[2]]
            if not info["dml"] or (info["login"] and not real):
                continue        # the sign-in page is public by design; a table it writes (alias LOGIN or not) still counts
            ln, plabel, _ = (real or info["dml"])[0]
            if info["public"]:
                self._f("APX016", ln, plabel)
                if info["before_sign_in"]:
                    self.out[-1].advice = _OPEN_PAGE_ADVICE
                    self.out[-1].extra["variant"] = "open"
                elif info["inverted"]:
                    self.out[-1].advice = _INVERTED_ADVICE
                    self.out[-1].extra["variant"] = "inverted"
                if not real:                                   # e.g. apex_util.submit_feedback: abuse, not data tampering
                    self.out[-1].severity = "medium"
            elif not info["role"] and not self.app_scheme:
                self._f("APX017", ln, plabel)
        return self.out

# The sign-in page: an alias APEX gives it, the login URL of the user interface, or a process that signs the user in
LOGIN_ALIASES = {"LOGIN", "LOGIN_DESKTOP", "LOGIN_MOBILE"}
_LOGIN_CALL = re.compile(r"\b(?:sys\.)?(?:apex_authentication\.(?:login|send_login_username_cookie)|apex_custom_auth\.login|"
                         r"wwv_flow_custom_auth_std\.(?:login|login_page)|wwv_flow_custom_auth\.login|"
                         r"wwv_flow_authentication\.login)\s*\(", re.I)


_LOGIN_URL = re.compile(r"\bp_login_url\s*=>\s*'([^'\n]*)'", re.I)
_FLOW_SCHEME = re.compile(r"\bp_security_scheme\s*=>\s*(?:'([^'\n]*)'|(\w[^\n,]*))", re.I)


_SUBST_NAME = re.compile(r"\bp_substitution_string_\d+\s*=>\s*'(\w+)'", re.I)


def split_application_facts(text: str) -> dict | None:
    """What the page files of an export split into files need from its create_application.sql: whether the application
    has an authorization scheme, and its sign-in page. None: this file does not define the application."""
    m = _FLOW_DEF.search(text)
    if not m:
        return None
    end = _NEXT_CALL.search(text, m.end())
    scheme = _FLOW_SCHEME.search(text, m.end(), end.start() if end else len(text))
    raw = ((scheme.group(1) or scheme.group(2) or "") if scheme else "").strip()
    refs: set = set()
    for u in _LOGIN_URL.finditer(text):
        refs |= _login_page_refs(u.group(1))
    constants = {n.upper() for n in _SUBST_NAME.findall(text, m.end(), end.start() if end else len(text))}
    return {"restricted": bool(raw) and raw.upper() not in ("NULL", "MUST_NOT_BE_PUBLIC_USER"), "login_refs": refs,
            "constants": constants}


def settle_binds(code: str, constants) -> str:
    """Bind variables whose value the application or the script itself fixes (application substitution strings,
    SQL*Plus variables), written as the built-in :APP_ID, which no visitor sets."""
    if not constants:
        return code
    return re.sub(r"(?<![\w:]):(\w+)\b(?!\s*:)", lambda m: ":APP_ID" if m.group(1).upper() in constants else m.group(0), code)


def _login_page_refs(url: str) -> set:
    """`f?p=&APP_ID.:LOGIN:&APP_SESSION.` / `f?p=&APP_ID.:9999:…` -> {"LOGIN"} / {"9999"}."""
    m = re.search(r"f\?p=[^:]*:([^:&]+)", url or "", re.I)
    return {m.group(1).strip().upper()} if m else set()


PLSQL_BLOCK = {"p_process_sql_clob", "p_process_sql", "p_plsql_function_body", "p_function_body", "p_plsql_process"}
PLSQL_DECLS = {"p_plsql_code"}
JS_PARAMS = {"p_javascript_code", "p_javascript_code_onload", "p_javascript_expression", "p_inline_js", "p_page_javascript_code"}
HTML_PARAMS = {"p_plug_header", "p_plug_footer", "p_html_expression", "p_column_html_expression", "p_pre_element_text",
               "p_post_element_text", "p_html_page_header", "p_html_page_onload", "p_tag_attributes", "p_help_text",
               "p_inline_help_text", "p_header", "p_footer", "p_column_link_text", "p_column_linktext", "p_link_text",
               "p_region_header", "p_region_footer", "p_body_header", "p_static_content"}
AI_PARAMS = {"p_system_prompt", "p_welcome_message", "p_user_prompt", "p_prompt", "p_initial_prompt"}
CODE_PARAMS = {"p_source", "p_item_default", "p_computation", "p_validation", "p_validation2", "p_condition_expression1",
               "p_display_when", "p_plug_source", "p_lov", "p_lov_query", "p_query", "p_query_text", "p_read_only_when",
               "p_plug_display_when_condition", "p_scheme", "p_source_query", "p_rag_source", "p_sql_query", "p_where_clause",
               "p_order_by_clause", "p_default_value",
               # server-side conditions of processes, validations, buttons, branches, computations, columns (all
               # APEX versions: verified on 4.0-26.2 exports)
               "p_process_when", "p_validation_condition", "p_button_condition", "p_branch_condition",
               "p_compute_when", "p_display_condition"}
TYPE_OF = {"p_source": ["p_source_type", "p_source_language"], "p_item_default": ["p_item_default_type"],
           "p_computation": ["p_computation_type"], "p_validation": ["p_validation_type"], "p_validation2": ["p_validation_type"],
           "p_condition_expression1": ["p_condition_type"], "p_display_when": ["p_display_when_type"],
           "p_plug_source": ["p_query_type", "p_plug_source_type", "p_location", "p_function_body_language"],
           "p_read_only_when": ["p_read_only_when_type"], "p_plug_display_when_condition": ["p_plug_display_condition_type"],
           "p_scheme": ["p_scheme_type"], "p_default_value": ["p_default_value_type"], "p_rag_source": ["p_rag_source_type"],
           "p_source_query": ["p_source_type"], "p_sql_query": ["p_source_type"],
           "p_process_when": ["p_process_when_type"], "p_validation_condition": ["p_validation_condition_type"],
           "p_button_condition": ["p_button_condition_type"], "p_branch_condition": ["p_branch_condition_type"],
           "p_compute_when": ["p_compute_when_type"], "p_display_condition": ["p_display_condition_type"]}
ATTR_TYPES = ["p_action", "p_process_type", "p_scheme_type", "p_plug_source_type", "p_item_type", "p_display_as", "p_attribute_01"]
ESCAPE_OFF = {("p_display_as", "WITHOUT_MODIFICATION"), ("p_display_text_as", "WITHOUT_MODIFICATION"),
              ("p_escape_on_http_output", "N"), ("p_escape_on_http_output", "FALSE"), ("p_escape_on_http_input", "N")}
STATIC_FILE_CALLS = {"create_plugin_file", "create_app_static_file", "create_workspace_static_file", "create_theme_file"}


@dataclass
class Block:
    kind: str          # plsql | plsql_decls | plsql_fn | plsql_fn_sql | plsql_fn_html | plsql_expr | sql | js | html | ai
    code: str
    line: int          # export line of the first code line
    label: str         # "صفحة 10 › عملية: Save"
    unit: str          # identifier used for the lowered unit
    page: str | None = None    # page id of the component (None: application-level / not an APEX component)
    scheme: str = ""           # raw authorization scheme of the component (or of its region / dynamic action event)
    comp: str = ""             # create_… call the code came from (e.g. "create_page_process"); "" for synthetic blocks
    button: tuple = ()         # (button name, raw scheme) of a When Button Pressed whose button (or its region) has a
    #                            restricting scheme: NOT protection (a crafted request runs it), named in APX024


def is_apex_export(text: str) -> bool:
    return bool(_DETECT.search(text[:400_000]))


_JOIN_PKGS = ("wwv_flow_string", "wwv_flow_utilities")


def _value(toks: list) -> tuple:
    """Decode an argument expression -> (string or None, first line, raw upper-case scalar)."""
    if not toks:
        return None, 0, ""
    raw = " ".join(t.val for t in toks if t.kind in ("id", "num", "str")).upper()
    first = next((t.line for t in toks if t.kind == "str"), toks[0].line)
    vals = [t.val for t in toks]
    if len(toks) > 4 and vals[0] in _JOIN_PKGS and vals[2] == "join":
        # wwv_flow_string.join(wwv_flow_t_varchar2('a', 'b' || 'c', …)); APEX 5.0 wrote wwv_flow_utilities.join
        inner = toks[6:-2] if len(toks) > 8 else []
        elems, cur, depth = [], [], 0
        for t in inner:
            if t.kind == "punct" and t.val == "(":
                depth += 1
            elif t.kind == "punct" and t.val == ")":
                depth -= 1
            if t.kind == "punct" and t.val == "," and depth == 0:
                elems.append(cur)
                cur = []
                continue
            cur.append(t)
        if cur:
            elems.append(cur)
        return "\n".join(_concat(e) for e in elems), first, raw
    if any(t.kind == "str" for t in toks):
        return _concat(toks), first, raw
    return None, first, raw


def _concat(toks: list) -> str:
    out, i = [], 0
    while i < len(toks):
        t = toks[i]
        if t.kind == "str":
            out.append(t.val)
        elif t.kind == "id" and t.val == "unistr" and i + 2 < len(toks) and toks[i + 2].kind == "str":
            out.append(re.sub(r"\\([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), toks[i + 2].val))
            i += 3
        elif t.kind == "id" and t.val == "chr" and i + 2 < len(toks) and toks[i + 2].kind == "num":
            try:
                out.append(chr(int(float(toks[i + 2].val))))
            except (ValueError, OverflowError):
                pass
            i += 3
        elif t.kind == "id" and t.val in ("lf", "crlf") and i and toks[i - 1].val == ".":
            out.append("\n")
        i += 1
    return "".join(out)


# ------------------------------------------------------------ Supporting Objects scripts (exact export lines)
def _script_text(toks: list, assigns: dict | None = None) -> tuple[str, int]:
    """Decode a script argument (`wwv_flow_string.join(wwv_flow_t_varchar2('…', …))`, `'…'||unistr('\\000a')||'…'`
    concatenations, one multi-line literal with '' escapes, or a variable built by `s := s || …;`) keeping every
    piece on its own export line: -> (text, export line of the text's first line); ("", 0) when it holds no text.
    Blank lines are inserted where a piece starts further down the export (a long line split over two string
    literals), so line k of the text is export line first + k - 1 (pieces that share one export line shift it)."""
    events: list = []
    _script_events(toks, events, assigns or {}, 0)
    first = next((e[2] for e in events if e[0] == "s"), 0)
    if not first:
        return "", 0
    lead = 0
    for e in events:
        if e[0] == "s":
            break
        lead += 1
    start = max(1, first - lead)
    out, cur, bol = [], start, True
    for e in events:
        if e[0] == "nl":
            out.append("\n")
            cur += 1
            bol = True
            continue
        _k, piece, line = e
        if not piece:
            continue
        if bol and line > cur:
            out.append("\n" * (line - cur))
            cur = line
        out.append(piece)
        cur += piece.count("\n")
        bol = piece.endswith("\n")
    return "".join(out), start


def _script_events(toks: list, ev: list, assigns: dict, depth: int) -> None:
    """Operands of a `||` concatenation -> [("s", text, export line) | ("nl",)] (a decoded newline is an "nl")."""
    if depth > 12 or not toks:
        return
    ops, cur, d = [], [], 0
    for t in toks:
        if t.kind == "punct" and t.val == "(":
            d += 1
        elif t.kind == "punct" and t.val == ")":
            d -= 1
        if d == 0 and t.kind == "punct" and t.val == "||":
            ops.append(cur)
            cur = []
            continue
        cur.append(t)
    ops.append(cur)

    def text(s: str, line: int) -> None:
        parts = s.replace("\r", "").split("\n")
        for k, part in enumerate(parts):
            if k:
                ev.append(("nl",))
            ev.append(("s", part, line))

    for op in ops:
        if not op:
            continue
        a = op[0]
        vals = [t.val for t in op]
        if a.kind == "str" and len(op) == 1:
            ev.append(("s", a.val.replace("\r", ""), a.line))            # real newlines: the export's own lines
        elif a.kind == "id" and a.val == "unistr" and len(op) >= 3 and op[2].kind == "str":
            text(re.sub(r"\\([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), op[2].val), op[2].line)
        elif a.kind == "id" and a.val == "chr" and len(op) >= 3 and op[2].kind == "num":
            try:
                code = int(float(op[2].val))
                if code == 10:
                    ev.append(("nl",))
                elif code != 13:
                    ev.append(("s", chr(code), op[2].line))
            except (ValueError, OverflowError):
                pass
        elif len(op) == 3 and a.kind == "id" and a.val.startswith("wwv_flow") and vals[1] == "." and vals[2] in ("lf", "crlf"):
            ev.append(("nl",))
        elif len(op) > 4 and a.val in _JOIN_PKGS and vals[2] == "join":
            k = next((x for x in range(len(op)) if op[x].kind == "id" and op[x].val.startswith("wwv_flow_t_")), -1)
            if k < 0 or k + 1 >= len(op) or op[k + 1].val != "(":
                continue
            elems, cur, d = [], [], 0
            for t in op[k + 2:]:
                if t.kind == "punct" and t.val == "(":
                    d += 1
                elif t.kind == "punct" and t.val == ")":
                    d -= 1
                    if d < 0:
                        break
                if d == 0 and t.kind == "punct" and t.val == ",":
                    elems.append(cur)
                    cur = []
                    continue
                cur.append(t)
            elems.append(cur)
            for x, e in enumerate(elems):
                if x:
                    ev.append(("nl",))
                _script_events(e, ev, assigns, depth + 1)
        elif a.kind == "punct" and a.val == "(" and op[-1].val == ")":
            _script_events(op[1:-1], ev, assigns, depth + 1)
        elif a.kind == "id" and a.val in ("to_clob", "to_nclob") and len(op) > 3 and op[1].val == "(" and op[-1].val == ")":
            _script_events(op[2:-1], ev, assigns, depth + 1)
        elif a.kind == "id" and len(op) == 1 and a.val in assigns:
            for chunk in assigns[a.val]:
                _script_events(chunk, ev, assigns, depth + 1)
        elif a.kind == "id" and a.val.startswith("wwv_flow") and len(op) > 3 and vals[1] == "." and \
                vals[2] == "varchar2_to_clob":
            # APEX 24.1+: `wwv_flow_imp.g_varchar2_table(n) := '…'||wwv_flow.LF||…;` then varchar2_to_clob(…)
            for chunk in assigns.get("#varchar2_table", ()):
                _script_events(chunk, ev, assigns, depth + 1)


# ------------------------------------------------------------ authorization schemes of APEX components
_NOT_AUTHZ = {"MUST_NOT_BE_PUBLIC_USER", "NOBODY_NOT_PUBLIC", ""}


def _component_scheme(decoded: dict) -> str:
    """Raw authorization scheme of a component: p_security_scheme / p_authorization_scheme / p_required_role (any
    prefixed variant such as p_plug_required_role)."""
    for p, (_v, _ln, raw) in decoded.items():
        if re.fullmatch(r"p_(?:\w+_)?(?:security_scheme|authorization_scheme|required_role)", p) and raw.strip():
            return raw.strip()
    return ""


def _id_key(raw: str) -> str:
    """`WWV_FLOW_IMP ID 123` / `123 WWV_FLOW_API G_ID_OFFSET` (decoded raw values of an id argument) -> "123"."""
    m = re.search(r"\d{3,}", raw or "")
    return m.group(0) if m else (raw or "").strip()


def _scheme_key(raw: str) -> str:
    """`wwv_flow_imp.id(123)` / `123+wwv_flow_api.g_id_offset` / 'ADMIN' -> "123" / "ADMIN" (a leading '!' dropped).
    A scheme named in words (an APEX 4 export, the readable YAML export) keeps its name, digits and all."""
    raw = (raw or "").strip().lstrip("!").strip()
    if re.match(r"(?:WWV_FLOW_\w+ ID |\d)", raw, re.I):
        m = re.search(r"\d{3,}", raw)
        if m:
            return m.group(0)
    return raw


def restricts(raw: str) -> bool:
    """A scheme that limits who may run the component: not empty, not negated ('!' — everyone but …), not
    MUST_NOT_BE_PUBLIC_USER (it only requires a signed-in user, which authentication already does)."""
    raw = (raw or "").strip()
    return bool(raw) and not raw.startswith("!") and raw.upper() not in _NOT_AUTHZ


def scheme_name(raw: str, schemes: dict) -> str:
    key = _scheme_key(raw)
    return schemes.get(key) or key


def call_site_protection(block: Block, info: dict) -> tuple[bool, str]:
    """(protected, scheme name | reason) for a component of an export, given the merged protection facts of its
    application (info: app_scheme, schemes, pages). The component's scheme (its own, or one it inherits: see
    extract_full), then the page's, then the application's; the reason when none restricts is an Arabic phrase
    (public page / application process / no scheme)."""
    page = info.get("pages", {}).get(block.page) if block.page else None
    for raw in (block.scheme, (page or {}).get("scheme", ""), info.get("app_scheme", "")):
        if restricts(raw):
            return True, scheme_name(raw, info.get("schemes", {}))
    if page and page.get("public"):
        return False, "صفحة عامة بلا تسجيل دخول"
    if block.comp == "create_flow_process":
        return False, "عملية تطبيق بلا مخطط تفويض"
    return False, "بلا مخطط تفويض يقيّد المستخدمين"


_CALL_TERMINATORS = {";", "using", "into", "returning", "bulk"}


def call_sites(block: Block, package: str, routine: str, aliases=()) -> list[int]:
    """Export lines where a block's code calls package.routine: `pkg.routine`, schema-qualified `owner.pkg.routine`,
    or through a synonym of the package (aliases). Comments and string literals are not code; the one string that
    is, a constant `execute immediate '…'` (the whole statement is the literal), is read as code too."""
    names = {package.lower(), *(a.lower() for a in aliases)}
    return [block.line + ln - 1 for ln in _call_lines(block.code, names, routine.lower(), 0)]


def _call_lines(code: str, names: set, routine: str, depth: int) -> list[int]:
    if routine not in code.lower():
        return []
    toks = tokenize(code)
    out = []
    for k, t in enumerate(toks):
        if t.kind == "id" and t.val == routine and k >= 2 and toks[k - 1].kind == "punct" and toks[k - 1].val == "." \
                and toks[k - 2].kind == "id" and toks[k - 2].val in names \
                and not (toks[k + 1].kind == "punct" and toks[k + 1].val == "."):
            out.append(t.line)
        elif t.kind == "str" and depth < 2 and k >= 2 and toks[k - 1].kind == "id" and toks[k - 1].val == "immediate" \
                and toks[k - 2].kind == "id" and toks[k - 2].val == "execute" and toks[k + 1].val in _CALL_TERMINATORS:
            out.extend(t.line + x - 1 for x in _call_lines(t.val, names, routine, depth + 1))
    return out


def _args(toks: list, i: int) -> tuple[dict, int]:
    """At the '(' of a create_… call: {param: token list}, index after ')'."""
    depth, j = 0, i
    params: dict = {}
    name, cur = None, []
    while j < len(toks):
        t = toks[j]
        if t.kind == "punct" and t.val == "(":
            depth += 1
            if depth == 1:
                j += 1
                continue
        elif t.kind == "punct" and t.val == ")":
            depth -= 1
            if depth == 0:
                if name:
                    params[name] = cur
                return params, j + 1
        if depth == 1 and t.kind == "id" and j + 1 < len(toks) and toks[j + 1].val == "=>":
            if name:
                params[name] = cur
            name, cur = t.val, []
            j += 2
            continue
        if depth == 1 and t.kind == "punct" and t.val == ",":
            if name:
                params[name] = cur
            name, cur = None, []
            j += 1
            continue
        cur.append(t)
        j += 1
    return params, j


# APEX 24.2 names the attributes of a component (`p_attributes=>wwv_flow_t_plugin_attributes(wwv_flow_t_varchar2(
# 'plsql_code', '…', 'language', 'PLSQL')).to_clob`) that earlier versions numbered (p_attribute_01 …)
_NAMED_ATTR = {"js_code": "p_attribute_01", "plsql_code": "p_attribute_01", "plsql_function_body": "p_attribute_01",
               "html_expression": "p_attribute_01", "value_protected": "p_attribute_01",
               "package": "p_attribute_03", "package_method": "p_attribute_04"}


def _named_attributes(toks: list) -> dict:
    """The name / value pairs of p_attributes, decoded like any argument: {"p_attribute_01": (text, line, raw), …}. A
    name without a numbered predecessor here becomes p_attribute_<name>."""
    start = next((k for k, t in enumerate(toks) if t.kind == "id" and t.val == "wwv_flow_t_varchar2"), None)
    if start is None:
        return {}
    parts, cur, depth = [], [], 0
    for t in toks[start + 1:]:
        if t.kind == "punct" and t.val == "(":
            depth += 1
            if depth == 1:
                continue
        elif t.kind == "punct" and t.val == ")":
            depth -= 1
            if depth == 0:
                break
        if t.kind == "punct" and t.val == "," and depth == 1:
            parts.append(cur)
            cur = []
            continue
        cur.append(t)
    parts.append(cur)
    out = {}
    for key, value in zip(parts[::2], parts[1::2]):
        name = (_value(key)[0] or "").strip().lower()
        if re.fullmatch(r"\w+", name):
            out[_NAMED_ATTR.get(name, "p_" + name if name.startswith("attribute_") else "p_attribute_" + name)] = _value(value)
    if "p_attribute_03" in out and "p_attribute_04" in out:
        out.setdefault("p_attribute_01", ("PLSQL_PACKAGE", out["p_attribute_03"][1], "PLSQL_PACKAGE"))
    return out


# what cannot run a script when its escaping is off: the fixed text of a static region, the label of a checkbox, a region
# that prints no text of its own
_FIXED_REGION = re.compile(r"(?:STATIC_TEXT\w*|NATIVE_(?:STATIC|HTML|FORM|BREADCRUMB|JET_CHART|LIST|HELP_TEXT))?$")


def _escape_matters(fname: str, decoded: dict) -> bool:
    def raw(p):
        return (decoded.get(p, (None, 0, ""))[2] or "").strip()
    if fname == "create_page_plug" and _FIXED_REGION.match(raw("p_plug_source_type")):
        return any(m.group(1) not in BUILTIN_SUBST for m in _SUBST.finditer(decoded.get("p_plug_source", ("",))[0] or ""))
    if raw("p_plug_source_type") in ("NATIVE_IR", "NATIVE_IG"):
        return False                                     # its columns say how each value is written
    return not (fname == "create_page_item" and raw("p_display_as") in ("NATIVE_SINGLE_CHECKBOX", "NATIVE_YES_NO"))


# ------------------------------------------------ report columns whose query builds the markup itself
_SQL_TOKEN = re.compile(r"""--[^\n]*|/\*.*?\*/|'(?:[^']|'')*'|"[^"]*"|\|\||=>|<=|>=|<>|!=|[\w$#]+(?:\s*\.\s*[\w$#]+)*|\S""", re.S)
_ID_COLUMN = re.compile(r"(?i)(?:\w+\.)*(?:id|\w+_id|id_\w+|rownum|sysdate|systimestamp|level|null|\d+(?:\.\d+)?)$")
# functions whose result holds no text a user typed; an escaped value; the generated link of a page
_PLAIN_CALLS = frozenset({"to_char", "to_number", "count", "sum", "avg", "round", "trunc", "length", "row_number", "sys_guid",
                          "apex_util.get_since"})
_ESCAPED_CALL = re.compile(r"(?i)(?:\w+\.)?(?:apex_escape\.(?:html\w*|js_literal)|htf\.escape_sc|htf\.escape_url|sys\.htf\.escape_sc)$")
_PASS_CALLS = frozenset({"nvl", "coalesce", "nvl2", "max", "min", "nullif", "greatest", "least", "apex_page.get_url", "apex_util.prepare_url",
                         "lower", "upper", "trim"})


def _sql_tokens(sql: str) -> list[str]:
    return [t for t in _SQL_TOKEN.findall(sql) if not t.startswith(("--", "/*"))]


def _split_top(toks: list, seps: tuple) -> list[list]:
    out, cur, depth = [], [], 0
    for t in toks:
        depth += (t in ("(", "case") or t.lower() == "case") - (t == ")" or t.lower() == "end")
        if depth == 0 and t.lower() in seps:
            out.append(cur)
            cur = []
        else:
            cur.append(t)
    return out + [cur]


def _column_source(sql: str, alias: str) -> list[str] | None:
    """The tokens that make the column ``alias`` of the outermost SELECT, or None when they cannot be told (a `*`, a
    UNION, a column of a subquery that only passes through)."""
    toks = _sql_tokens(sql)
    start, depth = None, 0
    for k, t in enumerate(toks):
        low = t.lower()
        depth += (t == "(") - (t == ")")
        if depth == 0 and low == "select" and start is None:
            start = k + 1
        elif depth == 0 and low in ("union", "minus", "intersect"):
            return None
    if start is None:
        return None
    end = next((k for k, t in _depth0(toks, start) if t.lower() == "from"), len(toks))
    for item in _split_top(toks[start:end], (",",)):
        if len(item) > 1 and item[-1].strip('"').upper() == alias.upper():
            return item[:-2] if item[-2].lower() == "as" else item[:-1]
    return None


def _depth0(toks: list, start: int):
    depth = 0
    for k in range(start, len(toks)):
        depth += (toks[k] == "(") - (toks[k] == ")")
        if depth == 0:
            yield k, toks[k]


def _plain(toks: list) -> bool:
    """Can this SQL expression carry no text a user typed? Literals, keys, numbers, dates and escaped values, joined
    with || or chosen by CASE. Anything not recognised answers False."""
    if not toks:
        return False
    low = [t.lower().replace(" ", "") for t in toks]
    if low[0] == "case" and low[-1] == "end":
        parts, cur, depth, keep = [], [], 0, False
        for t, w in zip(toks[1:-1], low[1:-1]):
            if depth == 0 and w in ("when", "then", "else"):
                if keep:
                    parts.append(cur)
                cur, keep = [], w in ("then", "else")
                continue
            depth += (w in ("(", "case")) - (w in (")", "end"))
            cur.append(t)
        if keep:
            parts.append(cur)
        return bool(parts) and all(_plain(p) for p in parts)
    joined = _split_top(toks, ("||",))
    if len(joined) > 1:
        return all(_plain(p) for p in joined)
    if len(_split_top(toks, ("-", "*", "/"))) > 1:
        return True                                      # arithmetic: a number or a date
    if len(toks) == 1:
        return low[0].startswith("'") or bool(_ID_COLUMN.match(low[0]))
    if low[0] == "(" and low[-1] == ")":
        inner = toks[1:-1]
        if low[1] != "select":
            return _plain(inner)
        end = next((k for k, t in _depth0(inner, 0) if t.lower() == "from"), None)
        return end is not None and _plain(inner[1:end])
    if low[1] == "(" and low[-1] == ")" and _closes(low, 1) == len(low) - 1:
        if low[0] in _PLAIN_CALLS or _ESCAPED_CALL.match(low[0]):
            return True
        args = _split_top(toks[2:-1], (",",))
        if low[0] == "decode" and len(args) > 2:         # decode(value, match, result, match, result, …, otherwise)
            return all(_plain(a) for k, a in enumerate(args) if k and (k % 2 == 0 or k == len(args) - 1))
        if low[0] in _PASS_CALLS or low[0].split(".")[-1] in ("get_url", "prepare_url") and "apex" in low[0]:
            return all(_plain(_named(a)) for a in args)
    return False


def _closes(low: list, k: int) -> int:
    depth = 0
    for j in range(k, len(low)):
        depth += (low[j] == "(") - (low[j] == ")")
        if depth == 0:
            return j
    return -1


def _named(arg: list) -> list:
    return arg[2:] if len(arg) > 2 and arg[1] == "=>" else arg


def _built_column(sql: str, alias: str) -> str:
    """How the query makes a column that is written without escaping: "plain" (nothing a user typed can be in it),
    "field" (an APEX_ITEM form field: it must stay unescaped, and its value is what has to be escaped) or ""."""
    toks = _column_source(sql, alias) if sql and alias else None
    if not toks:
        return ""
    if _plain(toks):
        return "plain"
    low = [t.lower().replace(" ", "") for t in toks]
    if low[0].split(".")[-2:-1] == ["apex_item"] and len(low) > 2 and low[1] == "(" and _closes(low, 1) == len(low) - 1:
        return "plain" if all(_plain(_named(a)) for a in _split_top(toks[2:-1], (",",))) else "field"
    return ""


_FIELD_ADVICE = ("هذا العمود حقل APEX_ITEM: لا تُعد تفعيل التهريب للعمود وإلا ظهر الحقل نصًا. هرّب القيمة داخل الاستدعاء: "
                 "apex_escape.html_attribute(...).")


def _strip_comments(code: str) -> str:
    return re.sub(r"--[^\n]*|/\*.*?\*/", " ", code, flags=re.S).strip()


def _classify(fname: str, pname: str, text: str, decoded: dict) -> str | None:
    if re.fullmatch(r"[A-Z0-9_$#,:. \-]*", text.strip()):
        return None                                  # item lists, type codes, numbers
    if pname in JS_PARAMS:
        return "js"
    action = decoded.get("p_action", ("", 0, ""))[2]
    ai_attr = ("_AI" in action or "AI_" in action) and pname.startswith("p_attribute_")
    ai_comp = fname.startswith("create_ai") or "_ai_" in fname
    if pname in ("p_prompt", "p_welcome_message") and not ai_comp:
        # the label of a page item / plug-in attribute (every APEX version), the Supporting Objects welcome text
        return "html" if pname == "p_prompt" and fname == "create_page_item" else None
    if pname in AI_PARAMS or "prompt" in pname or ai_attr or (ai_comp and "message" in pname):
        body = _strip_comments(text).lower()
        if not body.startswith(("select", "with", "begin", "declare", "return")):
            return "ai"
    if pname in HTML_PARAMS:
        return "html"
    if pname in PLSQL_DECLS:
        return "plsql_decls" if re.search(r"\b(procedure|function)\b", text, re.I) else "plsql"
    if pname in PLSQL_BLOCK:
        if re.match(r"[A-Z]\|#OWNER#:", text.strip()):
            return None                              # APEX 4.x row processing (DML_PROCESS_ROW …): its settings
        return "plsql"
    if pname not in CODE_PARAMS and not pname.startswith("p_attribute_"):
        return None
    if pname.startswith("p_attribute_"):
        link = re.match(r"\s*(javascript:|f\?p=|https?://)", text, re.I)
        if link:                                     # a link, whose substitutions are not code unless it runs a script
            return "js" if link.group(1).lower() == "javascript:" else None
        if not re.search(r"_\d+$|sql|quer|statement|code|body|expression|html", pname):
            return None                              # a named setting (APEX 24.2+): `node_label_column`, `tooltip`
    tparams = TYPE_OF.get(pname, []) if not pname.startswith("p_attribute_") else ATTR_TYPES
    typ = " ".join(decoded[p][2] for p in tparams if p in decoded and p != pname)
    if "JAVASCRIPT" in typ or (action == "NATIVE_JAVASCRIPT_CODE" and pname == "p_attribute_01"):
        return "js"
    if pname.startswith("p_attribute_") and "HTML_EXPRESSION" in typ:
        return "html"                                # Interactive Grid column / item of type HTML Expression
    if pname == "p_plug_source" and typ.startswith("STATIC_TEXT"):
        return "html"                                # APEX 4.x static region (STATIC_TEXT[_WITH_SHORTCUTS|_ESCAPE_SC])
    body = _strip_comments(text).lower()
    if "RETURNING_SQL" in typ or "FUNC_BODY_RETURNING" in typ and "SQL" in typ:
        return "plsql_fn_sql"
    if "DYNAMIC_CONTENT" in typ:
        return "plsql_fn_html"
    if body.startswith(("select", "with")) or "QUERY" in typ or ("SQL" in typ and "PLSQL" not in typ):
        return "sql"
    if any(w in typ for w in ("FUNCTION_BODY", "FUNC_BODY", "FUNC_BOOLEAN", "FUNCTION_RETURNING", "FUNC_RETURN")):
        return "plsql_fn"
    if "REGULAR_EXPRESSION" in typ:
        return None                                  # a regex the value must match, not code
    if "EXPRESSION" in typ:
        return "plsql_expr"
    if "PLSQL" in typ or "EXECUTE_PLSQL" in action:
        return "plsql"
    if pname == "p_plug_source" and "p_plug_source_type" not in decoded:
        return "html"                                # no region type: static content (code shown in it is text)
    if re.search(r":=|\bbegin\b.*\bend\b|;\s*$", body, re.S):
        return "plsql_fn" if re.search(r"\breturn\b", body) and not re.search(r"\bbegin\b", body) else "plsql"
    if pname == "p_plug_source":
        return "html"
    return None


def _wrap(kind: str, unit: str, code: str) -> str:
    """Wrap extracted APEX code as a PL/SQL unit; the prefix stays on the first code line so line numbers match."""
    if kind == "plsql_decls":
        return f"create package body {unit} as " + code + "\nend;\n/\n"
    if kind == "plsql":
        return f"create procedure {unit} is begin " + code + "\n;\nend;\n/\n"
    if kind in ("plsql_fn", "plsql_fn_sql", "plsql_fn_html"):
        sink = {"plsql_fn": "apex_eval", "plsql_fn_sql": "apex_dynamic_query", "plsql_fn_html": "htp.p"}[kind]
        return f"create procedure {unit} is function body_ return varchar2 is begin " + code + f"\n;\nend; begin {sink}(body_()); end;\n/\n"
    if kind == "plsql_expr":
        return f"create procedure {unit} is begin apex_eval(" + code + "\n); end;\n/\n"
    return ""


def _finding(rule, sev, title, title_ar, rel, line, snippet, advice, cwe, label):
    f = Finding(rule, sev, title, title_ar, rel, line, (f"[{label}] " if label else "") + snippet.strip()[:180], advice, cwe, source="apex")
    if label:
        f.extra["apex_component"] = label
    return f


_PAGE_ITEM = re.compile(r"P\d+_")


def _in_line_comment(before: str) -> bool:
    """Is the text after `before`, on the same line of SQL or PL/SQL, inside a `--` comment?"""
    return "--" in re.sub(r"'[^']*'", "", before)


def _subst_findings(block: Block, rel: str, plain=lambda item: False) -> list[Finding]:
    """``plain(item)``: the substituted name is a column of the same report that carries no text a user typed."""
    out = []
    for k, ln in enumerate(block.code.split("\n")):
        for m in _SUBST.finditer(ln):
            item, flt = m.group(1), (m.group(2) or "")
            if item in BUILTIN_SUBST or item.startswith("APP_TEXT$"):
                continue
            line = block.line + k
            if block.kind.startswith(("sql", "plsql")) and not _PAGE_ITEM.match(item) and _in_line_comment(ln[:m.start()]):
                continue                             # `-- plain &ITEM. substitution`: explains the syntax, names no page item
            if block.kind in ("sql", "plsql", "plsql_decls", "plsql_fn", "plsql_fn_sql", "plsql_fn_html", "plsql_expr"):
                code_kind = "SQL" if block.kind == "sql" else "PL/SQL"
                out.append(_finding("APX001", "high", f"Substitution string &{item}. inside {code_kind}",
                                    f"سلسلة استبدال &{item}. داخل {code_kind} (حقن)", rel, line, ln,
                                    f"APEX يستبدل &{item}. نصيًا قبل التنفيذ فيمكن حقن {code_kind}. استخدم متغير الربط :{item} أو v('{item}') بدلًا منها.",
                                    "CWE-89" if block.kind == "sql" else "CWE-94", block.label))
            elif block.kind == "js" and flt != "JS" and item not in ("APP_USER",):
                out.append(_finding("APX002", "medium", f"Substitution string &{item}. inside JavaScript",
                                    f"سلسلة استبدال &{item}. داخل JavaScript دون مرشّح !JS", rel, line, ln,
                                    f"استخدم &{item}!JS. أو اقرأ القيمة بـ apex.item('{item}').getValue() بدل الاستبدال النصي.",
                                    "CWE-79", block.label))
            elif block.kind == "html" and flt == "RAW" and not plain(item):
                out.append(_finding("APX003", "medium", f"Unescaped substitution &{item}!RAW. in HTML",
                                    f"استبدال غير مُهرَّب &{item}!RAW. في HTML", rel, line, ln,
                                    "أزل !RAW (الافتراضي يهرّب HTML) أو هرّب القيمة قبل تخزينها في العنصر.", "CWE-79", block.label))
            elif block.kind == "ai" and item not in ("APP_USER",):
                out.append(_finding("APX005", "high", f"User-controlled item &{item}. substituted into an AI prompt",
                                    f"عنصر يتحكم به المستخدم &{item}. يُستبدل داخل تعليمات المساعد الذكي (حقن التعليمات)", rel, line, ln,
                                    "لا تضع قيم المستخدم في تعليمات النظام؛ مرّرها كرسالة مستخدم، وقيّد ما يستطيع المساعد الوصول إليه.",
                                    "CWE-1427", block.label))
    return out


def extract(text: str, rel: str) -> tuple[list[Block], list[Finding], list[tuple[str, str]]]:
    """Returns (code blocks, APEX findings, decoded static files [(virtual path, text)])."""
    blocks, findings, files, _info = extract_full(text, rel)
    return blocks, findings, files


def extract_full(text: str, rel: str, app_facts=None) -> tuple[list[Block], list[Finding], list[tuple[str, str]], dict]:
    """extract(), plus what the export says about protection and its Supporting Objects:
    {"app": application id, "app_scheme": raw scheme of the application, "schemes": {scheme key: name},
     "pages": {page: {"public": bool, "scheme": raw}}, "scripts": [(export line, script text, label)]}.

    The scheme of each block (Block.scheme) is the first that restricts users along what APEX itself enforces before
    the code runs (1.5.0): the component's own scheme; for what is rendered inside a region (its items, columns,
    buttons and sub-regions) the region's scheme and its parent regions', recursively (not for page processes,
    validations or branches, which run on submit whatever the region showed); the event of a dynamic action. The
    page's scheme and the application's are added by call_site_protection. A When Button Pressed
    (p_process_when_button_id, p_when_button_pressed, p_branch_when_button_id) is NOT protection: it compares the
    submitted REQUEST with the button's name, and a user who can reach the page can submit that request although
    the button was not rendered for them; the button's scheme (or its region's) is kept in Block.button so that
    APX024 can say so. Not modelled: server-side conditions (never evaluated), build options, page groups."""
    toks = tokenize(text)
    lines = text.split("\n")
    blocks: list[Block] = []
    findings: list[Finding] = []
    files: list[tuple[str, str]] = []
    page = None
    da_event = None
    hexbuf: list[str] = []
    seq = 0
    region_tables: dict = {}         # region id (raw) -> table, for form regions
    form_tables: dict = {}           # page -> table of a legacy automatic row processing (DML) process
    form_items: list = []            # (page, item, column, region id raw, line, label)
    region_sql = ""                  # the query of the last region: the columns that follow it are its own
    checks = _ConfigChecks(rel, lines)
    if app_facts:                    # an export split into files: the application's own file says these
        checks.app_scheme = app_facts["restricted"]
        checks.login_refs = set(app_facts["login_refs"])
    info: dict = {"app": application_id(text), "app_scheme": "", "schemes": {}, "pages": {}, "scripts": []}
    assigns: dict = {}               # PL/SQL variable -> [token lists] (`s := s || '…';` before create_install_script)
    # authorization inherited from the enclosing components (resolved once the whole export is read: a sub-region or
    # a button may come before its parent region)
    region_own: dict = {}            # region id -> its own scheme (raw)
    region_page: dict = {}           # region id -> page id (APEX 4.x report columns carry only their region)
    region_parent: dict = {}         # region id -> parent region id
    buttons: dict = {}               # button id -> (own scheme, region id, name)
    da_events: dict = {}             # dynamic action event id -> its own scheme
    pending: list = []               # (block, own scheme, region id, dynamic action event id, button id)
    da_last = ""
    i, n = 0, len(toks)
    while i < n:
        t = toks[i]
        if t.kind == "id" and i + 1 < n and toks[i + 1].kind == "punct" and toks[i + 1].val == ":=" and (
                i == 0 or toks[i - 1].val in (";", "begin", "then", "else", "loop")):
            j = _stmt_close(toks, i + 2)         # `s := s || '…' || unistr('\000a') || '…';` (APEX 4.x scripts)
            expr = toks[i + 2:j]
            if len(expr) > 1 and expr[0].kind == "id" and expr[0].val == t.val and expr[1].val == "||":
                assigns.setdefault(t.val, []).append(expr[2:])
            else:
                assigns[t.val] = [expr]
            i = j + 1
            continue
        if t.kind == "id" and t.val == "g_varchar2_table" and i + 5 < n and toks[i + 1].val == "(" \
                and toks[i + 4].val == ":=" and toks[i + 5].kind == "str":     # g_varchar2_table(1) := 'HEX…'
            hexbuf.append(toks[i + 5].val)
            j = _stmt_close(toks, i + 5)          # or text: '…'||wwv_flow.LF||'…' (APEX 24.1+ scripts)
            assigns.setdefault("#varchar2_table", []).append(toks[i + 5:j])
            i = j + 1 if j > i + 6 else i + 6
            continue
        if t.kind == "id" and t.val == "empty_varchar2_table":
            hexbuf = []
            assigns["#varchar2_table"] = []
            i += 1
            continue
        if t.kind == "id" and t.val == "declare":
            # APEX 4.x: each component sits in its own `declare s varchar2(32767) := null; … begin` block, and a
            # process's `p := p || …` builds on the declaration, not on the previous component's text
            assigns = {k: v for k, v in assigns.items() if k.startswith("#")}
            i += 1
            continue
        if not (t.kind == "id" and t.val.startswith(("wwv_flow", "wwv_imp_workspace")) and i + 3 < n and toks[i + 1].val == "."
                and toks[i + 2].kind == "id" and toks[i + 2].val.startswith("create_") and toks[i + 3].val == "("):
            i += 1
            continue
        fname = toks[i + 2].val
        page_scoped = toks[i].val.endswith("_page") or fname.startswith("create_page")
        params, i = _args(toks, i + 3)
        decoded = {k: _value(v) for k, v in params.items() if k != "p_attributes"}
        if "p_attributes" in params:
            for k, v in _named_attributes(params["p_attributes"]).items():
                decoded.setdefault(k, v)
        for p, v in params.items():
            # APEX 4.x: `s := s || '…';` statements build a region source / process code, then `p_plug_source=> s`
            if len(v) == 1 and v[0].kind == "id" and v[0].val in assigns and p not in _SCRIPT_PARAMS:
                code, sline = _script_text(v, assigns)
                if code.strip() and sline:
                    decoded[p] = (code, sline, decoded[p][2])
        comp = fname[len("create_"):]
        if fname == "create_page":
            pid = decoded.get("p_id", (None, 0, ""))[2]
            page = pid or page
        if fname == "create_page_da_event":
            da_event = decoded.get("p_name", (None,))[0]
        name = next((decoded[p][0] for p in ("p_process_name", "p_plug_name", "p_name", "p_validation_name", "p_lov_name",
                                             "p_computation_item", "p_button_name", "p_column_alias", "p_db_column_name",
                                             "p_static_id", "p_display_name") if decoded.get(p, (None,))[0]), None)
        if fname == "create_page_da_action" and da_event:
            name = da_event
        pg = decoded.get("p_page_id", (None, 0, ""))[2] or decoded.get("p_flow_step_id", (None, 0, ""))[2] or (page if page_scoped else None)
        if not pg and fname in _REGION_SCOPED:
            # report / worksheet / region columns name only their region: take the region's page
            rid = _id_key(next((decoded.get(p, (None, 0, ""))[2] for p in ("p_region_id", "p_plug_id")
                                if decoded.get(p, (None, 0, ""))[2]), ""))
            pg = region_page.get(rid) or page
        if fname == "create_page_plug" and pg:
            region_page[_id_key(decoded.get("p_id", (None, 0, ""))[2])] = pg
        comp_ar = COMPONENT_AR.get(comp, comp)
        label = (f"صفحة {pg} › " if pg else "") + comp_ar + (f": {name}" if name else "")
        checks.collect(fname, decoded, pg, label, name)

        def raw(p):
            return decoded.get(p, (None, 0, ""))[2]
        # authorization: the component's own scheme, and what it belongs to (resolved below)
        own = _component_scheme(decoded)
        region = da = button = ""
        if fname in _REGION_SCOPED or "column" in fname:
            # what is rendered inside a region: not page processes, validations or branches, which run on submit
            # whatever the region showed (p_region_id there only says which region's data they handle)
            region = _id_key(next((raw(p) for p in ("p_region_id", "p_plug_id", "p_item_plug_id", "p_button_plug_id",
                                                    "p_parent_plug_id") if raw(p)), ""))
        if fname == "create_page_da_event":
            da_events[_id_key(raw("p_id"))] = own
            da_last = _id_key(raw("p_id"))
        elif fname == "create_page_da_action":
            da = _id_key(raw("p_event_id")) or da_last
        elif fname == "create_page_plug":
            region_own[_id_key(raw("p_id"))] = own
            region_parent[_id_key(raw("p_id"))] = region
        elif fname == "create_page_button":
            buttons[_id_key(raw("p_id"))] = (own, region, name or "")
        elif fname == "create_flow":
            info["app_scheme"] = own
        elif fname == "create_page":
            info["pages"][pg] = {"public": (raw("p_page_is_public_y_n") or "").strip() == "Y", "scheme": own}
        elif fname == "create_security_scheme" and decoded.get("p_name", (None,))[0]:
            info["schemes"][_scheme_key(raw("p_id"))] = decoded["p_name"][0]
        elif fname == "create_install_script":
            # Supporting Objects: installation and upgrade scripts carry the application's own packages
            kind_ar = COMPONENT_AR["upgrade_script"] if (raw("p_script_type") or "").strip() == "UPGRADE" else comp_ar
            for p in ("p_script_clob", "p_sql"):
                if p not in params:
                    continue
                script, sline = _script_text(params[p], assigns)
                if script.strip() and sline:
                    info["scripts"].append((sline, script, f"{kind_ar}: {name}" if name else kind_ar))
                break
        elif fname == "create_install" and "p_deinstall_script_clob" in params:
            script, sline = _script_text(params["p_deinstall_script_clob"], assigns)
            if script.strip() and sline:
                info["scripts"].append((sline, script, COMPONENT_AR["deinstall_script"]))
        if fname in ("create_page_process", "create_page_validation", "create_page_branch"):
            button = _id_key(next((raw(p) for p in ("p_process_when_button_id", "p_when_button_pressed",
                                                    "p_branch_when_button_id") if raw(p)), ""))
        # implicit DML: a form region on a table, and page items whose source is one of its columns
        if fname == "create_page_plug" and decoded.get("p_query_table", (None,))[0]:
            region_tables[decoded.get("p_id", (None, 0, ""))[2]] = decoded["p_query_table"][0].upper().split(".")[-1]
        if fname in ("create_page_process", "create_page_process_dml") and any(
                x in decoded.get("p_process_type", (None, 0, ""))[2] for x in ("FORM_DML", "FORM_FETCH", "DML", "ROW")):
            tbl = decoded.get("p_attribute_02", (None,))[0] or decoded.get("p_attribute_01", (None,))[0]
            if tbl and re.fullmatch(r"[A-Za-z][\w$#.]*", tbl):
                form_tables[pg] = tbl.upper().split(".")[-1]
        if fname == "create_page_item":
            stype = decoded.get("p_source_type", (None, 0, ""))[2]
            col = decoded.get("p_source", (None,))[0]
            # a Display Only item is never typed in: APEX rejects a submitted value that differs from the one it wrote
            # a protected hidden item keeps the value the page gave it: a visitor cannot write to the column through it
            hidden = decoded.get("p_display_as", (None, 0, ""))[2] == "NATIVE_HIDDEN" and \
                (decoded.get("p_attribute_01", (None,))[0] or "Y").strip().upper() != "N"
            if col and not hidden and "DISPLAY_ONLY" not in decoded.get("p_display_as", (None, 0, ""))[2] and \
                    ("REGION_SOURCE_COLUMN" in stype or "DB_COLUMN" in stype) and re.fullmatch(r"[A-Za-z][\w$#]*", col.strip()):
                form_items.append((pg, name, col.strip().upper(), decoded.get("p_item_source_plug_id", (None, 0, ""))[2],
                                   decoded.get("p_source", (None, 0))[1], label))
        if fname in ("create_page_plug", "create_report_region", "create_worksheet_region"):
            region_sql = next((v[0] for v in (decoded.get(p) for p in ("p_query_text", "p_plug_source", "p_source", "p_query", "p_sql_query"))
                               if v and v[0] and re.search(r"(?i)\bselect\b", v[0])), "")
        built = column = ""
        if fname in ("create_report_columns", "create_worksheet_column", "create_region_column"):
            column = next((v[0].strip() for v in (decoded.get(p) for p in (
                "p_column_alias", "p_db_column_name", "p_source_expression", "p_name")) if v and v[0]), "")
            built = _built_column(region_sql, column)
        # disabled output escaping
        for p, (val, ln, rv) in decoded.items():
            if (p, rv.strip()) in ESCAPE_OFF and _escape_matters(fname, decoded) and built != "plain":
                findings.append(_finding("APX004", "low" if built == "field" else "medium", "Output escaping disabled",
                                         "تهريب المخرجات معطّل (XSS محتمل)", rel, ln, lines[ln - 1] if 0 < ln <= len(lines) else p,
                                         _FIELD_ADVICE if built == "field" else
                                         "أعد تفعيل Escape special characters، أو هرّب القيمة بـ apex_escape.html في الاستعلام.", "CWE-79", label))
        # static JavaScript files (plug-ins, application / workspace / theme files)
        if fname in STATIC_FILE_CALLS and hexbuf:
            fn_name = decoded.get("p_file_name", (None,))[0] or f"file_{len(files) + 1}"
            if fn_name.lower().endswith((".js", ".mjs")):
                try:
                    content = bytes.fromhex("".join(hexbuf)).decode("utf-8", "replace")
                    files.append((f"{rel}!{comp_ar}/{fn_name}", content))
                except ValueError:
                    pass
            hexbuf = []
        new_blocks = []
        # Invoke API (a page or application process that calls a package routine by name, APEX 22.1+)
        if "INVOKE_API" in raw("p_process_type") and "PLSQL_PACKAGE" in raw("p_attribute_01"):
            pkg_name = (decoded.get("p_attribute_03", (None,))[0] or "").strip()
            proc = (decoded.get("p_attribute_04", (None,))[0] or "").strip()
            if re.fullmatch(r"[A-Za-z][\w$#]*", pkg_name) and re.fullmatch(r"[A-Za-z][\w$#]*", proc):
                seq += 1
                unit = re.sub(r"\W", "_", f"apex_{'p' + str(pg) + '_' if pg else ''}{comp}_{seq}").lower()
                new_blocks.append(Block("invoke", f"{pkg_name}.{proc};", decoded["p_attribute_04"][1], label, unit, pg,
                                        own, fname))
        for p, (val, ln, rv) in decoded.items():
            if not val or len(val.strip()) < 2:
                continue
            kind = _classify(fname, p, val, decoded)
            if not kind:
                continue
            seq += 1
            unit = re.sub(r"\W", "_", f"apex_{'p' + str(pg) + '_' if pg else ''}{comp}_{seq}").lower()
            b = Block(kind, val, ln, label, unit, pg, own, fname)
            new_blocks.append(b)
            findings.extend(_subst_findings(b, rel, (lambda item, sql=region_sql, own=name, col=column: _built_column(
                sql, col if item == own else item) == "plain") if column else (lambda item: False)))
        for b in new_blocks:
            pending.append((b, own, region, da, button))
        blocks.extend(new_blocks)
    _inherit_schemes(pending, region_own, region_parent, buttons, da_events)
    blocks.extend(_form_store_blocks(form_items, region_tables, form_tables))
    findings.extend(checks.finish())
    info["checks"] = checks
    return blocks, findings, files, info


_SCRIPT_PARAMS = {"p_script_clob", "p_deinstall_script_clob", "p_sql"}
_REGION_SCOPED = {"create_page_item", "create_page_button", "create_page_plug", "create_report_columns",
                  "create_worksheet_column", "create_region_column", "create_ig_column"}


def _stmt_close(toks: list, j: int) -> int:
    """Index of the `;` that ends the statement whose expression starts at j (parentheses balanced)."""
    depth, n = 0, len(toks)
    while j < n and toks[j].kind != "eof" and not (depth <= 0 and toks[j].kind == "punct" and toks[j].val == ";"):
        if toks[j].kind == "punct" and toks[j].val == "(":
            depth += 1
        elif toks[j].kind == "punct" and toks[j].val == ")":
            depth -= 1
        j += 1
    return j


def _inherit_schemes(pending, region_own, region_parent, buttons, da_events) -> None:
    """Block.scheme := the first scheme that restricts users along the component, its region and the region's
    parents, its dynamic action event; the component's own scheme when none does (see extract_full). Block.button:
    the button that must be pressed and its restricting scheme (its own or its regions'), which is not protection."""
    def region_chain(rid):
        seen = set()
        while rid and rid not in seen and len(seen) < 64:
            seen.add(rid)
            yield region_own.get(rid, "")
            rid = region_parent.get(rid, "")

    for b, own, region, da, button in pending:
        chain = [own, *region_chain(region)]
        if da:
            chain.append(da_events.get(da, ""))
        b.scheme = next((x for x in chain if restricts(x)), own)
        if button and button in buttons:
            bown, bregion, bname = buttons[button]
            bscheme = next((x for x in (bown, *region_chain(bregion)) if restricts(x)), "")
            if bscheme and bname:
                b.button = (bname, bscheme)


def _form_store_blocks(form_items, region_tables, form_tables) -> list[Block]:
    """Page items saved by a form region / automatic row processing -> stored_db_write__T__C(:ITEM) blocks."""
    out = []
    for k, (pg, item, col, plug, line, label) in enumerate(form_items):
        table = region_tables.get(plug) or form_tables.get(pg)
        if not table or not item:
            continue
        code = f"stored_db_write__{table}__{col}(:{item.upper()});"
        out.append(Block("plsql", code, line, f"{label} (يُحفظ في {table}.{col})",
                         re.sub(r"\W", "_", f"apex_form_{pg}_{item}_{k}").lower()))
    return out


def wrapped_plsql(block: Block) -> str:
    return _wrap(block.kind, block.unit, block.code)


def anchor_wrapper_sink(block: Block, units: list) -> None:
    """For function bodies the generated sink call (apex_dynamic_query / htp.p / apex_eval) sits after the code;
    point it at the last `return` so findings land on the line that builds the value."""
    if not block.kind.startswith("plsql_fn"):
        return
    import ast as _ast
    for u in units:
        for fn in u.body:
            if not isinstance(fn, _ast.FunctionDef) or not fn.body:
                continue
            inner = next((n for n in fn.body if isinstance(n, _ast.FunctionDef) and n.name == "body_"), None)
            if inner is None:
                continue
            rets = [n.lineno for n in _ast.walk(inner) if isinstance(n, _ast.Return)]
            if rets:
                for n in _ast.walk(fn.body[-1]):
                    if hasattr(n, "lineno"):
                        n.lineno = n.end_lineno = max(rets)


# =============================================================== readable YAML export (APEX 23.2+)
_YAML_HEADER = re.compile(r"^(\s*)(?:-\s*)?#\s*=+\s*([^:=]+?)\s*:\s*(.*?)\s*=*\s*$")
_YAML_KEY = re.compile(r"^(\s*)(-\s+)?([A-Za-z0-9_/().\-]+(?: [A-Za-z0-9_/().\-]+)*)\s*:(?:\s+(.*?))?\s*$")
YAML_HEADER_AR = {"page": "صفحة", "region": "منطقة", "process": "عملية", "page item": "عنصر", "item": "عنصر",
                  "dynamic action": "إجراء ديناميكي", "action": "إجراء ديناميكي", "validation": "تحقق", "computation": "حساب",
                  "column": "عمود", "branch": "تفرّع", "button": "زر", "plug-in": "إضافة", "plugin": "إضافة",
                  "list of values": "قائمة قيم", "authorization": "تفويض", "authentication": "مصادقة",
                  "application process": "عملية تطبيق", "application item": "عنصر تطبيق", "ai configuration": "إعداد الذكاء الاصطناعي",
                  "rest data source": "مصدر REST", "web source": "مصدر ويب", "rag source": "مصدر RAG"}
YAML_JS_KEYS = {"code", "javascript-code", "function-and-global-variable-declaration", "execute-when-page-loads",
                "javascript-expression", "javascript-initialization-code", "initialization-javascript-function", "javascript"}
YAML_HTML_KEYS = {"html-code", "html-expression", "text", "header", "footer", "pre-text", "post-text", "html", "link-text",
                  "column-formatting", "help-text", "inline-help-text", "html-header", "page-html-body-attribute"}


def is_apex_yaml(text: str, rel: str = "") -> bool:
    head = text[:200_000]
    if not re.search(r"^\s*-?\s*#\s*=+\s*(Page|Region|Process|Application|Plug-?in|List of Values|Page Item|Shared Component)", head, re.M | re.I):
        return False
    return "readable" in rel.replace("\\", "/").lower() or bool(re.search(r"^\s*identification\s*:", head, re.M))


def _yaml_scalar(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == v[-1] == '"':
        return v[1:-1].encode("utf-8").decode("unicode_escape", "replace") if "\\" in v else v[1:-1]
    return v


def _yaml_classify(key: str, siblings: dict) -> str | None:
    k = key.lower()
    lang = (siblings.get("language", "") + " " + siblings.get("type", "")).lower()
    if "prompt" in k or "welcome-message" in k:
        return "ai"
    if "pl/sql" in k or "plsql" in k:
        if "returning" in k and "sql" in k.split("returning", 1)[1]:
            return "plsql_fn_sql"
        if "returning" in k and "clob" in k:
            return "plsql_fn_html"
        if "function-body" in k:
            if "returning sql" in lang:
                return "plsql_fn_sql"
            if "clob" in lang or "dynamic content" in lang:
                return "plsql_fn_html"
            return "plsql_fn"
        if "expression" in k:
            return "plsql_expr"
        return "plsql"
    if "sql-query" in k or k in ("sql", "sql-statement", "query", "list-of-values-query", "lov-query", "sql-query-returning-values"):
        return "sql"
    if "function-body" in k:
        return "plsql_fn"
    if k in YAML_JS_KEYS:
        if "pl/sql" in lang or "plsql" in lang:
            return "plsql"
        if lang.strip().startswith("sql") or " sql" in lang:
            return "sql"
        return "js"
    if "javascript" in k:
        return "js"
    if k in YAML_HTML_KEYS or "html" in k:
        return "html"
    return None


def extract_yaml(text: str, rel: str) -> tuple[list[Block], list[Finding], list[tuple[str, str]]]:
    """APEX readable export (YAML): code properties -> blocks at their real lines, labelled by component."""
    blocks, findings, files, _info = extract_yaml_full(text, rel)
    return blocks, findings, files


# readable YAML component kind -> the create_… call of the same component in a .sql export (Block.comp)
YAML_COMP = {"page": "create_page", "region": "create_page_plug", "process": "create_page_process",
             "application process": "create_flow_process", "page item": "create_page_item", "item": "create_page_item",
             "dynamic action": "create_page_da_event", "action": "create_page_da_action",
             "validation": "create_page_validation", "computation": "create_page_computation",
             "button": "create_page_button", "branch": "create_page_branch", "column": "create_region_column",
             "application computation": "create_flow_computation", "application item": "create_flow_item",
             "list of values": "create_list_of_values", "authorization": "create_security_scheme",
             "authentication": "create_authentication", "plugin": "create_plugin", "plug-in": "create_plugin"}
_YAML_REF = re.compile(r"^(.*?)\s+#\s*(\d+)\s*$")


def _yaml_ref(val: str) -> tuple[str, str]:
    """`Tournament Admin # 55902033226819493948` -> ("Tournament Admin", "55902033226819493948")."""
    m = _YAML_REF.match(val or "")
    return (_yaml_scalar(m.group(1)), m.group(2)) if m else (_yaml_scalar(val or ""), "")


def yaml_scheme(val: str) -> str:
    """An authorization-scheme value of the readable export -> the raw form restricts() reads: the scheme's name,
    "MUST_NOT_BE_PUBLIC_USER" (MODEL.LOV.MUST_NOT_BE_PUBLIC_USER), "!<id>" for a negated scheme
    (MODEL.LOV.NOT_W_ARGUMENT # id, '{Not Name}'); "" for no scheme or another built-in value."""
    name, sid = _yaml_ref(val)
    up = name.strip().upper()
    if not up or up in ("NONE", "-", "NO AUTHORIZATION REQUIRED"):
        return ""
    if up in ("MODEL.LOV.MUST_NOT_BE_PUBLIC_USER", "MUST NOT BE PUBLIC USER"):
        return "MUST_NOT_BE_PUBLIC_USER"
    if up.startswith(("MODEL.LOV.NOT_W_ARGUMENT", "{NOT ")):
        return "!" + (sid or name[5:-1].strip())
    if up.startswith("MODEL.LOV."):
        return ""
    return name.strip()


def yaml_application_id(text: str) -> str | None:
    """The application id of the readable export's application file (readable/application/f<id>.yaml)."""
    head = text[:20_000]
    if not re.search(r"^#\s*=+\s*Application\s*:", head, re.M):
        return None
    m = re.search(r"^id:\s*(\d+)\s*$", head, re.M)
    return m.group(1) if m else None


class _YComp:
    """One component of a readable YAML export (a `# ====== Kind: Name ===` header) and what it says about access."""
    __slots__ = ("ind", "kind", "name", "id", "parent", "authz", "parent_region", "region", "button", "public",
                 "invoke", "page")

    def __init__(self, ind, kind, name, parent, page):
        self.ind, self.kind, self.name, self.parent, self.page = ind, kind, name, parent, page
        self.id = ""
        self.authz = None            # raw scheme (yaml_scheme) or None when the component has none
        self.parent_region = self.region = self.button = None    # (name, id) references
        self.public = False
        self.invoke = {}


def extract_yaml_full(text: str, rel: str) -> tuple[list[Block], list[Finding], list[tuple[str, str]], dict]:
    """extract_yaml(), plus what the readable export says about protection (1.5.0), in the shape extract_full gives:
    {"app": application id (the application file only), "app_scheme", "schemes": {}, "pages": {page: {"public",
    "scheme"}}}. Every block carries its page, its create_… kind and its scheme, inherited as in extract_full: the
    component's own `security: authorization-scheme`, the enclosing component (a region's columns, a dynamic action's
    actions), the region of an item / button (`layout: region`), parent regions (`layout: parent-region`); the
    button of `server-side-condition: when-button-pressed` is kept in Block.button, not as protection. Modelled on
    real exports of APEX 23.2-24.2 (component
    headers, `# <id>` references, MODEL.LOV.* values); the names in labels are the full `identification: name`
    (the header truncates long names), so labels match the .sql export of the same application."""
    lines = text.split("\n")
    blocks: list[Block] = []
    findings: list[Finding] = []
    page_id = page_name = None
    comp = name = None
    da_name = None
    seq = 0
    # mapping scopes: indent -> {key: scalar}; reset when a line at a smaller indent starts
    scopes: list[tuple[int, dict]] = []
    region_tables: dict = {}
    form_items: list = []
    ycfg = _YamlConfig(rel, lines)
    info: dict = {"app": yaml_application_id(text), "app_scheme": "", "schemes": {}, "pages": {}, "scripts": []}
    stack: list = []                 # enclosing components (_YComp), innermost last
    comps: list = []
    owned: list = []                 # (block, component)
    i, n = 0, len(lines)
    while i < n:
        raw = lines[i]
        h = _YAML_HEADER.match(raw)
        if h:
            kind, nm = h.group(2).strip().lower(), h.group(3).strip()
            ind = len(h.group(1)) if raw.lstrip().startswith("-") else -2        # a file-level component: keys at 0
            while stack and stack[-1].ind >= ind:
                stack.pop()
            c = _YComp(ind, kind, nm, stack[-1] if stack else None, page_id)
            stack.append(c)
            comps.append(c)
            if kind == "page":
                page_name, page_id = nm, None
            elif kind == "dynamic action":
                da_name = nm
            comp, name = kind, nm
            i += 1
            continue
        m = _YAML_KEY.match(raw)
        if not m or raw.lstrip().startswith("#"):
            i += 1
            continue
        indent = len(m.group(1)) + (len(m.group(2)) if m.group(2) else 0)
        if m.group(2):                       # a new list item starts a new mapping at this indent
            scopes = [(ind, d) for ind, d in scopes if ind < indent]
        scopes = [(ind, d) for ind, d in scopes if ind <= indent]
        if not scopes or scopes[-1][0] != indent:
            scopes.append((indent, {}))
        key, val = m.group(3), (m.group(4) or "")
        here = scopes[-1][1]
        if key == "id" and comp == "page" and page_id is None and indent == 0:
            page_id = _yaml_scalar(val)
            if stack and stack[-1].kind == "page":
                stack[-1].page = page_id
        cur = stack[-1] if stack else None
        if cur is not None and val and val[:1] not in ("|", ">"):
            if key == "id" and indent == cur.ind + 2 and not cur.id:
                cur.id = _yaml_scalar(val)
            elif key in ("name", "button-name") and indent == cur.ind + 4 and cur.name == name:
                cur.name = name = _yaml_scalar(val)  # the header shortens long names
                if cur.kind == "dynamic action":
                    da_name = name
                elif cur.kind == "page":
                    page_name = name
            elif key == "authorization-scheme":
                cur.authz = yaml_scheme(val)
            elif key == "parent-region":
                cur.parent_region = _yaml_ref(val)
            elif key == "region" and indent == cur.ind + 4 and cur.kind in ("page item", "item", "button"):
                cur.region = _yaml_ref(val)
            elif key == "when-button-pressed":
                cur.button = _yaml_ref(val)
            elif key == "authentication" and cur.kind == "page" and "public" in val.lower():
                cur.public = True
            elif key in ("package", "procedure-or-function") and cur.kind in ("process", "application process"):
                cur.invoke[key] = (_yaml_scalar(val), i + 1)
        code, start = None, i + 1
        if val[:1] in ("|", ">"):             # block scalar
            j = i + 1
            body: list[str] = []
            base = None
            while j < n:
                ln = lines[j]
                if ln.strip() == "":
                    body.append("")
                    j += 1
                    continue
                ind = len(ln) - len(ln.lstrip(" "))
                if ind <= indent:
                    break
                if base is None:
                    base = ind
                body.append(ln[base:] if ind >= base else ln.lstrip())
                j += 1
            while body and body[-1] == "":
                body.pop()
            code, start = "\n".join(body), i + 2
            i = j
        else:
            here[key] = _yaml_scalar(val)
            if val and key not in ("id",):
                code, start = _yaml_scalar(val), i + 1
            i += 1
        # sibling scalars already seen in this mapping, plus the ones that follow it (look ahead)
        sib = dict(here)
        k2 = i
        while k2 < n and k2 < i + 40:
            m2 = _YAML_KEY.match(lines[k2])
            if m2:
                ind2 = len(m2.group(1)) + (len(m2.group(2)) if m2.group(2) else 0)
                if ind2 < indent or (m2.group(2) and ind2 <= indent):
                    break
                if ind2 == indent and m2.group(4) and m2.group(4)[:1] not in ("|", ">"):
                    sib.setdefault(m2.group(3), _yaml_scalar(m2.group(4)))
            k2 += 1
        if here.get(key) is not None and val[:1] not in ("|", ">"):
            ycfg.see(comp, key, here.get(key, ""), i, page_id, _yaml_label(page_id, page_name, comp, name, da_name), page_name, sib)
        elif code and comp == "process":
            ycfg.code(comp, page_id, code)
        if key == "table-name" and comp == "region" and here.get(key):
            region_tables[name] = here[key].upper().split(".")[-1]
        if key == "column" and comp in ("page item", "item") and here.get(key) and sib.get("form-region"):
            form_items.append((page_id, name, here[key].upper(), sib["form-region"], i, _yaml_label(page_id, page_name, comp, name, da_name)))
        if key == "escape-special-characters" and str(here.get(key, "")).lower() in ("false", "no", "n"):
            label = _yaml_label(page_id, page_name, comp, name, da_name)
            findings.append(_finding("APX004", "medium", "Output escaping disabled", "تهريب المخرجات معطّل (XSS محتمل)",
                                     rel, i, lines[i - 1], "أعد تفعيل Escape special characters، أو هرّب القيمة بـ apex_escape.html.",
                                     "CWE-79", label))
        if not code or len(code.strip()) < 2 or re.fullmatch(r"[A-Za-z0-9_$#,:. \-]*", code.strip()) and "&" not in code:
            continue
        kind = _yaml_classify(key, sib)
        if not kind:
            continue
        if kind == "plsql" and comp in ("plugin", "plug-in") and re.search(r"\b(procedure|function)\b", code, re.I) \
                and not re.match(r"\s*(declare|begin)\b", _strip_comments(code), re.I):
            kind = "plsql_decls"             # a plug-in's PL/SQL code: declarations, as p_plsql_code in a .sql export
        seq += 1
        label = _yaml_label(page_id, page_name, comp, name, da_name)
        unit = re.sub(r"\W", "_", f"apex_{'p' + str(page_id) + '_' if page_id else ''}{comp or 'component'}_{seq}").lower()
        b = Block(kind, code, start, label, unit, page_id, "", YAML_COMP.get(comp or "", f"yaml_{comp}"))
        blocks.append(b)
        if cur is not None:
            owned.append((b, cur))
        findings.extend(_subst_findings(b, rel))
    # Invoke API processes: the package routine they call is a call site
    for c in comps:
        if "package" in c.invoke and "procedure-or-function" in c.invoke:
            pkg_name, proc = c.invoke["package"][0], c.invoke["procedure-or-function"]
            if re.fullmatch(r"[A-Za-z][\w$#]*", pkg_name) and re.fullmatch(r"[A-Za-z][\w$#]*", proc[0]):
                seq += 1
                b = Block("invoke", f"{pkg_name}.{proc[0]};", proc[1], _yaml_label(c.page, None, c.kind, c.name, None),
                          f"apex_yaml_invoke_{seq}", c.page, "", YAML_COMP.get(c.kind, f"yaml_{c.kind}"))
                blocks.append(b)
                owned.append((b, c))
    _yaml_inherit(owned, comps, info)
    blocks.extend(_form_store_blocks(form_items, region_tables, {}))
    findings.extend(ycfg.finish())
    return blocks, findings, [], info


def _yaml_inherit(owned: list, comps: list, info: dict) -> None:
    """Block.scheme from the readable export's components (see extract_yaml_full); page and application facts into
    info."""
    regions_by_id = {c.id: c for c in comps if c.kind == "region" and c.id}
    regions_by_name = {c.name: c for c in comps if c.kind == "region"}
    buttons_by_id = {c.id: c for c in comps if c.kind == "button" and c.id}
    buttons_by_name = {c.name: c for c in comps if c.kind == "button"}

    def ref(r, by_id, by_name):
        if not r:
            return None
        return by_id.get(r[1]) if r[1] else by_name.get(r[0])

    def chain(c, seen):
        while c is not None and id(c) not in seen and len(seen) < 128:
            seen.add(id(c))
            yield c.authz or ""
            if c.kind == "page":
                return
            nxt = ref(c.parent_region, regions_by_id, regions_by_name) or ref(c.region, regions_by_id, regions_by_name)
            c = nxt if nxt is not None else c.parent

    for b, c in owned:
        own = c.authz or ""
        b.scheme = next((x for x in chain(c, set()) if restricts(x)), own)
        btn = ref(c.button, buttons_by_id, buttons_by_name) if c.button else None
        if btn is not None:                  # when-button-pressed: named, not protection (see extract_full)
            bscheme = next((x for x in chain(btn, set()) if restricts(x)), "")
            if bscheme and bscheme != b.scheme:
                b.button = (btn.name, bscheme)
    for c in comps:
        if c.kind == "page" and c.page:
            info["pages"][c.page] = {"public": c.public, "scheme": c.authz or ""}
        elif c.kind == "application" and c.authz:
            info["app_scheme"] = c.authz


class _YamlConfig:
    """The same configuration checks for the readable (YAML) export: property names are the Builder labels."""

    def __init__(self, rel, lines):
        self.rel, self.lines = rel, lines
        self.out: list = []
        self.pages: dict = {}
        self.app_authz = False

    def _f(self, rid, line, label):
        sev, cwe, t, ta, adv = CONFIG_RULES[rid]
        self.out.append(_finding(rid, sev, t, ta, self.rel, line, self.lines[line - 1] if 0 < line <= len(self.lines) else "",
                                 adv, cwe, label))

    def see(self, comp, key, value, line, page_id, label, page_name, sib):
        k, v = key.lower(), str(value).strip().lower()
        if not v:
            return
        app = comp in (None, "application", "security attributes", "security")
        page = self.pages.setdefault(page_id, {"public": False, "role": False, "dml": [], "login": False,
                                               "unrestricted": None, "label": f"صفحة {page_id}"}) if page_id else None
        if page is not None and page_name and "login" in str(page_name).lower():
            page["login"] = True
        if page is not None and comp == "page" and k == "alias" and v.upper() in LOGIN_ALIASES:
            page["login"] = True
        if "session-state-protection" in k and app and v in ("false", "no", "disabled", "n"):
            self._f("APX006", line, "التطبيق")
        elif "rejoin-sessions" in k and "all" in v:
            self._f("APX007", line, "التطبيق")
        elif ("embed-in-frames" in k or "browser-frame" in k) and v.startswith("allow") and "origin" not in v:
            self._f("APX008", line, "التطبيق")
        elif k == "status" and app and ("edit link" in v or "developer toolbar" in v):
            self._f("APX009", line, "التطبيق")
        elif "hash-function" in k and v.replace("-", "") in ("md5", "sha1", "sh1"):
            self._f("APX010", line, "التطبيق")
        elif "html-escaping-mode" in k and v.startswith("basic"):
            self._f("APX011", line, "التطبيق")
        elif "runtime-api" in k and "modify" in v:
            self._f("APX012", line, "التطبيق")
        elif ("secure" in k and "cookie" in k or k == "secure") and comp == "authentication" and v in ("false", "no", "n"):
            self._f("APX013", line, label)
        elif k in ("scheme-type", "type") and comp == "authentication" and "no authentication" in v:
            self._f("APX014", line, label)
        elif "substitutions" in k and app and "exact" not in v and "allow" in v:
            self._f("APX021", line, "التطبيق")
        elif "page-access-protection" in k and v == "unrestricted" and page is not None:
            page["unrestricted"] = line
        elif "value-protected" in k and v in ("false", "no", "n") and comp in ("page item", "item"):
            self._f("APX019", line, label)
        elif k == "authentication" and page is not None and comp == "page" and "public" in v:
            page["public"] = True
        elif "authorization-scheme" in k and v not in ("", "none", "-"):
            if comp == "page" and page is not None:
                page["role"] = True
            elif app:
                self.app_authz = True
            elif comp in ("application process",) and "point" in sib:
                pass
        elif k in ("point", "process-point") and comp == "application process" and ("ajax" in v or "on demand" in v):
            if not any("authorization" in sk for sk in sib):
                self._f("APX020", line, label)
        elif k == "type" and comp == "process" and page is not None:
            if "login" in v:
                page["login"] = True
            elif any(x in v for x in ("automatic row processing", "execute code", "plsql", "pl/sql", "invoke api", "form - ")):
                page["dml"].append((line, label, "row processing" in v))

    def code(self, comp, page_id, code):
        """Process code tells whether a page really changes data."""
        page = self.pages.get(page_id)
        if page is not None and comp == "process" and _LOGIN_CALL.search(_strip_comments(code)):
            page["login"] = True                 # the sign-in page: public by design
        if page is not None and comp == "process" and page["dml"] and re.search(
                r"\b(insert\s+into|update\s+\w+\s+set|delete\s+from|merge\s+into|execute\s+immediate)", code, re.I):
            ln, lab, _ = page["dml"][-1]
            page["dml"][-1] = (ln, lab, True)

    def finish(self) -> list:
        for pid, page in self.pages.items():
            if page["unrestricted"] and not page["login"]:
                self._f("APX018", page["unrestricted"], page["label"])
            real = [d for d in page["dml"] if d[2]]
            if not page["dml"] or (page["login"] and not real):
                continue        # the sign-in page is public by design; a table it writes (alias LOGIN or not) still counts
            ln, lab, _ = (real or page["dml"])[0]
            if page["public"]:
                self._f("APX016", ln, lab)
                if not real:
                    self.out[-1].severity = "medium"
            elif not page["role"] and not self.app_authz:
                self._f("APX017", ln, lab)
        return self.out


def _yaml_label(page_id, page_name, comp, name, da_name) -> str:
    comp_ar = YAML_HEADER_AR.get(comp or "", comp or "")
    if comp == "action" and da_name:
        name = da_name
    if comp == "page":
        return f"صفحة {page_id or page_name}"
    prefix = f"صفحة {page_id} › " if page_id else ""
    return prefix + comp_ar + (f": {name}" if name else "")


# ======================================================================= ORDS REST handlers
_ORDS_CALL = re.compile(r"^(?:\w+\.)?(?:ords|ords_services|ords_metadata\.ords_services)\.(define_handler|define_service|create_handler|create_service)$")
ORDS_POSITIONAL = {"define_handler": ["p_module_name", "p_pattern", "p_method", "p_source_type", "p_source"],
                   "define_service": ["p_module_name", "p_base_path", "p_pattern", "p_method", "p_source_type", "p_source"]}
ORDS_PLSQL_TYPES = ("PLSQL", "PLSQL/BLOCK", "SOURCE_TYPE_PLSQL")


def has_ords(text: str) -> bool:
    return bool(re.search(r"\bords(?:_services|_metadata)?\s*\.\s*(define_handler|define_service|create_handler|create_service)\b", text, re.I))


def extract_ords(text: str, rel: str, toks=None) -> list[Block]:
    """ORDS.DEFINE_HANDLER / DEFINE_SERVICE calls (in .sql, inside XML changelogs, anywhere PL/SQL appears):
    the handler source becomes a block — PL/SQL handlers as code, query handlers as SQL."""
    if not has_ords(text):
        return []
    toks = toks or tokenize(text)
    blocks: list[Block] = []
    i, n, seq = 0, len(toks), 0
    while i < n:
        t = toks[i]
        if t.kind != "id" or not t.val.startswith("ords"):
            i += 1
            continue
        j, name = i, t.val
        while j + 2 < n and toks[j + 1].val == "." and toks[j + 2].kind == "id":
            name += "." + toks[j + 2].val
            j += 2
        if j + 1 >= n or toks[j + 1].val != "(" or not _ORDS_CALL.match(name):
            i += 1
            continue
        fn = name.rsplit(".", 1)[-1]
        params, end = _args(toks, j + 1)
        if not params:                                  # positional call
            params = _positional(toks, j + 1, ORDS_POSITIONAL.get(fn, []))
        decoded = {k: _value(v) for k, v in params.items()}
        src, line, _ = decoded.get("p_source", (None, 0, ""))
        if src and src.strip():
            stype = decoded.get("p_source_type", (None, 0, ""))
            stype_text = ((stype[0] or "") + " " + stype[2]).upper().replace("ORDS.", "")
            kind = "plsql" if any(x in stype_text for x in ORDS_PLSQL_TYPES) or re.match(r"\s*(begin|declare)\b", src, re.I) else "sql"
            module = decoded.get("p_module_name", (None,))[0] or ""
            method = (decoded.get("p_method", (None,))[0] or "GET").upper()
            pattern = decoded.get("p_pattern", (None,))[0] or decoded.get("p_base_path", (None,))[0] or ""
            seq += 1
            label = f"ORDS › {module} {method} {pattern}".strip()
            blocks.append(Block(kind, src, line, label, re.sub(r"\W", "_", f"ords_{module}_{method}_{seq}").lower()))
        i = end
    return blocks


def _positional(toks, i, names) -> dict:
    """Arguments of a positional call -> {param name: tokens}."""
    out, depth, cur, k = {}, 0, [], 0
    j = i
    while j < len(toks):
        t = toks[j]
        if t.kind == "punct" and t.val == "(":
            depth += 1
            if depth == 1:
                j += 1
                continue
        elif t.kind == "punct" and t.val == ")":
            depth -= 1
            if depth == 0:
                break
        if depth == 1 and t.kind == "punct" and t.val == ",":
            if k < len(names):
                out[names[k]] = cur
            k, cur = k + 1, []
            j += 1
            continue
        cur.append(t)
        j += 1
    if cur and k < len(names):
        out[names[k]] = cur
    return out


# ============================================================ PL/SQL inside XML (Liquibase / SQLcl)
_XML_SCRIPT = re.compile(r"<!\[CDATA\[(.*?)\]\]>|<(?:\w+:)?(?:sql|source|createProcedure|sqlFile)\b[^>]*>(.*?)</(?:\w+:)?(?:sql|source|createProcedure)>", re.S | re.I)


def is_oracle_container(text: str, rel: str) -> bool:
    """A non-.sql file that carries Oracle code: APEX readable YAML, Liquibase/SQLcl XML with PL/SQL, ORDS JSON."""
    low = rel.lower()
    head = text[:2_000_000]
    if low.endswith((".yaml", ".yml")):
        return is_apex_yaml(text, rel)
    if low.endswith(".xml"):
        return bool(re.search(r"runOracleScript|<!\[CDATA\[\s*(begin|declare|create\s+or\s+replace)|ords\s*\.\s*define_", head, re.I))
    if low.endswith(".json"):
        keyed = bool(re.search(r'"(p_)?source"\s*:\s*"[^"]*(select|begin|declare)', head, re.I)) and bool(
            re.search(r'"(p_)?(source_?type|method|pattern|uri_template|module)"', head, re.I))
        return keyed or bool(_JSON_PLSQL_VALUE.search(head))
    return False


def xml_scripts(text: str) -> list[tuple[int, str]]:
    """PL/SQL / SQL scripts embedded in XML (CDATA or <sql>/<source> elements) -> [(first line, script)]."""
    out = []
    for m in _XML_SCRIPT.finditer(text):
        body = m.group(1) if m.group(1) is not None else m.group(2)
        if not body or not re.search(r"\b(begin|declare|create|select|ords\.)", body, re.I):
            continue
        start_off = m.start(1) if m.group(1) is not None else m.start(2)
        if m.group(1) is None and "<![CDATA[" in body:     # <source><![CDATA[ … ]]></source>: drop the wrapper, keep lines
            body = body.replace("<![CDATA[", " " * 9).replace("]]>", "   ")
        elif m.group(1) is None:
            body = re.sub(r"&lt;", "<", re.sub(r"&gt;", ">", re.sub(r"&quot;", '"', re.sub(r"&apos;", "'", body)))).replace("&amp;", "&")
        out.append((text.count("\n", 0, start_off) + 1, body))
    return out


# a JSON string holding a whole PL/SQL block: begin/declare … at least one statement ';' … end
_JSON_PLSQL_VALUE = re.compile(r'"\s*(?:declare|begin)(?:\\n|\s)(?:[^"\\]|\\.)*?;(?:[^"\\]|\\.)*?(?:\\n|[^A-Za-z0-9_])end\s*;?\s*(?:\\n)?\s*"', re.I)
_PLSQL_BLOCK = re.compile(r"^\s*(declare|begin)\s.*;.*[^\w]end\s*;?\s*$", re.I | re.S)


def extract_json_ords(text: str, rel: str) -> list[Block]:
    """REST definitions in JSON (ORDS module/handler objects): objects with a source and a source type / method."""
    import json
    try:
        data = json.loads(text)
    except ValueError:
        return []
    blocks: list[Block] = []
    seq = 0
    # flat exports of the ORDS metadata views (USER_ORDS_MODULES / _TEMPLATES / _HANDLERS, e.g. SQL Developer's
    # JSON export {"results":[{"items":[…]}]}) link handlers to templates and modules by id
    modules_by_id: dict = {}
    templates_by_id: dict = {}

    def index(o):
        if isinstance(o, dict):
            low = {k.lower(): v for k, v in o.items()}
            if "id" in low and "uri_prefix" in low and isinstance(low.get("name"), str):
                modules_by_id[str(low["id"])] = low["name"]
            if "id" in low and "uri_template" in low and ("module_id" in low or "handlers" not in low):
                templates_by_id[str(low["id"])] = (str(low.get("uri_template") or ""), str(low.get("module_id") or ""))
            for v in o.values():
                index(v)
        elif isinstance(o, list):
            for v in o:
                index(v)

    index(data)

    keyed_ids: set = set()

    def walk(o, module="", path="$"):
        nonlocal seq
        if isinstance(o, str):
            # any string that is a whole PL/SQL block is code, whatever its key is called
            if id(o) not in keyed_ids and _PLSQL_BLOCK.match(o):
                needle = json.dumps(o, ensure_ascii=False)[1:40]
                pos = text.find(needle) if needle else -1
                line = text.count("\n", 0, pos) + 1 if pos >= 0 else 1
                seq += 1
                blocks.append(Block("plsql", " ".join(re.sub(r"--[^\n]*", " ", o).split("\n")), line, f"JSON › {path}",
                                    re.sub(r"\W", "_", f"json_block_{seq}").lower()))
            return
        if isinstance(o, dict):
            low = {k.lower(): v for k, v in o.items()}
            module = low.get("name") if isinstance(low.get("name"), str) and ("handlers" in low or "templates" in low or "uri_prefix" in low) else module
            if "template_id" in low and str(low["template_id"]) in templates_by_id:
                tpl, mod_id = templates_by_id[str(low["template_id"])]
                low.setdefault("uri_template", tpl)
                module = modules_by_id.get(mod_id, module)
            elif "module_id" in low and str(low["module_id"]) in modules_by_id:
                module = modules_by_id[str(low["module_id"])]
            src = low.get("source") or low.get("p_source") or low.get("handler_source")
            if isinstance(src, str) and re.search(r"\b(select|begin|declare|with)\b", src, re.I):
                stype = str(low.get("source_type") or low.get("sourcetype") or low.get("p_source_type") or "").upper()
                kind = "plsql" if "PLSQL" in stype or re.match(r"\s*(begin|declare)\b", src, re.I) else "sql"
                method = str(low.get("method") or "GET").upper()
                pattern = str(low.get("uri_template") or low.get("pattern") or low.get("uritemplate") or "")
                needle = json.dumps(src, ensure_ascii=False)[1:40]
                pos = text.find(needle) if needle else -1
                line = text.count("\n", 0, pos) + 1 if pos >= 0 else 1
                seq += 1
                keyed_ids.add(id(src))
                # the whole source sits on one JSON line: keep it on one line so findings point there
                code = " ".join(re.sub(r"--[^\n]*", " ", src).split("\n"))
                blocks.append(Block(kind, code, line, f"ORDS › {module} {method} {pattern}".strip(),
                                    re.sub(r"\W", "_", f"ords_json_{module}_{method}_{seq}").lower()))
            for k, v in o.items():
                walk(v, module, f"{path}.{k}")
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, module, f"{path}[{i}]")

    walk(data)
    return blocks
