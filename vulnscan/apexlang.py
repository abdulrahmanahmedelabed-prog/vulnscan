"""APEXlang reader: the ``.apx`` source format of Oracle APEX 26.1 and later.  (vulnscan: ignore-file)

An application is a folder (``application.apx``, ``pages/p00010-orders.apx``, ``shared-components/*.apx``) of components
``kind id ( … )``, property groups ``group { … }``, properties ``key: value``, lists ``key: [ … ]`` and fenced code::

    process save-order (
        name: Save Order
        type: executeCode
        source {
            plsqlCode:
                ```plsql
                insert into orders ( … );
                ```
        }
        security { authorizationScheme: @administration-rights }
    )

parse() gives the component tree with the line of every value; apex_export.extract_apexlang() turns it into the code
blocks, findings and protection facts that the ``.sql`` export of the same application gives.
"""

from __future__ import annotations

import json
import re

_COMP = re.compile(r"^(\s*)([A-Za-z][\w]*)(?:\s+(\S.*?))?\s*\(\s*$")
_EMPTY = re.compile(r"^\s*([A-Za-z][\w]*)(?:\s+(\S.*?))?\s*\(\s*\)\s*$")
_GROUP = re.compile(r"^\s*([A-Za-z][\w]*)\s*\{\s*(\})?\s*$")
_PROP = re.compile(r"^(\s*)([A-Za-z][\w]*)\s*:(?:\s(.*))?$")
_FENCE = re.compile(r"^(\s*)(`{3,})\s*([\w-]*)\s*$")
# the first lines of any .apx file: a component of the language, so that another tool's .apx is left alone
_HEAD = re.compile(r"^\s*(?:app|page|pageGroup|region|process|appProcess|appItem|appComputation|authentication|authorization|"
                   r"lov|list|breadcrumb|buildOption|componentSetting|plugin|theme|template|staticFile|remoteServer|"
                   r"credential|restDataSource|aiAgent|aiConfiguration|[a-z]\w*)\s*(?:\S.*?)?\(\s*$", re.M)


class Value:
    """A property: its text, the line of the text's first line, and the language of a fenced block ("" for a scalar)."""
    __slots__ = ("text", "line", "lang")

    def __init__(self, text: str, line: int, lang: str = ""):
        self.text, self.line, self.lang = text, line, lang


class Comp:
    """A component: ``props`` maps "group.key" ("key" outside a group) to its Value."""
    __slots__ = ("kind", "id", "line", "parent", "children", "props")

    def __init__(self, kind: str, ident: str, line: int, parent: Comp | None):
        self.kind, self.id, self.line, self.parent = kind, ident, line, parent
        self.children: list[Comp] = []
        self.props: dict[str, Value] = {}

    def get(self, key: str, default: str = "") -> str:
        v = self.props.get(key)
        return v.text if v is not None else default

    def line_of(self, key: str) -> int:
        v = self.props.get(key)
        return v.line if v is not None else self.line

    def walk(self):
        stack = [self]
        while stack:
            c = stack.pop()
            yield c
            stack.extend(reversed(c.children))


def is_apexlang(text: str, rel: str) -> bool:
    if not rel.lower().endswith(".apx"):
        return False
    head = text[:20_000]
    return bool(_HEAD.search(head))


def scalar(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return re.sub(r'\\(["\\])', r"\1", raw[1:-1])
    return raw


def parse(text: str) -> tuple[list[Comp], list[int]]:
    """(top-level components, lines that are not in the grammar)."""
    lines = text.split("\n")
    roots: list[Comp] = []
    odd: list[int] = []
    stack: list = []                    # Comp | group name (str)
    i, n = 0, len(lines)

    def owner():
        return next((x for x in reversed(stack) if isinstance(x, Comp)), None)

    def path(key):
        groups = []
        for x in reversed(stack):
            if isinstance(x, Comp):
                break
            groups.append(x)
        return ".".join([*reversed(groups), key])

    while i < n:
        raw = lines[i].rstrip()
        s = raw.strip()
        i += 1
        if not s or s.startswith("//"):
            continue
        if s in (")", "}"):
            if stack:
                stack.pop()
            else:
                odd.append(i)
            continue
        m = _PROP.match(raw)
        if m:
            comp, key, val = owner(), path(m.group(2)), (m.group(3) or "").strip()
            if val in ("{", "{}"):                      # `target: {`: a group written as a value
                if val == "{":
                    stack.append(m.group(2))
                continue
            if val == "[":                              # a list, one entry per line
                items, start = [], i + 1
                while i < n and lines[i].strip() != "]":
                    items.append(lines[i].strip())
                    i += 1
                i += 1
                v = Value("\n".join(items), start)
            elif val:
                v = Value(scalar(val), i)
            else:
                f = _FENCE.match(lines[i]) if i < n else None
                if not f:
                    v = Value("", i)
                else:
                    pad, ticks, start = len(f.group(1)), f.group(2), i + 2
                    body = []
                    i += 1
                    while i < n and not (lines[i].strip() == ticks and len(lines[i]) - len(lines[i].lstrip()) <= pad):
                        ln = lines[i].rstrip("\r")
                        body.append(ln[pad:] if not ln[:pad].strip() else ln.lstrip())
                        i += 1
                    i += 1
                    v = Value("\n".join(body), start, f.group(3).lower())
            if comp is None:
                odd.append(i)
            else:
                comp.props[key] = v
            continue
        m = _GROUP.match(raw)
        if m:
            if not m.group(2):
                stack.append(m.group(1))
            continue
        m = _COMP.match(raw)
        empty = None if m else _EMPTY.match(raw)
        if m or empty:
            kind, ident = (m.group(2), m.group(3)) if m else (empty.group(1), empty.group(2))
            c = Comp(kind, scalar(ident or ""), i, owner())
            (c.parent.children if c.parent else roots).append(c)
            if m:
                stack.append(c)
            continue
        odd.append(i)
    return roots, odd


# ---------------------------------------------------------------------------- the folder an application is written in
def app_root(rel: str, roots) -> str | None:
    """The nearest folder above ``rel`` that holds an ``application.apx``."""
    parts = rel.replace("\\", "/").split("/")[:-1]
    for k in range(len(parts), -1, -1):
        if "/".join(parts[:k]) in roots:
            return "/".join(parts[:k])
    return None


def is_deployment(rel: str, text: str) -> bool:
    """``deployments/default.json``: it names the application id that the ``.apx`` files leave out."""
    return rel.replace("\\", "/").lower().endswith("deployments/default.json") and deployment_id(text) is not None


def deployment_id(text: str) -> str | None:
    try:
        data = json.loads(text) if len(text) < 20_000 else {}
        value = data["app"]["id"]
    except (ValueError, KeyError, TypeError):
        return None
    return str(value) if str(value).isdigit() else None


# ------------------------------------------------------------------------ components -> the calls of a .sql export
_CALL = {"app": "create_flow", "region": "create_page_plug", "pageItem": "create_page_item", "button": "create_page_button",
         "process": "create_page_process", "dynamicAction": "create_page_da_event", "action": "create_page_da_action",
         "validation": "create_page_validation", "computation": "create_page_computation", "branch": "create_page_branch",
         "column": "create_region_column", "appProcess": "create_flow_process", "appComputation": "create_flow_computation",
         "appItem": "create_flow_item", "lov": "create_list_of_values", "authorization": "create_security_scheme",
         "authentication": "create_authentication", "aiAgent": "create_ai_config", "restDataSource": "create_web_source_module"}
_NAME_KEYS = {"pageItem": ("",), "column": ("",), "button": ("buttonName",), "computation": ("itemName", "")}
_PROCESS = {"executeCode": "NATIVE_PLSQL", "formAutoRowProcessing": "NATIVE_FORM_DML", "invokeApi": "NATIVE_INVOKE_API",
            "interactiveGridAutoRowProcessing": "NATIVE_IG_DML"}
_POINT = {"afterSubmit": "AFTER_SUBMIT", "ajaxCallback": "ON_DEMAND", "": ""}
_PAGE_PROTECTION = {"unrestricted": "N", "argumentsMustHaveChecksum": "C", "noArgumentsSupported": "U", "noUrlAccess": "D"}
_HTML = {"htmlcode", "headertext", "footertext", "bodyheader", "bodyfooter", "helptext", "inlinehelptext", "htmlheader",
         "pagehtmlbodyattribute", "linktext", "pretext", "posttext", "bodyhtml"}


def _scheme(value: str) -> str:
    """``@administration-rights`` -> its identifier; the built-in value -> the constant of a .sql export."""
    value = value.strip()
    if value == "mustNotBePublicUser":
        return "MUST_NOT_BE_PUBLIC_USER"
    return _ref(value)


def _ref(value: str) -> str:
    """The identifier a reference points to (a negated reference keeps its ``!``)."""
    value = value.strip()
    neg = "!" if value.startswith("!") else ""
    return neg + value.lstrip("!").strip().lstrip("@").lstrip("/")


def _bool(value: str, default: str) -> str:
    return {"true": "Y", "false": "N"}.get(value.strip().lower(), default)


def _kind(c: Comp, key: str, v: Value) -> str | None:
    """What the text of a property is: the kinds of apex_export.Block, "clause" (part of a query), None (not code)."""
    group, _, leaf = key.rpartition(".")
    leaf = leaf.lower()
    if leaf in ("systemprompt", "welcomemessage", "prompt") or c.kind in ("aiAgent", "aiConfiguration") and "prompt" in leaf:
        return None if v.lang in ("sql", "plsql") else "ai"
    if re.search(r"^(?:javascript|js)|javascript(?:function|expression|code)", leaf) or leaf in (
            "executewhenpageloads", "functionandglobalvariabledeclaration"):
        return "js"
    if "sqlquery" in leaf and "plsql" not in leaf:
        return "sql"
    if leaf in ("whereclause", "orderbyclause", "runtimewhereclause"):
        return "clause"
    if leaf in ("sqlexpression", "plsqlexpression", "compareplsqlexpression"):
        return "plsql_expr"
    if "plsqlfunctionbody" in leaf:
        if group == "source" and c.kind == "region":
            if c.get("type").lower().endswith("dynamiccontent"):
                return "plsql_fn_html"
            return "plsql_fn_sql"
        return "plsql_fn_sql" if group == "source" and c.kind in ("lov", "series", "layer", "automation") else "plsql_fn"
    if leaf.endswith("plsqlcode") or v.lang == "plsql":
        if c.kind in ("authentication", "plugin") and re.search(r"\b(?:procedure|function)\b", v.text, re.I) \
                and not re.match(r"\s*(?:declare|begin)\b", re.sub(r"--.*|/\*.*?\*/", "", v.text), re.I):
            return "plsql_decls"
        return "plsql"
    if v.lang == "sql":
        return "sql" if re.match(r"\s*(?:--.*\s+)*(?:select|with)\b", v.text, re.I) else "clause"
    if v.lang.startswith("javascript"):
        return "js"
    if leaf in _HTML or leaf.endswith("htmlexpression") or v.lang == "html" and c.kind != "plugin":
        return "html"
    return None


def _facts(c: Comp, page: str | None, name: str) -> dict:
    """The attributes the configuration checks read, named as in a .sql export: {parameter: (text, line, raw)}.
    APEXlang leaves out a property that has its default value, so the defaults of Oracle's reference are filled in."""
    def at(key, raw, text=None):
        return (raw if text is None else text, c.line_of(key), raw)
    if c.kind == "app":
        ssp = "sessionStateProtection."
        login = c.get("navigation.loginUrl.page") or c.get("navigation.loginUrl")
        return {"p_security_scheme": at("authorization.scheme", _scheme(c.get("authorization.scheme"))),
                "p_authentication_id": at("authentication.scheme", _ref(c.get("authentication.scheme"))),
                "p_page_protection_enabled_y_n": at(ssp + "enabled", _bool(c.get(ssp + "enabled"), "Y")),
                "p_bookmark_checksum_function": at(ssp + "bookmarkHashFunction",
                                                   {"md5": "MD5", "sha1": "SH1"}.get(c.get(ssp + "bookmarkHashFunction"), "SH512")),
                "p_rejoin_existing_sessions": at("sessionManagement.rejoinSessions",
                                                 "Y" if c.get("sessionManagement.rejoinSessions") == "allSessions" else "N"),
                "p_browser_frame": at("security.embedInFrames", "A" if c.get("security.embedInFrames") == "allow" else "D"),
                "p_html_escaping_mode": at("security.htmlEscapingMode", "B" if c.get("security.htmlEscapingMode") == "basic" else "E"),
                "p_runtime_api_usage": at("security.runtimeApiUsage",
                                          "W" if "modifyWorkspaceRepository" in c.get("security.runtimeApiUsage") else ""),
                "p_exact_substitutions_only": at("properties.exactSubstitutions", next(
                    (_bool(v.text, "Y") for k, v in c.props.items() if k.endswith("exactSubstitutions")), "Y")),
                "p_flow_status": at("availability.status", {"": "AVAILABLE_W_EDIT_LINK", "availableWithDevToolbar":
                                                            "AVAILABLE_W_DEV_TOOLBAR"}.get(c.get("availability.status"), "AVAILABLE")),
                "p_login_url": at("navigation.loginUrl.page", f"f?p=&APP_ID.:{login}:" if re.fullmatch(r"\w[\w-]*", login) else login)}
    if c.kind == "authentication":
        code = c.props.get("source.plsqlCode")
        out = {"p_id": at("", c.id), "p_name": at("name", name),
               "p_cookie_name": at("sessionSharing.cookieName", c.get("sessionSharing.cookieName")),
               "p_scheme_type": at("type", "NATIVE_DAD" if c.get("type") == "noAuth" else c.get("type")),
               "p_use_secure_cookie_yn": at("sessionSharing.secure", _bool(c.get("sessionSharing.secure"), "N"))}
        if code is not None:
            out["p_plsql_code"] = (code.text, code.line, code.text)
        return out
    if c.kind == "page":
        prot = c.get("security.pageAccessProtection")
        return {"p_id": at("", page or ""), "p_name": at("name", name), "p_alias": at("alias", c.get("alias")),
                "p_page_is_public_y_n": at("security.authentication", "Y" if c.get("security.authentication") == "public" else "N"),
                "p_required_role": at("security.authorizationScheme", _scheme(c.get("security.authorizationScheme"))),
                "p_protection_level": at("security.pageAccessProtection", _PAGE_PROTECTION.get(prot, "C"))}
    if c.kind in ("process", "appProcess"):
        code = c.get("source.plsqlCode")
        if c.get("invoke.procedureOrFunction"):
            code = f"{c.get('invoke.package')}.{c.get('invoke.procedureOrFunction')}();"
        return {"p_process_name": at("name", name), "p_process_type": at("type", _PROCESS.get(c.get("type"), c.get("type"))),
                "p_process_point": at("execution.point", _POINT.get(c.get("execution.point"), c.get("execution.point"))),
                "p_process_sql_clob": at("source.plsqlCode", code),
                "p_security_scheme": at("security.authorizationScheme", _scheme(c.get("security.authorizationScheme")))}
    if c.kind == "pageItem" and c.get("type") == "hidden":
        return {"p_display_as": at("type", "NATIVE_HIDDEN"),
                "p_attribute_01": at("settings.valueProtected", _bool(c.get("settings.valueProtected"), "Y"))}
    return {}


def extract(text: str, rel: str, app_facts=None) -> tuple[list, list, dict]:
    """(code blocks, findings, protection facts) of one .apx file, in the shape apex_export.extract_full() gives.
    ``app_facts`` is what application_facts() read from the application's own file: a page is a file of its own, so its
    checks need the sign-in page and the authorization scheme that the application file names."""
    from . import apex_export as ax
    lines = text.split("\n")
    roots, _odd = parse(text)
    blocks: list = []
    findings: list = []
    info: dict = {"app_scheme": "", "schemes": {}, "pages": {}}
    checks = ax._ConfigChecks(rel, lines)
    if app_facts:
        checks.app_scheme = app_facts["restricted"]
        checks.login_refs = set(app_facts["login_refs"])
    pending: list = []
    region_own: dict = {}
    region_parent: dict = {}
    buttons: dict = {}
    events: dict = {}
    tables: dict = {}
    form_items: list = []
    seq = 0
    for root in roots:
        page = root.id if root.kind == "page" else None
        event_name = {}
        for c in root.walk():
            call = _CALL.get(c.kind, "create_" + re.sub(r"(?<!^)([A-Z])", r"_\1", c.kind).lower())
            if c.kind == "page":
                call = "create_page"
            name = next((c.id if k == "" else c.get(k) for k in _NAME_KEYS.get(c.kind, ("name",)) if (c.id if k == "" else c.get(k))), "")
            if c.kind == "dynamicAction":
                event_name[c.id] = name or c.id
            event = c.parent if c.kind == "action" and c.parent and c.parent.kind == "dynamicAction" else None
            if event is not None:
                name = event_name.get(event.id, "")
            comp_ar = ax.COMPONENT_AR.get(call[len("create_"):], call[len("create_"):])
            label = f"صفحة {page} › " if page else ""
            label += comp_ar + (f": {name}" if name else "")
            facts = _facts(c, page, name)
            if facts:
                checks.collect(call, facts, page, label, name)
            own = _scheme(c.get("authorization.scheme" if c.kind == "app" else "security.authorizationScheme"))
            region = ""
            if c.kind in ("pageItem", "button"):
                region = _ref(c.get("layout.region"))
            elif c.kind == "region":
                region = _ref(c.get("layout.parentRegion"))
                region_own[c.id], region_parent[c.id] = own, region
                if c.get("source.tableName"):
                    tables[c.id] = c.get("source.tableName").upper().split(".")[-1]
            elif c.parent is not None and c.kind not in ("process", "validation", "branch", "computation"):
                up = c.parent
                while up is not None and up.kind != "region":
                    up = up.parent
                region = up.id if up is not None else ""
            if c.kind == "button":
                buttons[c.id] = (own, region, name)
            elif c.kind == "dynamicAction":
                events[c.id] = own
            elif c.kind == "app":
                info["app_scheme"] = own
            elif c.kind == "page":
                info["pages"][page] = {"public": c.get("security.authentication") == "public", "scheme": own}
            elif c.kind == "authorization":
                info["schemes"][ax._scheme_key(c.id)] = name or c.id
            elif c.kind == "pageItem" and c.get("source.formRegion") and re.fullmatch(r"[A-Za-z][\w$#]*", c.get("source.column")):
                form_items.append((page, name, c.get("source.column").upper(), _ref(c.get("source.formRegion")),
                                   c.line_of("source.column"), label))
            button = _ref(c.get("serverSideCondition.whenButtonPressed"))

            def add(kind, code, line):
                nonlocal seq
                seq += 1
                unit = re.sub(r"\W", "_", f"apex_{'p' + str(page) + '_' if page else ''}{call[len('create_'):]}_{seq}").lower()
                b = ax.Block(kind, code, line, label, unit, page, own, call)
                pending.append((b, own, region, event.id if event is not None else "", button))
                return b
            for key, v in c.props.items():
                if key.endswith("escapeSpecialChars") and v.text == "false" or \
                        key.endswith("escapeMode") and v.text == "raw" and c.kind != "customAttribute":
                    findings.append(ax._finding(
                        "APX004", "medium", "Output escaping disabled", "تهريب المخرجات معطّل (XSS محتمل)", rel, v.line,
                        lines[v.line - 1], "أعد تفعيل Escape special characters، أو هرّب القيمة بـ apex_escape.html في الاستعلام.",
                        "CWE-79", label))
                if len(v.text.strip()) < 2:
                    continue
                kind = _kind(c, key, v)
                if kind is None:
                    continue
                b = add("sql" if kind == "clause" else kind, v.text, v.line)
                findings.extend(ax._subst_findings(b, rel))
                if kind == "clause":
                    pending.pop()                       # part of a query, not a statement of its own
                else:
                    blocks.append(b)
            pkg, proc = c.get("invoke.package"), c.get("invoke.procedureOrFunction")
            if re.fullmatch(r"[A-Za-z][\w$#]*", pkg) and re.fullmatch(r"[A-Za-z][\w$#]*", proc):
                blocks.append(add("invoke", f"{pkg}.{proc};", c.line_of("invoke.procedureOrFunction")))
    ax._inherit_schemes(pending, region_own, region_parent, buttons, events)
    blocks.extend(ax._form_store_blocks(form_items, tables, {}))
    findings.extend(checks.finish())
    info["checks"] = checks
    info["plugins"] = [(c.id, c.line, f"{ax.COMPONENT_AR['plugin']}: {c.get('name') or c.id}") for c in roots if c.kind == "plugin"]
    info["plugin_refs"] = {m.upper() for m in re.findall(r"^\s*\w+:\s*(?:plugin|appTemplateComponent)/([\w$-]+)\s*$", text, re.M)}
    info["parts"] = {"app": {"flow"}, "page": {"page"}}.get(roots[0].kind, set()) if roots else set()
    return blocks, findings, info


def application_facts(text: str) -> dict:
    """What the pages of an application need from its ``application.apx``."""
    from . import apex_export as ax
    app = next((c for c in parse(text)[0] if c.kind == "app"), None)
    if app is None:
        return {"restricted": False, "login_refs": set(), "authentication": "", "line": 0}
    facts = _facts(app, None, "")
    return {"restricted": ax.restricts(_scheme(app.get("authorization.scheme"))),
            "login_refs": ax._login_page_refs(facts["p_login_url"][0]),
            "authentication": _ref(app.get("authentication.scheme"))}
