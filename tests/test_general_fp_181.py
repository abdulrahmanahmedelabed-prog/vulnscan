"""False positives found in public TypeScript, Python and C# projects (1.8.1), each beside the case that must stay."""
import pytest

from vulnscan.scanner import scan_path


def _sev(tmp_path, name, text, rule):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return sorted({f.severity for f in scan_path(tmp_path, notes=[])[0] if f.rule_id == rule})


CS = """using System.Net.Http;
public class Api {{
    public async Task<string> Get({type} request) {{
        return await new HttpClient().GetStringAsync(request.Target);
    }}
}}
"""


@pytest.mark.parametrize("typ,found", [("DetailsRequest", False), ("HttpRequest", True), ("HttpContext", True)])
def test_csharp_request_by_type(tmp_path, typ, found):
    assert bool(_sev(tmp_path, "Api.cs", CS.format(type=typ), "DF010")) is found


def test_csharp_message_handler_stays(tmp_path):
    src = CS.format(type="FetchCommand").replace(" Get(", " Handle(")
    assert _sev(tmp_path, "Api.cs", src, "DF010")


def test_csharp_event_arguments_are_not_the_command_line(tmp_path):
    src = """using System.IO;
public class P {
    void Clicked(object sender, QueryEventArgs args) { File.ReadAllText(args.Text); }
}
"""
    assert not _sev(tmp_path, "P.cs", src, "DF005")


def test_csharp_stream_reader_of_a_stream(tmp_path):
    src = """using System.IO;
public class P {
    void A(HttpRequest request) { var r = new StreamReader(request.GetRequestStream()); }
    void B(HttpRequest request) { var r = new StreamReader(request.Query["f"]); }
}
"""
    (tmp_path / "P.cs").write_text(src)
    assert {f.line for f in scan_path(tmp_path, notes=[])[0] if f.rule_id == "DF005"} == {4}


def test_python_following_links_of_a_fetched_page(tmp_path):
    crawl = "import requests\ndef go(u):\n    r = requests.get(u, timeout=5)\n    requests.get(r.json()['next'], timeout=5)\n"
    assert not _sev(tmp_path, "c.py", crawl, "DF010")
    # what another server sent is still untrusted everywhere else
    assert _sev(tmp_path, "d.py", "import os, requests\nr = requests.get('https://x', timeout=5)\nos.system(r.text)\n", "DF002")


@pytest.mark.parametrize("head,found", [
    ("import optparse\nparser = optparse.OptionParser()", False), ("import cli as parser", False),
    ("from flask_restful import reqparse\nparser = reqparse.RequestParser()", True),
])
def test_python_command_line_file_names(tmp_path, head, found):
    src = f"{head}\ndef main():\n    a = parser.parse_args()\n    open(a.path, 'w')\n"
    assert bool(_sev(tmp_path, "a.py", src, "DF005")) is found


@pytest.mark.parametrize("name,text,rule,sev", [
    ("a.cs", 'var k = pem.Replace("-----BEGIN PRIVATE KEY-----", "");\n', "SEC001", []),
    ("a.js", 'const k = ["-----BEGIN PRIVATE KEY-----", "' + "MIIEvQIBADANBgkqhkiG9w0BAQEF" * 2 + '"];\n', "SEC001", ["critical"]),
    ("a.js", 'const h = {"x-api-key": "x-api-key"};\n', "SEC004", []),
    ("A.cs", 'public const string API_KEY = "ApiKey";\n', "SEC004", []),
    ("a.js", 'const c = {apiKey: "k3yF0rR3al"};\n', "SEC004", ["high"]),
    ("a.md", '"Password": "password"\n', "SEC004", []), ("a.md", '"Password": "Summer2024"\n', "SEC004", ["high"]),
    ("a.yaml", '"password": "string"\n', "SEC004", []),
    ("a.cs", 'var u = $"amqp://{o.Id}:{o.Secret}@{o.Host}";\n', "SEC006", []),
    ("a.cs", 'var u = "amqp://svc:Tr0ub4dor@mq.corp";\n', "SEC006", ["high"]),
    ("a.ts", "class A { private clientCredentials: Oauth2AuthHeaderProviderCredentials; }\n", "SEC011", []),
])
def test_secret_names_without_a_secret(tmp_path, name, text, rule, sev):
    assert _sev(tmp_path, name, text, rule) == sev


KEY = "AIza" + "SyB1234567890abcdefghijklmnopqrstuv"


def test_firebase_web_key(tmp_path):
    fb = 'const c = {\n  apiKey: "%s",\n  authDomain: "x.firebaseapp.com",\n};\n' % KEY
    assert _sev(tmp_path, "fb.ts", fb, "SEC003") == ["low"]
    assert _sev(tmp_path, "fb.ts", fb, "SEC004") == []                    # one finding for one key
    assert _sev(tmp_path, "fb.ts", f'const apiKey = "{KEY}";\n', "SEC003") == ["critical"]


def test_encoded_text_is_not_a_key(tmp_path):
    import base64
    text = base64.b64encode(b'{"s":"init","n":"Open the page 12","w":[1,2,3],"z":"QxZ"}').decode()
    assert _sev(tmp_path, "p.xml", f"<a>{text}</a>\n", "SEC011") == []


@pytest.mark.parametrize("steps,sev", [
    ("      - uses: actions/labeler@v5\n", []), ("      - uses: actions/checkout@v4\n", ["low"]),
    ("      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n", ["high"]),
])
def test_pull_request_target(tmp_path, steps, sev):
    wf = "on:\n  # pull_request_target runs with secrets\n  pull_request_target:\njobs:\n  a:\n    steps:\n" + steps
    assert _sev(tmp_path, ".github/workflows/a.yml", wf, "CI002") == sev


def test_inner_html_without_a_traced_source(tmp_path):
    assert _sev(tmp_path, "a.js", "export function set(el, v) { el.innerHTML = v; }\n", "INJ004") == ["medium"]


@pytest.mark.parametrize("line,sev", [('os.system("git pull")', "low"), ('os.system("git pull " + b)', "high"),
                                      ('os.system("a" if x else y)', "high")])
def test_fixed_shell_command(tmp_path, line, sev):
    assert _sev(tmp_path, "a.py", f"import os\n{line}\n", "EXE004") == [sev]


@pytest.mark.parametrize("sig,use,found", [
    ("pub fn read(path: &str)", "", False), ("pub fn read(path: String)", "", False),
    ("pub fn read(path: impl AsRef<Path>)", "use axum::Router;\n", False),
    ("async fn read(path: Path<String>)", "use axum::extract::Path;\n", True),
])
def test_rust_parameter_names(tmp_path, sig, use, found):
    src = f"{use}{sig} -> String {{\n    std::fs::read_to_string(path).unwrap()\n}}\n"
    assert bool(_sev(tmp_path, "a.rs", src, "DF005")) is found


@pytest.mark.parametrize("stmt,found", [
    ("insert(users).values(**body)", False), ("db.users.update().where(db.users.c.id == body['id']).values(name=body['n'])", False),
    ("select(users).where(users.c.n == body['n']).offset((body['p'] - 1) * 10)", False),
    ("select(users).where(text('n = ' + body['n']))", True), ("select(users).where(f\"n = {body['n']}\")", True),
    ("'select * from users where n = ' + body['n']", True), ("text(f\"select {body['n']}\")", True),
])
def test_sqlalchemy_expressions_are_bound(tmp_path, stmt, found):
    src = ("from fastapi import FastAPI\nfrom sqlalchemy import insert, select, text\napp = FastAPI()\n"
           f"@app.post('/x')\ndef x(body: dict):\n    q = {stmt}\n    conn.execute(q)\n")
    assert bool(_sev(tmp_path, "a.py", src, "DF004")) is found


def test_what_the_operator_chooses(tmp_path):
    """A model file, a program and a plug-in named on the command line; a shell command stays reported."""
    src = ("import sys, os, importlib, subprocess, pickle\np = sys.argv[1]\npickle.load(open(p, 'rb'))\n"
           "subprocess.run([p, '-v'])\nimportlib.import_module(p)\nos.system('ls ' + p)\n")
    (tmp_path / "a.py").write_text(src)
    assert {f.rule_id for f in scan_path(tmp_path, notes=[])[0] if f.rule_id.startswith("DF")} == {"DF002"}


@pytest.mark.parametrize("name,text,rule,sev", [
    ("messages/de.json", '"password": "Passwort",\n', "SEC004", []), ("messages/de.json", '"password": "Hunter2024",\n', "SEC004", ["high"]),
    ("a.ts", "const s = { apiKey: 'apiKeyAuth' };\n", "SEC004", []),
    ("a.json", '{"BIOSDirectoryTableOffsetFamily17hModels30h3FhGeneral": 4279664640}\n', "SEC011", []),
    ("a.js", "toast('Delete failed: ' + e.message);\n", "INJ002", []), ("a.js", "q('DELETE FROM t WHERE id=' + id);\n", "INJ002", ["high"]),
    ("a.js", "throw new Error('new Function() blocked');\n", "EXE002", []), ("a.js", "new Function(code)();\n", "EXE002", ["high"]),
])
def test_words_that_look_dangerous(tmp_path, name, text, rule, sev):
    assert _sev(tmp_path, name, text, rule) == sev


@pytest.mark.parametrize("name,line,found", [
    ("a.py", "subprocess.call(p, shell=True)", True), ("a.py", "subprocess.run(['sh', '-c', p])", True),
    ("a.py", "subprocess.run([p, 'x'])", False),
    ("a.js", "spawn(p, ['-v'])", False), ("a.js", "spawn(p, ['-v'], {shell: true})", True), ("a.js", "spawn('sh', ['-c', p])", True),
])
def test_program_named_by_the_operator(tmp_path, name, line, found):
    head = "import subprocess, os\np = os.environ['TOOL']\n" if name == "a.py" else \
        "const { spawn } = require('child_process');\nconst p = process.env.TOOL;\n"
    (tmp_path / name).write_text(head + line + "\n")
    assert bool([f for f in scan_path(tmp_path, notes=[])[0] if f.rule_id in ("DF002", "DF003", "DF009")]) is found


def test_rust_member_named_url(tmp_path):
    src = "impl C {\n    fn health(&self) {\n        reqwest::blocking::get(self.url(\"/healthz\"));\n    }\n}\n"
    assert not _sev(tmp_path, "a.rs", src, "DF010")


def test_a_wrapper_named_parse_args(tmp_path):
    src = "import argparse\ndef parse_args():\n    return argparse.ArgumentParser().parse_args()\n\ndef main():\n    a = parse_args()\n    open(a.f)\n"
    assert not _sev(tmp_path, "a.py", src, "DF005")


def test_a_map_is_not_a_function_of_the_same_name(tmp_path):
    src = """import { Router } from 'express'
async function get(url: string) { return fetch(url) }
const inFlight = new Map()
export function reg(app: Router) {
  app.get('/x/:id', async (req, res) => {
    res.json(await inFlight.get(req.params.id))
  })
  app.get('/y', async (req, res) => {
    res.json(await get(req.query.u))
  })
}
"""
    (tmp_path / "hub.ts").write_text(src)
    assert {f.line for f in scan_path(tmp_path, notes=[])[0] if f.rule_id == "DF010"} == {9}


@pytest.mark.parametrize("folder,kind", [("Src/Zoom.UnitTests", "test"), ("Api.Testing.End2End", "test"), ("Api.Client", None),
                                         ("latest.tests.d", None)])
def test_dotnet_test_projects(folder, kind):
    from vulnscan.scanner import path_kind
    assert path_kind(f"{folder}/Data/a.json") == kind


@pytest.mark.parametrize("name,text,rule", [
    ("appveyor.yml", "    secure: UBKXVuF4UwMea9mcl8hGLaHxOTBu3GNgzPvuEUWIzU+Nf6a8eTtB\n", "SEC011"),
    ("C.cs", 'public const string ClientSecret = "client_secret";\n', "SEC004"), ("a.json", '"password": "REQUIRED"\n', "SEC004"),
])
def test_encrypted_values_and_field_names(tmp_path, name, text, rule):
    assert _sev(tmp_path, name, text, rule) == []


@pytest.mark.parametrize("name,text,rule,found", [
    ("a.py", "class A:\n    def go(self, f):\n        return self.yaml.load(f)\n", "DES002", False),
    ("a.py", "import yaml\ndef go(f):\n    return yaml.load(f)\n", "DES002", True),
    ("a.js", "const u = window.location.pathname;\nfetch(u);\n", "DF010", False),
    ("a.js", "const u = window.location.hash;\nel.innerHTML = u;\n", "DF013", True),
    ("a.js", "app.get('/x', (req, res) => { this.bash.execute(req.query.a); });\n", "DF004", False),
    ("a.js", "app.get('/x', (req, res) => { pool.execute(req.query.a); });\n", "DF004", True),
    ("a.py", "@app.route('/b/<i>')\ndef b(i):\n    requests.get(f\"{cfg['URL']}/book/{i}\")\n", "DF010", False),
    ("a.py", "@app.route('/b/<i>')\ndef b(i):\n    requests.get(f\"{i}/book/1\")\n", "DF010", True),
    ("a.py", "@app.route('/b/<i>')\ndef b(i):\n    requests.get(f\"{cfg['URL']}{i}\")\n", "DF010", True),
])
def test_receivers_and_addresses(tmp_path, name, text, rule, found):
    assert bool(_sev(tmp_path, name, ("import requests\n" if "requests" in text else "") + text, rule)) is found


@pytest.mark.parametrize("url,found", [("`/api/items/${n}`", False), ("`/${n}`", True), ("'/api/' + n", False), ("n + '/api'", True)])
def test_a_path_of_the_site_itself(tmp_path, url, found):
    src = f"app.get('/x', async (req, res) => {{\n  const n = req.query.n;\n  await fetch({url});\n}});\n"
    assert bool(_sev(tmp_path, "a.js", src, "DF010")) is found


def test_inner_html_with_page_input_stays_high(tmp_path):
    page = "<script>\nout.innerHTML = %s;\n</script>\n"
    assert _sev(tmp_path, "a.html", page % "labels.help", "INJ004") == ["medium"]
    assert _sev(tmp_path, "a.html", page % "decodeURI(location.hash)", "INJ004") == ["high"]
