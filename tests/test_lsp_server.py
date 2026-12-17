"""OZ-041: editor entegrasyonu - gercek surec uzerinden Content-Length cerceveli LSP oturumu."""
import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

FAKE_KEY = "sk-" + "ant-" + "api03-" + "Zx8Kq2LmP9vR4tW7yB1n6hD3fG5jK0sA2eU8iO4p6rT1uV9wX3yZ5aB7cD9e1gH3jK5mN7pQ9rS1tU3vA"

VULN_WORKFLOW = """on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: someorg/some-action@main
      - run: echo token=%s
""" % FAKE_KEY

SIMPLE_CHECKOUT = """on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo ok
"""

HIDDEN = "normal rules\nbe helpful\u200b and kind\n"


class LspClient:
    def __init__(self, init_options=None):
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        self.p = subprocess.Popen([sys.executable, "-m", "zirh", "lsp"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(ROOT), env=env)
        self.q = queue.Queue()
        self.raw_out = []
        self._id = 0
        threading.Thread(target=self._pump, daemon=True).start()
        self.init_options = init_options or {}

    def _pump(self):
        out = self.p.stdout
        while True:
            length = None
            while True:
                line = out.readline()
                if not line:
                    self.q.put(None)
                    return
                if line in (b"\r\n", b"\n"):
                    break
                k, _, v = line.partition(b":")
                if k.strip().lower() == b"content-length":
                    length = int(v)
            body = out.read(length)
            self.raw_out.append(body)
            self.q.put(json.loads(body))

    def write(self, data: bytes):
        self.p.stdin.write(data)
        self.p.stdin.flush()

    def send(self, obj):
        body = json.dumps(obj).encode()
        self.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)

    def request(self, method, params=None):
        self._id += 1
        self.send({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}})
        return self.wait(lambda m: m.get("id") == self._id)

    def notify(self, method, params=None):
        self.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def wait(self, pred, timeout=20):
        while True:
            try:
                m = self.q.get(timeout=timeout)
            except queue.Empty:
                raise AssertionError("timeout waiting for server message")
            assert m is not None, "server closed stdout"
            if pred(m):
                return m

    def diagnostics(self, uri, timeout=20):
        m = self.wait(lambda m: m.get("method") == "textDocument/publishDiagnostics"
                      and m["params"]["uri"] == uri, timeout)
        return m["params"]

    def start(self, root=None):
        params = {"processId": None, "capabilities": {}, "initializationOptions": self.init_options}
        if root:
            params["workspaceFolders"] = [{"uri": Path(root).as_uri(), "name": "w"}]
        r = self.request("initialize", params)
        self.notify("initialized")
        return r

    def open(self, uri, text, lang="yaml", version=1):
        self.notify("textDocument/didOpen", {"textDocument": {
            "uri": uri, "languageId": lang, "version": version, "text": text}})

    def stop(self):
        try:
            if self.p.poll() is None:
                self.p.kill()
        finally:
            for s in (self.p.stdin, self.p.stdout, self.p.stderr):
                s.close()
            self.p.wait()


@pytest.fixture
def lsp(tmp_path):
    c = LspClient()
    yield c
    c.stop()


def _uri(tmp_path, rel):
    return (tmp_path / rel).as_uri()


def test_initialize_capabilities(lsp, tmp_path):
    r = lsp.start(tmp_path)["result"]
    caps = r["capabilities"]
    assert caps["textDocumentSync"]["change"] == 1 and caps["textDocumentSync"]["openClose"]
    assert caps["hoverProvider"] is True
    assert "quickfix" in caps["codeActionProvider"]["codeActionKinds"]
    assert r["serverInfo"]["name"] == "zirh"


def test_diagnostics_positions_and_masking(lsp, tmp_path):
    lsp.start(tmp_path)
    uri = _uri(tmp_path, ".github/workflows/ci.yml")
    lsp.open(uri, VULN_WORKFLOW)
    params = lsp.diagnostics(uri)
    diags = params["diagnostics"]
    assert diags and all(d["source"] == "zirh" for d in diags)
    by = {d["code"]: d for d in diags}
    assert "gha-checkout-persist-credentials" in by
    d = by["gha-checkout-persist-credentials"]
    lines = VULN_WORKFLOW.split("\n")
    line = d["range"]["start"]["line"]
    assert "actions/checkout" in lines[line]                      # 0-based LSP line
    assert d["range"]["start"]["character"] == len(lines[line]) - len(lines[line].lstrip())
    assert d["range"]["end"]["character"] == len(lines[line].rstrip())
    assert d["severity"] in (1, 2, 3, 4)
    assert "\n" in d["message"] and params["version"] == 1
    sev = {x["severity"] for x in diags}
    assert 1 in sev                                               # the pull_request_target / secret rules
    # the secret is never echoed back, in any message the server sent
    assert not any(FAKE_KEY.encode() in b or FAKE_KEY[:20].encode() in b for b in lsp.raw_out)


def test_severity_mapping_unit():
    from zirh.lsp_server import SEVERITY_MAP
    assert SEVERITY_MAP == {"critical": 1, "high": 1, "medium": 2, "low": 3, "info": 4}


def test_utf16_columns():
    from zirh.lsp_server import _range, u16
    assert u16("a\U0001F600b") == 4
    r = _range(0, ["  \U0001F600 x  "])
    assert r["start"]["character"] == 2 and r["end"]["character"] == 2 + 2 + 2


def test_code_action_persist_credentials_edit(lsp, tmp_path):
    lsp.start(tmp_path)
    uri = _uri(tmp_path, ".github/workflows/ci.yml")
    lsp.open(uri, SIMPLE_CHECKOUT)
    diags = lsp.diagnostics(uri)["diagnostics"]
    d = next(x for x in diags if x["code"] == "gha-checkout-persist-credentials")
    line = d["range"]["start"]["line"]
    acts = lsp.request("textDocument/codeAction", {
        "textDocument": {"uri": uri}, "range": d["range"],
        "context": {"diagnostics": [d]}})["result"]
    fix = next(a for a in acts if a["kind"] == "quickfix" and "gha-checkout-persist-credentials" in a["title"]
               and "edit" in a and "ignore" not in a["title"])
    edits = fix["edit"]["changes"][uri]
    # apply the edit(s) like an editor would and compare with the expected document
    lines = SIMPLE_CHECKOUT.split("\n")
    e = edits[0]
    assert len(edits) == 1 and e["range"]["start"]["line"] == line + 1
    new = lines[:e["range"]["start"]["line"]] + e["newText"].split("\n")[:-1] + lines[e["range"]["end"]["line"]:]
    assert "\n".join(new) == SIMPLE_CHECKOUT.replace(
        "      - uses: actions/checkout@v4\n",
        "      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n")
    # the server did not write anything
    assert not (tmp_path / ".github").exists()


def test_ignore_action_and_hidden_unicode_not_ignorable(lsp, tmp_path):
    lsp.start(tmp_path)
    uri = _uri(tmp_path, ".github/workflows/ci.yml")
    lsp.open(uri, SIMPLE_CHECKOUT)
    d = next(x for x in lsp.diagnostics(uri)["diagnostics"] if x["code"] == "gha-checkout-persist-credentials")
    acts = lsp.request("textDocument/codeAction", {
        "textDocument": {"uri": uri}, "range": d["range"], "context": {"diagnostics": [d]}})["result"]
    ign = next(a for a in acts if a["title"].startswith("Zirh: ignore"))
    e = ign["edit"]["changes"][uri][0]
    assert e["newText"] == "      # zirh-ignore: gha-checkout-persist-credentials\n"
    assert e["range"]["start"] == e["range"]["end"] == {"line": d["range"]["start"]["line"], "character": 0}

    uri2 = _uri(tmp_path, "CLAUDE.md")
    lsp.open(uri2, HIDDEN, lang="markdown")
    diags = lsp.diagnostics(uri2)["diagnostics"]
    hid = [x for x in diags if x["range"]["start"]["line"] == 1]
    assert any(x["code"] == "agent-hidden-unicode" for x in hid), diags
    acts = lsp.request("textDocument/codeAction", {
        "textDocument": {"uri": uri2}, "range": hid[0]["range"], "context": {"diagnostics": hid}})["result"]
    assert not any("ignore" in a["title"].lower() for a in acts)


def test_hover_has_description_and_fix(lsp, tmp_path):
    lsp.start(tmp_path)
    uri = _uri(tmp_path, ".github/workflows/ci.yml")
    lsp.open(uri, SIMPLE_CHECKOUT)
    d = next(x for x in lsp.diagnostics(uri)["diagnostics"] if x["code"] == "gha-checkout-persist-credentials")
    h = lsp.request("textDocument/hover", {
        "textDocument": {"uri": uri},
        "position": {"line": d["range"]["start"]["line"], "character": d["range"]["start"]["character"] + 1}})["result"]
    assert h["contents"]["kind"] == "markdown"
    assert "gha-checkout-persist-credentials" in h["contents"]["value"]
    assert "persist" in h["contents"]["value"]
    none = lsp.request("textDocument/hover", {"textDocument": {"uri": uri},
                                              "position": {"line": 0, "character": 0}})["result"]
    assert none is None


def test_did_change_debounce_and_stale_cancel(lsp, tmp_path):
    lsp.start(tmp_path)
    uri = _uri(tmp_path, ".github/workflows/ci.yml")
    lsp.open(uri, SIMPLE_CHECKOUT)
    lsp.diagnostics(uri)
    fixed = SIMPLE_CHECKOUT.replace("checkout@v4\n", "checkout@v4\n        with:\n          persist-credentials: false\n")
    lsp.notify("textDocument/didChange", {"textDocument": {"uri": uri, "version": 2},
                                          "contentChanges": [{"text": SIMPLE_CHECKOUT + "\n"}]})
    lsp.notify("textDocument/didChange", {"textDocument": {"uri": uri, "version": 3},
                                          "contentChanges": [{"text": fixed}]})
    p = lsp.diagnostics(uri)
    assert p["version"] == 3      # version 2 was cancelled by the debounce
    assert not any(x["code"] == "gha-checkout-persist-credentials" for x in p["diagnostics"])
    lsp.notify("textDocument/didClose", {"textDocument": {"uri": uri}})
    assert lsp.diagnostics(uri)["diagnostics"] == []


def test_repo_config_only_when_trusted(tmp_path):
    (tmp_path / ".zirh.yml").write_text("disable:\n  - gha-checkout-persist-credentials\n")
    uri = _uri(tmp_path, ".github/workflows/ci.yml")
    for trust, expect in ((False, True), (True, False)):
        c = LspClient({"trustRepoConfig": trust})
        try:
            c.start(tmp_path)
            c.open(uri, SIMPLE_CHECKOUT)
            codes = {d["code"] for d in c.diagnostics(uri)["diagnostics"]}
            assert ("gha-checkout-persist-credentials" in codes) is expect
        finally:
            c.stop()


def test_turkish_language(tmp_path):
    c = LspClient({"lang": "tr"})
    try:
        c.start(tmp_path)
        uri = _uri(tmp_path, ".github/workflows/ci.yml")
        c.open(uri, SIMPLE_CHECKOUT)
        d = next(x for x in c.diagnostics(uri)["diagnostics"] if x["code"] == "gha-checkout-persist-credentials")
        assert d["message"]
    finally:
        c.stop()


def test_malformed_frames_do_not_kill_the_server(lsp, tmp_path):
    lsp.write(b"this is not a header\r\n\r\n")                       # garbage
    lsp.write(b"Content-Length: abc\r\n\r\n")                       # bad length
    assert lsp.wait(lambda m: "error" in m)["error"]["code"] == -32700
    bad = b"{not json"
    lsp.write(b"Content-Length: %d\r\n\r\n" % len(bad) + bad)       # invalid JSON body
    assert lsp.wait(lambda m: "error" in m)["error"]["code"] == -32700
    lsp.send([1, 2])                                                # batch / non-object
    assert lsp.wait(lambda m: "error" in m)["error"]["code"] == -32600
    lsp.send({"jsonrpc": "2.0", "id": 99, "method": "textDocument/hover", "params": {}})
    assert lsp.wait(lambda m: m.get("id") == 99)["error"]["code"] == -32002   # before initialize
    r = lsp.start(tmp_path)                                         # still alive and usable
    assert "capabilities" in r["result"]
    lsp.send({"jsonrpc": "2.0", "id": 100, "method": "no/such", "params": {}})
    assert lsp.wait(lambda m: m.get("id") == 100)["error"]["code"] == -32601
    lsp.notify("no/such/notification")                              # ignored silently
    lsp.notify("textDocument/didOpen", {"textDocument": {"uri": 5}})   # invalid params: no crash
    assert lsp.request("shutdown")["result"] is None


def test_shutdown_exit(tmp_path):
    c = LspClient()
    try:
        c.start(tmp_path)
        assert c.request("shutdown")["result"] is None
        c.notify("exit")
        assert c.p.wait(timeout=15) == 0
    finally:
        c.stop()


def test_exit_without_shutdown_is_error_code(tmp_path):
    c = LspClient()
    try:
        c.start(tmp_path)
        c.notify("exit")
        assert c.p.wait(timeout=15) == 1
    finally:
        c.stop()


def test_cli_help():
    r = subprocess.run([sys.executable, "-m", "zirh", "lsp", "--help"], capture_output=True, text=True,
                       cwd=str(ROOT), env=dict(os.environ, PYTHONPATH=str(ROOT)))
    assert r.returncode == 0 and "language server" in r.stdout.lower()
