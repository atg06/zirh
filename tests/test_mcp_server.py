"""OZ-037: MCP sunucu modu - gercek surec uzerinden stdio JSON-RPC el sikismasi, araclar ve guvenlik."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

VULN_WORKFLOW = """on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: someorg/some-action@main
"""
# Sahte anahtar: kaynakta bitisik yazilmaz (kendi taramasina takilmasin).
FAKE_KEY = "sk-" + "ant-" + "api03-" + "Zx8Kq2LmP9vR4tW7yB1n6hD3fG5jK0sA2eU8iO4p6rT1uV9wX3yZ5aB7cD9e1gH3jK5mN7pQ9rS1tU3vA"


class Client:
    def __init__(self, *args, cwd=None):
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        self.p = subprocess.Popen(
            [sys.executable, "-m", "zirh.mcp_server", *map(str, args)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=str(cwd or ROOT), env=env)
        self._id = 0

    def raw(self, data: bytes):
        self.p.stdin.write(data)
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        assert line.endswith(b"\n")
        return json.loads(line)

    def request(self, method, params=None):
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        resp = self.raw(json.dumps(msg).encode() + b"\n")
        assert resp["id"] == self._id
        return resp

    def notify(self, method):
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}).encode() + b"\n")
        self.p.stdin.flush()

    def handshake(self):
        r = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                        "clientInfo": {"name": "t", "version": "0"}})
        self.notify("notifications/initialized")
        return r

    def call(self, name, **args):
        r = self.request("tools/call", {"name": name, "arguments": args})
        return r["result"]

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=10)
        err = self.p.stderr.read().decode()
        self.p.stdout.close()
        self.p.stderr.close()
        return err


@pytest.fixture
def client(tmp_path):
    (tmp_path / "root").mkdir()
    c = Client("--root", tmp_path / "root")
    c.root = tmp_path / "root"
    c.handshake()
    yield c
    c.close()


def test_handshake_and_protocol_version():
    """OZ-037: initialize 2025-06-18 ile yanit verir; bilinmeyen surumde desteklenen surum doner."""
    c = Client()
    r = c.handshake()["result"]
    assert r["protocolVersion"] == "2025-06-18"
    assert r["serverInfo"]["name"] == "zirh" and "tools" in r["capabilities"]
    assert c.request("ping")["result"] == {}
    older = c.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}})
    assert older["result"]["protocolVersion"] == "2024-11-05"
    future = c.request("initialize", {"protocolVersion": "2099-01-01", "capabilities": {}})
    assert future["result"]["protocolVersion"] == "2025-06-18"
    assert c.close() == ""


def test_unknown_method_and_notifications(client):
    """OZ-037: bilinmeyen metot -32601; bildirimlere yanit verilmez."""
    assert client.request("no/such/method")["error"]["code"] == -32601
    client.notify("notifications/whatever")
    assert client.request("ping")["result"] == {}   # sirada ekstra yanit yok


def test_tools_list_has_schemas(client):
    """OZ-037: tools/list dort araci inputSchema ile listeler."""
    tools = {t["name"]: t for t in client.request("tools/list")["result"]["tools"]}
    assert set(tools) == {"scan_path", "scan_content", "list_rules", "explain_rule"}
    for t in tools.values():
        assert t["inputSchema"]["type"] == "object"
        assert t["annotations"]["readOnlyHint"] is True
    assert tools["scan_path"]["inputSchema"]["required"] == ["path"]


def test_scan_content_finds_vulnerable_workflow(client):
    """OZ-037: scan_content bellekte zafiyetli workflow'u tarar, diske yazmaz."""
    res = client.call("scan_content", filename=".github/workflows/ci.yml", content=VULN_WORKFLOW)
    assert res["isError"] is False
    data = res["structuredContent"]
    assert json.loads(res["content"][0]["text"]) == data
    ids = {f["template_id"] for f in data["findings"]}
    assert "gha-pwn-request-checkout" in ids and "gha-unpinned-action" in ids
    assert not list(client.root.iterdir())
    only_high = client.call("scan_content", filename=".github/workflows/ci.yml", content=VULN_WORKFLOW,
                            min_severity="high")["structuredContent"]
    assert only_high["findings"] and all(f["severity"] in ("high", "critical") for f in only_high["findings"])


def test_secret_is_masked(client):
    """OZ-037: sirlar maskeli doner (hem scan_content hem scan_path)."""
    src = f'const c = new Anthropic({{ apiKey: "{FAKE_KEY}" }});\n'
    res = client.call("scan_content", filename="agent.ts", content=src)
    assert res["structuredContent"]["findings"]
    assert FAKE_KEY not in json.dumps(res) and FAKE_KEY[:30] not in json.dumps(res)
    (client.root / "agent.ts").write_text(src, encoding="utf-8")
    res = client.call("scan_path", path="agent.ts")
    assert res["structuredContent"]["findings"]
    assert FAKE_KEY[:30] not in json.dumps(res)


def test_scan_path_inside_root(client):
    """OZ-037: scan_path kok icindeki dosya ve dizini tarar; yollar kok-goreli."""
    wf = client.root / "sub" / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(VULN_WORKFLOW, encoding="utf-8")
    d = client.call("scan_path", path="sub")["structuredContent"]
    assert d["findings"] and all(f["path"].startswith("sub/") for f in d["findings"])
    f = client.call("scan_path", path=str(wf / "ci.yml"), tags=["supply-chain"])["structuredContent"]
    assert f["findings"] and all(x["path"] == "sub/.github/workflows/ci.yml" for x in f["findings"])
    assert client.call("scan_path", path=".")["structuredContent"]["findings"]


def test_scan_path_rejects_escapes(client, tmp_path):
    """OZ-037: kok disi (../, mutlak yol, symlink) reddedilir."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "ci.yml").write_text(VULN_WORKFLOW, encoding="utf-8")
    (client.root / "link").symlink_to(outside, target_is_directory=True)
    (client.root / "flink.yml").symlink_to(outside / "ci.yml")
    for bad in ["../outside", "../outside/ci.yml", "sub/../../outside", str(outside), str(outside / "ci.yml"),
                "link", "link/ci.yml", "flink.yml", "/etc/passwd", "/"]:
        res = client.call("scan_path", path=bad)
        assert res["isError"] is True, bad
        assert "outside the allowed root" in res["content"][0]["text"], bad
    # dizin taramasi icindeki symlink izlenmez
    (client.root / "ok.yml").write_text("a: 1\n", encoding="utf-8")
    d = client.call("scan_path", path=".")
    assert d["isError"] is False and d["structuredContent"]["findings"] == []


def test_invalid_input_is_tool_error_without_traceback(client):
    """OZ-037: gecersiz arguman isError:true; traceback sizmaz."""
    for name, args in [("scan_path", {}), ("scan_path", {"path": 5}), ("scan_path", {"path": "x\x00y"}),
                       ("scan_path", {"path": "nope.txt"}), ("scan_path", {"path": ".", "min_severity": "x"}),
                       ("scan_content", {"filename": "a", "content": 1}), ("scan_content", {"filename": "a"}),
                       ("list_rules", {"file_type": "nope"}), ("explain_rule", {"id": "no-such-rule"}),
                       ("scan_path", {"path": ".", "extra": 1})]:
        res = client.call(name, **args)
        assert res["isError"] is True, (name, args)
        assert "Traceback" not in res["content"][0]["text"]
    r = client.request("tools/call", {"name": "nope", "arguments": {}})
    assert r["error"]["code"] == -32602
    assert client.request("tools/call", {"arguments": {}})["error"]["code"] == -32602


def test_malformed_json_gives_parse_error(client):
    """OZ-037: bozuk JSON -32700, sunucu calismaya devam eder."""
    r = client.raw(b'{"jsonrpc": "2.0", "id": 1, "method": \n')
    assert r["error"]["code"] == -32700 and r["id"] is None
    r = client.raw(b"\xff\xfe not utf8\n")
    assert r["error"]["code"] == -32700
    r = client.raw(b'[1,2]\n')
    assert r["error"]["code"] == -32600
    r = client.raw(b'{"jsonrpc":"1.0","id":1,"method":"ping"}\n')
    assert r["error"]["code"] == -32600
    assert client.request("ping")["result"] == {}


def test_large_content_rejected(client):
    """OZ-037: 2 MiB ustu icerik reddedilir; sinirda kabul edilir."""
    big = "a: 1\n" * (2 * 1024 * 1024 // 5 + 10)
    res = client.call("scan_content", filename="big.yml", content=big)
    assert res["isError"] is True and "larger than 2 MiB" in res["content"][0]["text"]
    ok = client.call("scan_content", filename="small.yml", content="a: 1\n")
    assert ok["isError"] is False and ok["structuredContent"]["findings"] == []


def test_list_and_explain_rules(client):
    """OZ-037: list_rules suzer; explain_rule aciklama, cozum ve ornekleri dondurur."""
    allr = client.call("list_rules")["structuredContent"]
    assert allr["count"] == len(allr["rules"]) > 50
    docker = client.call("list_rules", file_type="dockerfile")["structuredContent"]
    assert 0 < docker["count"] < allr["count"]
    assert all("dockerfile" in r["file_types"] for r in docker["rules"])
    tagged = client.call("list_rules", tags=["supply-chain"])["structuredContent"]
    assert tagged["count"] and all("supply-chain" in r["tags"] for r in tagged["rules"])
    ex = client.call("explain_rule", id="gha-unpinned-action")["structuredContent"]
    assert ex["description"] and ex["remediation"] and ex["references"]
    assert ex["examples"]["vulnerable"]["content"] and ex["examples"]["safe"]["content"]
    typo = client.call("explain_rule", id="gha-unpinned-actio")
    assert typo["isError"] and "gha-unpinned-action" in typo["content"][0]["text"]


def test_server_is_read_only_and_offline():
    """OZ-037: sunucu kaynak kodunda dosya yazma, ag ve komut calistirma yok."""
    src = (ROOT / "zirh" / "mcp_server.py").read_text(encoding="utf-8")
    for banned in ("socket", "urllib", "http.client", "subprocess", "os.system", "shutil", "tempfile",
                   "os.remove", "os.unlink", "write_text", "write_bytes", "open("):
        assert banned not in src, banned


def test_example_mcp_configs_pass_zirh(tmp_path):
    """OZ-037: docs/MCP.md'deki ornek yapilandirmalar Zirh'in kendi kurallarindan temiz gecer."""
    import re
    from zirh.scanner import scan_paths
    from zirh.template import load_templates
    doc = (ROOT / "docs" / "MCP.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```json\n(.*?)```", doc, re.S)
    assert len(blocks) >= 3
    for i, b in enumerate(blocks):
        json.loads(b)
        d = tmp_path / f"c{i}"
        d.mkdir()
        (d / ".mcp.json").write_text(b, encoding="utf-8")
    res = scan_paths([str(tmp_path)], load_templates(), jobs=1)
    assert [f.template_id for f in res.findings] == []
