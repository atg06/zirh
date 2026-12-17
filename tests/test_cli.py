import json
import os

import pytest

VULN_WF = ("on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
           "      - uses: actions/checkout@v4\n        with:\n"
           "          ref: ${{ github.event.pull_request.head.sha }}\n")


def test_clean_repo_exit_0(write, tmp_path, run_cli):
    """OZ-003: temiz depo çıkış kodu 0."""
    write("README.md", "# hello\n")
    code, out, _ = run_cli("scan", tmp_path, "--no-color")
    assert code == 0 and "0 finding(s)" in out


def test_findings_exit_1_and_fail_on(write, tmp_path, run_cli):
    """OZ-003: bulgu varken çıkış kodu 1 ve fail-on eşiği."""
    write(".github/workflows/ci.yml", VULN_WF)
    assert run_cli("scan", tmp_path)[0] == 1
    assert run_cli("scan", tmp_path, "--fail-on", "none")[0] == 0
    assert run_cli("scan", tmp_path, "--fail-on", "critical")[0] == 1


def test_missing_path_exit_2(run_cli, tmp_path):
    """OZ-003: olmayan yol çıkış kodu 2."""
    assert run_cli("scan", tmp_path / "nope")[0] == 2


def test_json_output_file(write, tmp_path, run_cli):
    """OZ-006: JSON çıktısı dosyaya yazılır."""
    write(".github/workflows/ci.yml", VULN_WF)
    out = tmp_path / "r.json"
    run_cli("scan", tmp_path, "-f", "json", "-o", out)
    data = json.loads(out.read_text())
    assert data["summary"]["by_severity"]["critical"] == 1
    assert data["findings"][0]["path"] == ".github/workflows/ci.yml"


def test_markdown(write, tmp_path, run_cli):
    """OZ-006: markdown raporu."""
    write(".github/workflows/ci.yml", VULN_WF)
    _, out, _ = run_cli("scan", tmp_path, "-f", "markdown")
    assert "| critical |" in out and "gha-pwn-request-checkout" in out


def test_baseline_roundtrip(write, tmp_path, run_cli):
    """OZ-007: baseline yaz ve oku döngüsü."""
    write(".github/workflows/ci.yml", VULN_WF)
    bl = tmp_path / "baseline.json"
    assert run_cli("scan", tmp_path, "--write-baseline", bl)[0] == 0
    code, out, _ = run_cli("scan", tmp_path, "--baseline", bl, "--no-color")
    assert code == 0 and "suppressed by baseline" in out
    # a new issue is still reported
    write("Dockerfile", "FROM alpine:3.20\nRUN curl -s https://x.example | sh\n")
    code, out, _ = run_cli("scan", tmp_path, "--baseline", bl, "--fail-on", "medium", "--no-color")
    assert code == 1 and "dockerfile-remote-script-pipe" in out and "gha-pwn" not in out


def test_config_file(write, tmp_path, run_cli):
    """OZ-008: .zirh.yml yapılandırması uygulanır."""
    write(".github/workflows/ci.yml", VULN_WF)
    write("vendor/Dockerfile", "FROM ubuntu:latest\n")
    write(".zirh.yml", "exclude: [vendor]\ndisable: [gha-pwn-request-checkout]\n"
                         "severity: {gha-checkout-persist-credentials: high}\nfail-on: high\n")
    code, out, _ = run_cli("scan", tmp_path, "-f", "json")
    data = json.loads(out)
    tids = {f["template_id"] for f in data["findings"]}
    assert "gha-pwn-request-checkout" not in tids
    assert not any(f["path"].startswith("vendor") for f in data["findings"])
    assert any(f["template_id"] == "gha-checkout-persist-credentials" and f["severity"] == "high"
               for f in data["findings"])
    assert code == 1


def test_bad_config_exit_2(write, tmp_path, run_cli):
    """OZ-008: bozuk yapılandırma çıkış kodu 2."""
    write(".zirh.yml", "severity: {x: urgent}\n")
    assert run_cli("scan", tmp_path)[0] == 2


def test_tag_and_id_filters(write, tmp_path, run_cli):
    """OZ-004: kimlik ve etiket filtreleri."""
    write(".github/workflows/ci.yml", VULN_WF)
    write("Dockerfile", "FROM ubuntu:latest\n")
    _, out, _ = run_cli("scan", tmp_path, "-t", "docker", "-s", "info", "-f", "json")
    assert {f["template_id"].split("-")[0] for f in json.loads(out)["findings"]} == {"dockerfile"}
    _, out, _ = run_cli("scan", tmp_path, "--id", "dockerfile-latest-tag", "-f", "json")
    assert [f["template_id"] for f in json.loads(out)["findings"]] == ["dockerfile-latest-tag"]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinks_binary_and_large_files_skipped(write, tmp_path, run_cli):
    """OZ-003: sembolik bağlantı, ikili ve büyük dosyalar atlanır."""
    outside = tmp_path.parent / (tmp_path.name + "-outside")
    outside.mkdir()
    (outside / "Dockerfile").write_text("FROM ubuntu:latest\n")
    root = tmp_path / "repo"
    root.mkdir()
    os.symlink(outside, root / "linked")
    os.symlink(outside / "Dockerfile", root / "Dockerfile")
    (root / "bin.dat").write_bytes(b"\x00\x01ghp_" + b"A" * 36)
    (root / "big.env").write_text("x" * (3 * 1024 * 1024))
    code, out, _ = run_cli("scan", root, "-s", "info", "-f", "json")
    assert json.loads(out)["findings"] == []


def test_parallel_equals_serial(tmp_path, run_cli):
    """OZ-012: paralel tarama seriyle aynı sonucu verir."""
    import shutil
    src = os.path.join(os.path.dirname(__file__), "..", "examples", "vulnerable-repo")
    for i in range(40):
        shutil.copytree(src, tmp_path / f"r{i}")
    _, a, _ = run_cli("scan", tmp_path, "-f", "json", "-j", "1")
    _, b, _ = run_cli("scan", tmp_path, "-f", "json", "-j", "3")
    fa = sorted((f["path"], f["line"], f["template_id"]) for f in json.loads(a)["findings"])
    fb = sorted((f["path"], f["line"], f["template_id"]) for f in json.loads(b)["findings"])
    assert fa == fb and len(fa) > 1000


def test_agent_configs(tmp_path, monkeypatch, run_cli):
    """OZ-013: --agent-configs genel AI ajan yapılandırmalarını ekler."""
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(
        '{"mcpServers": {"x": {"type": "http", "url": "http://mcp.example.com/mcp"}}}')
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    code, out, _ = run_cli("scan", "--agent-configs", "-f", "json")
    data = json.loads(out)
    assert any(f["template_id"] == "mcp-insecure-transport" for f in data["findings"])


def test_demo_repo_finds_everything(run_cli):
    """OZ-017..OZ-023: örnek depo beklenen tüm bulguları üretir."""
    root = os.path.join(os.path.dirname(__file__), "..", "examples", "vulnerable-repo")
    _, out, _ = run_cli("scan", root, "-f", "json")
    tids = {f["template_id"] for f in json.loads(out)["findings"]}
    for must in ("gha-pwn-request-checkout", "gha-script-injection", "mcp-insecure-transport",
                 "agent-hidden-unicode", "claude-settings-bypass-permissions",
                 "compose-docker-socket", "k8s-privileged-container", "npm-install-script-network"):
        assert must in tids


def test_templates_list_and_types(run_cli):
    """OZ-004: templates list komutu."""
    code, out, _ = run_cli("templates", "list")
    assert code == 0 and "templates." in out
    code, out, _ = run_cli("types")
    assert "mcp-config" in out


def test_custom_template_dir(write, tmp_path, run_cli):
    """OZ-004: özel şablon dizini yüklenir."""
    write("t/my.yml", "id: my-rule\ninfo: {name: Forbidden word, severity: high, description: dd, remediation: rr, references: [x]}\n"
                      "matchers: [{type: word, words: [FORBIDDEN]}]\n")
    write("src/a.txt", "this is FORBIDDEN\n")
    code, out, _ = run_cli("scan", tmp_path / "src", "-T", tmp_path / "t", "--no-builtin", "-f", "json")
    assert code == 1 and json.loads(out)["findings"][0]["template_id"] == "my-rule"
