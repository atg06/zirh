import os
import shutil
from pathlib import Path

import pytest

from zirh.engine import scan_target
from zirh.fix import Doc, run_fix
from zirh.targets import make_target
from zirh.template import load_templates

ROOT = Path(__file__).resolve().parent.parent
WF = ".github/workflows/ci.yml"
TPLS = load_templates()


def _ids(rel, text):
    t = make_target(rel, text)
    return [f.template_id for f in scan_target(t, TPLS)]


def _fix(tmp_path, rel, text, write=True, crlf=False, **kw):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    data = text.replace("\n", "\r\n") if crlf else text
    p.write_bytes(data.encode("utf-8"))
    r = run_fix([str(tmp_path)], write=write, **kw)
    return p, r


def _after(p):
    return p.read_bytes().decode("utf-8")


CHECKOUT = """\
on: push
permissions: {}
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      # fetch the code
      - uses: actions/checkout@v4  # pinned later
      - run: make
"""


def test_persist_credentials_adds_with_block(tmp_path):
    """OZ-033: with: yoksa eklenir, yorum korunur."""
    p, _ = _fix(tmp_path, WF, CHECKOUT)
    assert _after(p) == CHECKOUT.replace(
        "      - run: make", "        with:\n          persist-credentials: false\n      - run: make")
    assert "# fetch the code" in _after(p) and "# pinned later" in _after(p)


def test_persist_credentials_existing_with(tmp_path):
    """OZ-033: var olan with: bloğuna persist-credentials: false eklenir."""
    src = CHECKOUT.replace("      - run: make", "        with:\n          fetch-depth: 0\n      - run: make")
    p, _ = _fix(tmp_path, WF, src)
    assert "          fetch-depth: 0\n          persist-credentials: false\n      - run: make" in _after(p)


def test_missing_permissions_inserted_after_on(tmp_path):
    """OZ-033: on: bloğundan sonra üst düzey permissions eklenir."""
    src = "name: ci\non:\n  push:\n    branches: [main]\n# the jobs\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make\n"
    p, _ = _fix(tmp_path, WF, src)
    assert _after(p) == src.replace("# the jobs", "permissions:\n  contents: read\n# the jobs")
    assert "gha-missing-permissions" not in _ids(WF, _after(p))


INJ = """\
on: issues
permissions: {}
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - name: greet
        run: echo "New - ${{ github.event.issue.title }}"
"""


def test_script_injection_inline(tmp_path):
    """OZ-033: satır içi run ifadesi env: bloğuna taşınır, çift tırnak ikilenmez."""
    p, _ = _fix(tmp_path, WF, INJ)
    out = _after(p)
    assert '        env:\n          ISSUE_TITLE: ${{ github.event.issue.title }}\n' in out
    assert 'run: echo "New - $ISSUE_TITLE"' in out
    assert "gha-script-injection" not in _ids(WF, out)


def test_script_injection_multiline_and_unquoted(tmp_path):
    """OZ-033: çok satırlı run: | ve tırnaksız kullanım için "$AD" üretilir."""
    src = INJ.replace(
        '        run: echo "New - ${{ github.event.issue.title }}"',
        "        run: |\n          git checkout ${{ github.head_ref }}\n"
        "          echo '${{ github.event.issue.body }}'\n          echo ${{ github.run_id }}")
    p, _ = _fix(tmp_path, WF, src)
    out = _after(p)
    assert 'git checkout "$HEAD_REF"' in out
    assert """echo ''"$ISSUE_BODY"''""" in out
    assert "echo ${{ github.run_id }}" in out          # safe expression untouched
    assert "HEAD_REF: ${{ github.head_ref }}" in out and "ISSUE_BODY: ${{ github.event.issue.body }}" in out
    assert "gha-script-injection" not in _ids(WF, out)


def test_script_injection_existing_env(tmp_path):
    """OZ-033: var olan env: bloğuna eklenir."""
    src = INJ.replace("        run:", "        env:\n          A: b\n        run:")
    p, _ = _fix(tmp_path, WF, src)
    assert "        env:\n          A: b\n          ISSUE_TITLE: ${{ github.event.issue.title }}\n        run:" in _after(p)


def test_unsecure_commands_removed_with_empty_env(tmp_path):
    """OZ-033: ACTIONS_ALLOW_UNSECURE_COMMANDS satırı (ve boşalan env:) kaldırılır."""
    src = "on: push\npermissions: {}\nenv:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: true\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make\n"
    p, _ = _fix(tmp_path, WF, src)
    assert _after(p) == src.replace("env:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n", "")


def test_unsecure_commands_keeps_other_env(tmp_path):
    """OZ-033: diğer env girdileri yerinde kalır."""
    src = "on: push\npermissions: {}\nenv:\n  A: b\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: true\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make\n"
    p, _ = _fix(tmp_path, WF, src)
    assert "env:\n  A: b\njobs:" in _after(p)


COMPOSE = 'services:\n  db:\n    image: postgres:17\n    ports:\n      - "5432:5432"\n      - 6379:6379  # redis\n'


def test_compose_datastore_binds_loopback(tmp_path):
    """OZ-033: "5432:5432" -> "127.0.0.1:5432:5432" (tırnak ve yorum korunur)."""
    p, _ = _fix(tmp_path, "docker-compose.yml", COMPOSE)
    assert _after(p) == COMPOSE.replace('"5432:5432"', '"127.0.0.1:5432:5432"').replace(
        "- 6379:6379", "- 127.0.0.1:6379:6379")
    assert "compose-exposed-datastore" not in _ids("docker-compose.yml", _after(p))


def test_compose_long_syntax_adds_host_ip(tmp_path):
    """OZ-033: uzun yazımda host_ip eklenir."""
    src = "services:\n  db:\n    image: postgres:17\n    ports:\n      - target: 5432\n        published: 5432\n"
    p, _ = _fix(tmp_path, "docker-compose.yml", src)
    assert _after(p).endswith("        published: 5432\n        host_ip: 127.0.0.1\n")


K8S = ("apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n    - name: c\n"
       "      image: nginx:1.27\n      securityContext:\n        allowPrivilegeEscalation: true  # why\n")


def test_k8s_privilege_escalation_true_to_false(tmp_path):
    """OZ-033: allowPrivilegeEscalation true -> false."""
    p, _ = _fix(tmp_path, "pod.yaml", K8S)
    assert _after(p) == K8S.replace("true  # why", "false  # why")


def test_manual_only_never_changed(tmp_path):
    """OZ-033: latest etiketi ve sabitlenmemiş MCP paketi değiştirilmez, yalnızca önerilir."""
    df = "FROM node:latest\nUSER node\n"
    mcp = '{"mcpServers": {"x": {"command": "npx", "args": ["-y", "some-mcp-server"]}}}\n'
    (tmp_path / "Dockerfile").write_text(df)
    (tmp_path / ".mcp.json").write_text(mcp)
    r = run_fix([str(tmp_path)], write=True)
    assert (tmp_path / "Dockerfile").read_text() == df and (tmp_path / ".mcp.json").read_text() == mcp
    assert {m[2] for m in r["manual"]} >= {"dockerfile-latest-tag", "mcp-unpinned-package"}
    assert r["files"] == []


@pytest.mark.parametrize("rel,src", [(WF, CHECKOUT), (WF, INJ), ("docker-compose.yml", COMPOSE), ("pod.yaml", K8S)])
def test_idempotent(tmp_path, rel, src):
    """OZ-033: ikinci çalıştırma hiçbir değişiklik üretmez."""
    p, r1 = _fix(tmp_path, rel, src)
    first = p.read_bytes()
    assert r1["files"][0].applied
    r2 = run_fix([str(tmp_path)], write=True)
    assert p.read_bytes() == first
    assert all(not ff.applied for ff in r2["files"])


def test_crlf_preserved(tmp_path):
    """OZ-033: CRLF dosyada eklenen satırlar da CRLF, LF karışmaz."""
    p, _ = _fix(tmp_path, WF, INJ + "      - uses: actions/checkout@v4\n", crlf=True)
    raw = p.read_bytes()
    assert raw.count(b"\n") == raw.count(b"\r\n") and b"ISSUE_TITLE" in raw
    assert b"persist-credentials: false\r\n" in raw


def test_dry_run_does_not_touch_files(tmp_path):
    """OZ-033: varsayılan dry-run dosyayı değiştirmez."""
    p, r = _fix(tmp_path, WF, CHECKOUT, write=False)
    assert _after(p) == CHECKOUT and r["files"][0].applied


def test_write_refuses_symlink(tmp_path):
    """OZ-033: --write bir symlink hedefe yazmaz."""
    real = tmp_path / "real.txt"
    real.write_text("keep\n")
    d = tmp_path / "proj"
    p = d / "docker-compose.yml"
    d.mkdir()
    p.write_text(COMPOSE)
    from zirh.scanner import safe_write_text
    link = d / "link.yml"
    os.symlink(real, link)
    with pytest.raises(ValueError):
        safe_write_text(str(link), "x")
    assert real.read_text() == "keep\n"
    # the fixer's own write path leaves no temp files behind
    run_fix([str(d)], write=True)
    assert [x.name for x in d.iterdir() if x.name.startswith(".zirh-")] == []


def test_write_is_atomic_replace(tmp_path, monkeypatch):
    """OZ-033: --write os.replace ile yazar (mkstemp + replace)."""
    calls = []
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (calls.append((a, b)), real(a, b))[1])
    _fix(tmp_path, "docker-compose.yml", COMPOSE)
    assert len(calls) == 1 and os.path.basename(calls[0][0]).startswith(".zirh-")


def test_unfixable_is_skipped_and_untouched(tmp_path):
    """OZ-033: doğrulanamayan/desteklenmeyen düzeltme geri alınır, "skipped" raporlanır."""
    src = INJ.replace('run: echo "New - ${{ github.event.issue.title }}"',
                      "run: \"echo ${{ github.event.issue.title }}\"")
    p, r = _fix(tmp_path, WF, src)
    assert _after(p) == src
    assert r["files"][0].skipped and not r["files"][0].applied


def test_cli_exit_codes_and_diff(tmp_path, run_cli):
    """OZ-033: dry-run düzeltilebilir bulguda 1 + diff, --write sonrası 0; hata 2."""
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    code, out, _ = run_cli("fix", tmp_path)
    assert code == 1 and "+++ b/docker-compose.yml" in out and "127.0.0.1:5432:5432" in out
    assert run_cli("fix", tmp_path, "--write")[0] == 0
    assert run_cli("fix", tmp_path)[0] == 0
    assert run_cli("fix", tmp_path / "missing")[0] == 2


def test_cli_id_filter(tmp_path, run_cli):
    """OZ-033: --id yalnızca seçilen düzelticiyi çalıştırır."""
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "pod.yaml").write_text(K8S)
    run_cli("fix", tmp_path, "--write", "--id", "k8s-privilege-escalation")
    assert (tmp_path / "docker-compose.yml").read_text() == COMPOSE
    assert "false" in (tmp_path / "pod.yaml").read_text()


def test_findings_disappear_on_example_repo(tmp_path):
    """OZ-033: örnek depoda --write sonrası bulgu sayısı düşer, ikinci --write değişmez."""
    from zirh.scanner import scan_paths
    dst = tmp_path / "repo"
    shutil.copytree(ROOT / "examples" / "vulnerable-repo", dst)
    fixable = {"gha-checkout-persist-credentials", "gha-missing-permissions", "gha-script-injection",
               "gha-unsecure-commands", "compose-exposed-datastore", "k8s-privilege-escalation"}

    def count():
        res = scan_paths([str(dst)], TPLS, min_severity="info", test_paths="keep")
        return sum(1 for f in res.findings if f.template_id in fixable)

    before = count()
    assert before >= 4
    run_fix([str(dst)], write=True)
    assert count() == 0
    snap = {p: p.read_bytes() for p in dst.rglob("*") if p.is_file()}
    run_fix([str(dst)], write=True)
    assert snap == {p: p.read_bytes() for p in dst.rglob("*") if p.is_file()}


def test_doc_roundtrip_mixed_endings():
    """OZ-033: Doc satır sonlarını olduğu gibi geri yazar."""
    t = "a\r\nb\nc\r\n"
    assert Doc(t).text() == t
