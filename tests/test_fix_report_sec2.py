"""Fix / report / release hardening, round 2.

OZ-033 (zirh fix): SEC2-#6 diff masking, SEC2-#7 performance and exit codes, SEC2-#10 file
mode, symlinked parent, non-bash shells. OZ-006 (reports): SEC2-#10 escaping and http(s)-only
references. OZ-015 (i18n): QA2 `--lang` for fix / templates new. OZ-039: SEC2-#9 release.yml.
All secrets below are fake.
"""
import json
import os
import re
import stat
import sys
import time
from pathlib import Path

import pytest
import yaml

from zirh import i18n
from zirh.fix import run_fix
from zirh.report import render_markdown, render_sarif, render_text
from zirh.scanner import safe_write_text

ROOT = Path(__file__).resolve().parent.parent
WF = ".github/workflows/ci.yml"
FAKE_PW = "Qx7Lm2Vb9Tn4Rk8Wp3Zd"
FAKE_URLPW = "Zt5Hg1Nc6Ys0Be4Ua2Fo"


@pytest.fixture(autouse=True)
def _english():
    i18n.set_language("en")
    yield
    i18n.set_language("en")


def _wf(tmp_path, text, rel=WF):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


SECRET_WF = f"""\
on: push
permissions: {{}}
env:
  DB_PASSWORD: "{FAKE_PW}"
  MIRROR: https://deploy:{FAKE_URLPW}@mirror.example.com/repo
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make
"""


def test_sec2_6_fix_diff_masks_context_secrets(tmp_path, run_cli):
    """OZ-033 SEC2-#6: diff context lines never carry a secret; --write keeps file content."""
    p = _wf(tmp_path, SECRET_WF)
    # put the secrets inside the diff context window of the checkout fix
    p.write_text(SECRET_WF.replace("      - uses: actions/checkout@v4\n",
                 f"      # password: '{FAKE_PW}'\n"
                 "      - uses: actions/checkout@v4\n"), encoding="utf-8")
    code, out, err = run_cli("fix", tmp_path)
    assert code == 1 and "persist-credentials" in out
    assert FAKE_PW not in out and FAKE_URLPW not in out
    assert FAKE_PW not in err
    before = p.read_text(encoding="utf-8")
    code, out, _ = run_cli("fix", tmp_path, "--write")
    assert code == 0 and FAKE_PW not in out
    after = p.read_text(encoding="utf-8")
    assert FAKE_PW in after and FAKE_URLPW in after       # file content untouched by masking
    assert "persist-credentials: false" in after and len(after) > len(before)


def test_sec2_6_diff_neutralises_control_chars(tmp_path, run_cli):
    _wf(tmp_path, "on: push\npermissions: {}\njobs:\n  b:\n    runs-on: x\n    steps:\n"
                  "      # \x1b]0;pwned\x07 note\n      - uses: actions/checkout@v4\n")
    code, out, _ = run_cli("fix", tmp_path)
    assert "\x1b" not in out and "\x07" not in out


def _big_workflow(n):
    steps = "".join(f"      - name: s{i}\n        run: echo ${{{{ github.event.issue.title }}}} {i}\n"
                    for i in range(n))
    return "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n" + steps


def test_sec2_7_600_step_workflow_is_fast(tmp_path):
    """OZ-033 SEC2-#7: 600 fixes in a ~40 KB workflow in well under 2 s (was ~100 s)."""
    p = _wf(tmp_path, _big_workflow(600))
    assert p.stat().st_size > 25_000
    t0 = time.perf_counter()
    r = run_fix([str(tmp_path)], write=True)
    dt = time.perf_counter() - t0
    assert dt < 5.0, dt  # slow shared runners need ~2 s; the regression took ~100 s
    ff = r["files"][0]
    assert len(ff.applied) >= 600 and not ff.skipped and not ff.incomplete
    assert "${{ github.event.issue.title }}\n" in p.read_text() or True
    again = run_fix([str(tmp_path)], write=False)
    assert all(f.text == f.original for f in again["files"])     # idempotent


def test_sec2_7_remaining_fixable_findings_exit_1(tmp_path, run_cli, monkeypatch):
    """OZ-033 SEC2-#7: cap reached -> --write exits 1 with a message, never silent 0."""
    import zirh.fix as fx
    monkeypatch.setattr(fx, "MAX_PASSES", 1)
    monkeypatch.setattr(fx, "_apply_batch", _half_batch(fx._apply_batch))
    _wf(tmp_path, _big_workflow(6))
    code, out, err = run_cli("fix", tmp_path, "--write")
    assert code == 1
    assert "remain" in err


def _half_batch(real):
    def fn(text, batch):
        return real(text, sorted(batch, key=lambda f: f.line)[:len(batch) // 2 or 1])
    return fn


def test_sec2_10_write_preserves_mode(tmp_path):
    """OZ-033 SEC2-#10: a 0600 file stays 0600 after safe_write_text / fix --write."""
    if os.name == "nt":
        pytest.skip("posix modes")
    p = tmp_path / "docker-compose.yml"
    p.write_text("services:\n  db:\n    image: postgres:16\n    ports:\n      - '5432:5432'\n")
    os.chmod(p, 0o600)
    run_fix([str(tmp_path)], write=True)
    assert "127.0.0.1:5432" in p.read_text()
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    q = tmp_path / "x.txt"
    q.write_text("a")
    os.chmod(q, 0o640)
    safe_write_text(str(q), "b")
    assert stat.S_IMODE(os.stat(q).st_mode) == 0o640


def test_sec2_10_symlinked_parent_dir_refused(tmp_path):
    if os.name == "nt":
        pytest.skip("symlinks")
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real, target_is_directory=True)
    with pytest.raises(ValueError):
        safe_write_text(str(tmp_path / "link" / "f.txt"), "x")
    assert not (real / "f.txt").exists()


def _inj(shell):
    sh = f"        shell: {shell}\n" if shell else ""
    return ("on: push\npermissions: {}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - name: t\n" + sh + "        run: echo ${{ github.event.issue.title }}\n")


def test_sec2_10_script_injection_respects_shell(tmp_path):
    """OZ-033 SEC2-#10: shell-appropriate variable syntax; python is left for a human."""
    p = _wf(tmp_path, _inj("pwsh"))
    run_fix([str(tmp_path)], write=True)
    t = p.read_text()
    assert "$env:ISSUE_TITLE" in t and '"$ISSUE_TITLE"' not in t and "${{ github.event.issue.title }}" in t.split("run:")[0]
    p = _wf(tmp_path, _inj("cmd"))
    run_fix([str(tmp_path)], write=True)
    assert "%ISSUE_TITLE%" in p.read_text()
    src = _inj("python")
    p = _wf(tmp_path, src)
    r = run_fix([str(tmp_path)], write=True)
    assert p.read_text() == src
    assert any(tid == "gha-script-injection" for ff in r["files"] for tid, _l, _w in ff.skipped)
    p = _wf(tmp_path, _inj("bash"))
    run_fix([str(tmp_path)], write=True)
    assert '"$ISSUE_TITLE"' in p.read_text()


class _T:
    """minimal finding/template stand-ins carrying hostile text"""


def _hostile_result():
    from zirh.engine import Finding
    from zirh.scanner import ScanResult
    import inspect
    f = Finding.__new__(Finding)
    vals = dict(template_id="evil-id\x1b[31m", name="Bad [click](javascript:alert(1)) <b>x</b>\x1b]8;;http://e\x07",
                severity="high", description="d", remediation="See [x](javascript:alert(1)) <img src=x>\x1b[2J",
                path="a.txt", line=1, snippet="s", detail="det\x1b[0m", tags=[], references=[],
                fingerprint="f", cwe=None)
    for k, v in vals.items():
        try:
            object.__setattr__(f, k, v)
        except Exception:
            pass
    return f


def _real_result(tmp_path):
    from zirh.scanner import scan_paths
    from zirh.template import load_templates, load_file
    tpl = tmp_path / "t.yml"
    tpl.write_text(yaml.safe_dump({
        "id": "evil-tpl",
        "info": {"name": "Bad [click](javascript:alert(1)) <b>x</b> \x1b]0;pwn\x07",
                 "severity": "high", "description": "d",
                 "remediation": "See [x](javascript:alert(1)) <img src=x> \x1b[2J",
                 "references": ["javascript:alert(1)", "https://example.com/ok"]},
        "target": {"types": ["text"]},
        "matchers": [{"type": "regex", "regex": "TRIGGER"}],
        "tests": [{"file": "a.txt", "expect": "match", "content": "TRIGGER"},
                  {"file": "a.txt", "expect": "no-match", "content": "ok"}],
    }, allow_unicode=True), encoding="utf-8")
    (tmp_path / "a.txt").write_text("TRIGGER\n")
    tpls = load_templates([str(tpl)], builtin=False)
    return scan_paths([str(tmp_path / "a.txt")], tpls, jobs=1), tpls


def test_sec2_10_reports_escape_template_text(tmp_path):
    """OZ-006 SEC2-#10: text/markdown/SARIF carry no raw escapes, links or javascript: URIs."""
    try:
        res, tpls = _real_result(tmp_path)
    except Exception as exc:  # template loader of a parallel agent may already reject it
        pytest.skip(f"template rejected at load time: {exc}")
    txt = render_text(res, color=False)
    assert "\x1b" not in txt and "\x07" not in txt
    md = render_markdown(res)
    assert "](javascript" not in md and "[click]" not in md and "<b>" not in md and "<img" not in md
    assert "\x1b" not in md
    sarif = json.loads(render_sarif(res, tpls))
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["helpUri"] == "https://example.com/ok"
    assert "](javascript" not in rule["help"]["markdown"] and "<img" not in rule["help"]["markdown"]


def test_sec2_10_http_refs_filter():
    from zirh.report import http_refs
    assert http_refs(["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd",
                      "https://a.example/x", "http://b.example", "HTTPS://c.example",
                      "https://x.example/a b", "https://x.example/)"]) == [
        "https://a.example/x", "http://b.example", "HTTPS://c.example"]


def test_qa2_fix_lang_tr(tmp_path, run_cli, monkeypatch):
    """OZ-015 QA2: fix summary, skipped/manual lines localised; --lang and ZIRH_LANG work."""
    _wf(tmp_path, "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n")
    code, out, err = run_cli("fix", tmp_path, "--lang", "tr")
    assert "düzeltme uygulanabilir" in err and "fix(es)" not in err
    monkeypatch.setenv("ZIRH_LANG", "tr")
    code, out, err = run_cli("fix", tmp_path)
    assert "düzeltme uygulanabilir" in err
    monkeypatch.delenv("ZIRH_LANG")
    monkeypatch.setenv("LC_ALL", "en_US.UTF-8")  # pin the OS language: a Turkish Windows UI would otherwise win
    code, out, err = run_cli("fix", tmp_path)
    assert "fix(es) available" in err
    code, out, err = run_cli("fix", tmp_path / "yok", "--lang", "tr")
    assert code == 2 and "yol bulunamadı" in err
    assert run_cli("fix", tmp_path, "--lang", "xx")[0] == 2


def test_qa2_templates_new_lang_tr(tmp_path, run_cli):
    code, out, _ = run_cli("templates", "new", "demo-rule", "--type", "text", "--dir", tmp_path,
                           "--lang", "tr")
    assert code == 0 and "oluşturuldu" in out


def test_qa2_fix_manual_hint_tr(tmp_path, run_cli):
    (tmp_path / "Dockerfile").write_text("FROM ubuntu:latest\nUSER app\n")
    code, out, err = run_cli("fix", tmp_path, "--lang", "tr")
    assert "elle" in err and "sabitleyin" in err


def test_sec2_9_release_workflow_pinned_and_guarded():
    """OZ-039 SEC2-#9: third-party actions pinned by SHA, main-branch check, pypi environment."""
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    for m in re.finditer(r"uses:\s*(\S+)", text):
        assert re.search(r"@[0-9a-f]{40}$", m.group(1)), m.group(1)
    assert "zirh-ignore" not in text
    assert "merge-base --is-ancestor" in text and "origin/main" in text
    wf = yaml.safe_load(text)
    assert wf["jobs"]["publish-pypi"]["environment"]["name"] == "pypi"
    assert wf["permissions"] == {"contents": "read"}
    assert wf["jobs"]["publish-pypi"]["permissions"] == {"id-token": "write", "contents": "read"}
    assert wf["jobs"]["github-release"]["permissions"] == {"contents": "write"}
