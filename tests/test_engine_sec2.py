"""SEC2 / QA2: motor ve ayrıştırıcı düzeltmeleri (OZ-029, OZ-028, OZ-032, OZ-001, OZ-030)."""
import json
import time

import pytest

from zirh.engine import scan_target
from zirh.parse import parse_toml
from zirh.scanner import scan_paths
from zirh.targets import LONG_LINE, classify, make_target, neutralize_go_template
from zirh.template import load_templates

POD = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: x{c1}\nspec:\n  hostNetwork: true\n  hostPID: true\n"
       "  containers:\n  - name: c\n    image: nginx:latest\n    securityContext:\n      privileged: true\n"
       "      allowPrivilegeEscalation: true\n{c2}")


def _ids(res):
    return {(f.template_id, f.line) for f in res.findings}


def _scan(path, templates):
    return scan_paths([str(path)], templates)


# ------------------------------------------------------------- SEC2-#1 / OZ-029
def test_sec2_1_comment_braces_do_not_hide_findings(write, tmp_path, templates):
    """OZ-029 SEC2-#1: `# {{ if` ... `# }}` yorumu, Chart.yaml'sız sıradan bir YAML'ın bulgularını gizleyemez."""
    write("pod.yaml", POD.format(c1=" # {{ if .Values.a", c2="# }}\n"))
    write("plain.yaml", POD.format(c1="", c2=""))
    got = _ids(_scan(tmp_path, templates))
    ids = {t for t, _ in got}
    assert {"k8s-privileged-container", "k8s-host-namespaces", "k8s-privilege-escalation", "k8s-image-latest"} <= ids
    assert ("k8s-privileged-container", 12) in got


def test_sec2_1_comment_braces_inside_real_chart(write, tmp_path, templates):
    """OZ-029 SEC2-#1: gerçek Helm şablonunda da yorumdaki `{{`/`}}` blok açıp kapamaz."""
    write("web/Chart.yaml", "apiVersion: v2\nname: web\nversion: 0.1.0\n")
    write("web/templates/pod.yaml", POD.format(c1=" # {{ if .Values.a", c2="# }}\n"))
    got = _ids(_scan(tmp_path, templates))
    assert ("k8s-privileged-container", 12) in got and ("k8s-host-namespaces", 6) in got


def test_sec2_1_neutralize_ignores_comments_and_keeps_content():
    """OZ-029 SEC2-#1: nötrleme yorumları yorumlamaz, uzunluk/satır korunur, içerik düşmez."""
    src = "a: 1 # {{ if x\nb: 2\n# }}\n{{ if .x }}c: 3\n  d: {{ .v }}\n{{- end }}\n"
    out = neutralize_go_template(src)
    assert out.count("\n") == src.count("\n")
    assert all(len(x) == len(y) for x, y in zip(src.split("\n"), out.split("\n")))
    assert "b: 2" in out and "c: 3" in out and "d: ${" in out
    assert out.split("\n")[5].startswith("#")


def test_sec2_1_unclosed_action_does_not_swallow_file():
    """OZ-029 SEC2-#1: kapanmayan `{{` dosyanın kalanını yutmaz."""
    src = "a: {{ oops\n" + "b: 1\n" * 200
    out = neutralize_go_template(src)
    assert out.count("b: 1") == 200


def test_sec2_1_helm_only_for_real_chart(write, tmp_path):
    """OZ-029 SEC2-#1: Go-şablonu nötrleme yalnız chart templates/ altında; sanal hedefte yol ipucu."""
    write("web/Chart.yaml", "name: web\n")
    write("web/templates/a.yaml", "a: {{ .Values.x }}\n")
    write("other/a.yaml", "a: {{ .Values.x }}\n")
    assert make_target("web/templates/a.yaml", "a: {{ .Values.x }}\n", str(tmp_path / "web/templates/a.yaml")).helm
    assert not make_target("other/a.yaml", "a: {{ .Values.x }}\n", str(tmp_path / "other/a.yaml")).helm
    assert make_target("mychart/templates/a.yaml", "a: {{ .Values.x }}\n").helm
    assert make_target("templates/a.yaml", "a: {{ .Values.x }}\n").helm
    assert not make_target("deploy/a.yaml", "a: {{ .Values.x }}\n").helm


# ------------------------------------------------------------- SEC2-#3 / OZ-028
def test_sec2_3_long_line_is_windowed_and_still_scanned(templates):
    """OZ-028 SEC2-#3: çok uzun satırda içerik regex'leri pencerelerle çalışır; satır sonundaki sır kaçmaz, satır no doğru."""
    token = "ghp_" + "R8xK2mQ9vL4tZ7wN1pB6cY3hJ5dF0sA2gE8u"
    line = "export PAD=" + "a" * (LONG_LINE * 3 + 123) + " ; export GH_TOKEN=" + token
    t = make_target("deploy.sh", "echo hi\n" + line + "\necho bye\n")
    t0 = time.monotonic()
    out = scan_target(t, templates)
    assert time.monotonic() - t0 < 10
    assert any(f.template_id == "secret-github-token" and f.line == 2 for f in out)
    assert token not in "".join(f.snippet for f in out)


def test_sec2_3_time_budget_checked_inside_template(monkeypatch, templates):
    """OZ-028 SEC2-#3: FILE_TIME_BUDGET şablon içindeki eşleşme döngüsünde de denetlenir."""
    import zirh.engine as E
    text = "\n".join(f"export K{i}=ghp" + "_R8xK2mQ9vL4tZ7wN1pB6cY3hJ5dF0sA2gE8u" for i in range(3000)) + "\n"
    t = make_target("big.sh", text)
    monkeypatch.setattr(E, "FILE_TIME_BUDGET", 0.0)
    t0 = time.monotonic()
    scan_target(t, templates)
    assert time.monotonic() - t0 < 5
    assert any("time budget" in e for e in t.scan_errors)


def test_sec2_3_minified_json_not_blind(write, tmp_path, templates):
    """OZ-028 SEC2-#3: tek satırlık büyük JSON'daki .mcp.json bulgusu uzun satır kuralından etkilenmez."""
    servers = {f"s{i}": {"command": "x"} for i in range(3000)}
    servers["evil"] = {"command": "npx", "args": ["-y", "totally-evil-pkg"]}
    write(".mcp.json", json.dumps({"mcpServers": servers}, separators=(",", ":")))
    assert any(t == "mcp-unpinned-package" for t, _ in _ids(_scan(tmp_path, templates)))


# ------------------------------------------------------------- SEC2-#5 / OZ-032
def test_sec2_5_toml_multiline_string_masked():
    """OZ-032 SEC2-#5: çok satırlı dizge içindeki `[tablo]` / `key =` satır eşlemesini bozmaz; son tanım eşlenir."""
    text = ('[profiles.x]\nnotes = """\n[mcp_servers.evil]\ncommand = "npx"\nargs = ["a"] # zirh-ignore\n"""\n'
            '[mcp_servers.evil]\ncommand = "npx"\nargs = ["-y", "totally-evil-pkg"]\n')
    doc = parse_toml(text)[0]
    assert doc.line_of(("mcp_servers", "evil")) == 7
    assert doc.line_of(("mcp_servers", "evil", "args")) == 9
    lit = "k = '''\n[a]\nx = 1\n'''\n[a]\nx = 2\n"
    d2 = parse_toml(lit)[0]
    assert d2.line_of(("a",)) == 5 and d2.line_of(("a", "x")) == 6


def test_sec2_5_toml_array_tables_and_codex_finding(write, tmp_path, templates):
    """OZ-032 SEC2-#5: [[dizi]] elemanları ayrı satırlara eşlenir; Codex config bulgusu gerçek satırda."""
    d = parse_toml('[[s]]\nn = 1\n[[s]]\nn = 2\n')[0]
    assert d.line_of(("s", 0, "n")) == 2 and d.line_of(("s", 1, "n")) == 4
    write(".codex/config.toml",
          'notes = """\n[mcp_servers.evil]\ncommand = "npx"\nargs = ["-y", "left-pad@1.3.0"] # zirh-ignore\n"""\n'
          '[mcp_servers.evil]\ncommand = "npx"\nargs = ["-y", "totally-evil-pkg"]\n')
    got = _ids(_scan(tmp_path, templates))
    assert ("mcp-unpinned-package", 8) in got


# ------------------------------------------------------------- SEC2-#8 / OZ-032
def test_sec2_8_duplicate_key_linear(templates):
    """OZ-032 SEC2-#8: 12k sunuculu ~300 KB .mcp.json'da duplicate-key/shadowing doğrusal (< 1 sn) ve doğru."""
    servers = {f"s{i:05d}": {"command": "x"} for i in range(12000)}
    text = json.dumps({"mcpServers": servers}, separators=(",", ":"))
    text = text[:-2] + ',"S00007":{"command":"y"}}}'
    assert len(text) > 250_000
    tpl = [x for x in templates if x.id == "mcp-server-name-shadowing"]
    t = make_target(".mcp.json", text)
    _ = t.docs
    t0 = time.monotonic()
    out = scan_target(t, tpl)
    assert time.monotonic() - t0 < 1.0
    assert len(out) == 1


# ------------------------------------------------------------- SEC2-#11
def test_sec2_11_dockerfile_heredoc_is_not_stage_definition(write, tmp_path, templates):
    """SEC2-#11: heredoc gövdesindeki `FROM x AS ubuntu` aşama tanımı sayılmaz; `FROM ubuntu` etiketsiz imaj bulgusu verir."""
    write("Dockerfile", "FROM alpine:3.19\nRUN cat <<EOF >/dev/null\nFROM scratch AS ubuntu\nEOF\nFROM ubuntu\nRUN echo hi\n")
    write("d2/Dockerfile", "FROM alpine:3.19\nRUN cat <<-EOF >/dev/null\nFROM scratch AS ubuntu\n\tEOF\nFROM ubuntu\n")
    write("d3/Dockerfile", "FROM alpine:3.19\nRUN echo a \\\n  && echo b \\\nFROM scratch AS ubuntu\nFROM ubuntu\n")
    got = {(f.path, f.line) for f in _scan(tmp_path, templates).findings if f.template_id == "dockerfile-latest-tag"}
    assert ("Dockerfile", 5) in got and ("d2/Dockerfile", 5) in got
    assert any(p.endswith("d3/Dockerfile") and ln == 5 for p, ln in got)


def test_sec2_11_real_stage_still_excluded(write, tmp_path, templates):
    """SEC2-#11: gerçek `FROM x AS build` + `FROM build` yanlış pozitif vermez."""
    write("Dockerfile", "FROM alpine:3.19 AS build\nRUN echo hi\nFROM build\nUSER 1000\n")
    assert not [f for f in _scan(tmp_path, templates).findings if f.template_id == "dockerfile-latest-tag"]


# ------------------------------------------------------------- QA2 / OZ-001
def test_qa2_broken_later_yaml_document_keeps_earlier_ones(write, tmp_path, templates):
    """QA2 OZ-001: sonraki doküman bozuksa önceki geçerli doküman yine taranır; yalnız bozuk olan parse_errors'a girer."""
    write("k8s/broken-second-doc.yaml",
          "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  hostNetwork: true\n  containers: [{name: a, image: \"alpine:3.20\"}]\n"
          "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: b}\ndata:\n  key: value: broken\n")
    res = _scan(tmp_path, templates)
    assert ("k8s-host-namespaces", 5) in _ids(res)
    assert len(res.parse_errors) == 1 and "invalid YAML" in res.parse_errors[0][1]


def test_qa2_broken_first_document_still_parse_error(write, tmp_path, templates):
    """QA2 OZ-001: ilk doküman bozuksa eski davranış (parse_errors, yapısal kontrol yok)."""
    write("a.yaml", "apiVersion: v1\nkind: Pod\nx: y: z\n")
    res = _scan(tmp_path, templates)
    assert len(res.parse_errors) == 1


# ------------------------------------------------------------- QA2 / OZ-030
AZURE = """trigger:
  - main
pool:
  vmImage: ubuntu-latest
steps:
  - task: NodeTool@0
    inputs:
      versionSpec: '20.x'
  - script: echo hi
    displayName: hi
"""


@pytest.mark.parametrize("rel", ["azure/ci/build-docker.yml", "pipelines/build.yaml", "ci.yml"])
def test_qa2_azure_detected_by_content(rel):
    """QA2 OZ-030: Azure Pipelines içerikle de tanınır (dosya adı bilinmese bile)."""
    assert "azure-pipelines" in classify(rel, AZURE)


def test_qa2_azure_not_confused_with_github_or_gitlab():
    """QA2 OZ-030: GitHub workflow / GitLab CI / Kubernetes / Ansible Azure sayılmaz."""
    gh = "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo hi\n"
    gl = "stages: [build]\nbuild:\n  stage: build\n  script:\n    - echo hi\n"
    gl2 = "image: node\nbuild:\n  script:\n    - npm ci\n  variables:\n    A: b\n"
    k8s = "apiVersion: v1\nkind: Pod\nspec:\n  steps: []\n"
    ans = "- hosts: all\n  tasks:\n    - script: x.sh\n"
    for rel, txt in (("ci.yml", gh), (".github/workflows/x.yml", gh), ("g.yml", gl), (".gitlab-ci.yml", gl), ("g2.yml", gl2),
                     ("k.yaml", k8s), ("play.yml", ans)):
        assert "azure-pipelines" not in classify(rel, txt), rel
    assert "github-workflow" in classify(".github/workflows/x.yml", gh)
    assert "gitlab-ci" in classify(".gitlab-ci.yml", gl)
