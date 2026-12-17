"""File discovery and file-type classification."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
from bisect import bisect_left
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Optional

from zirh.parse import (Document, ParseError, newline_offsets, parse_json, parse_toml,
                          parse_yaml, parse_yaml_partial, strip_jsonc)

DEFAULT_MAX_BYTES = 2 * 1024 * 1024
LONG_LINE = 16 * 1024   # content regexes see at most this many characters at once (OZ-028)
LONG_OVERLAP = 512
MAX_WINDOWS = 160       # per line: 160 windows cover well over --max-file-size
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".terraform",
    ".idea", ".gradle", "bower_components", ".next", ".nuxt", ".cache",
}

SOURCE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".rs", ".java",
    ".kt", ".kts", ".scala", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb",
    ".php", ".swift", ".m", ".lua", ".pl", ".sh", ".bash", ".zsh", ".ps1",
    ".sql", ".dart", ".r", ".ex", ".exs", ".erl", ".hs", ".clj", ".groovy",
    ".vue", ".svelte",
}

# Every file type Zirh knows. Templates select targets by these names.
FILE_TYPES = {
    "text": "every readable text file",
    "source": "program source code",
    "github-workflow": ".github/workflows/*.yml",
    "github-action": "action.yml / action.yaml",
    "dependabot": ".github/dependabot.yml",
    "gitlab-ci": ".gitlab-ci.yml and .gitlab/ci/*.yml",
    "dockerfile": "Dockerfile, Containerfile, *.dockerfile",
    "docker-compose": "compose.yml / docker-compose*.yml",
    "kubernetes": "YAML manifests with apiVersion + kind",
    "terraform": "*.tf / *.tfvars",
    "helm-values": "Helm values*.yaml next to a Chart.yaml (OZ-029)",
    "azure-pipelines": "azure-pipelines*.yml, .azure-pipelines/**.yml (OZ-030)",
    "circleci": ".circleci/config.yml (OZ-030)",
    "bitbucket-pipelines": "bitbucket-pipelines.yml (OZ-030)",
    "jenkinsfile": "Jenkinsfile, *.jenkinsfile (OZ-030)",
    "cloudformation": "AWS CloudFormation / SAM templates, YAML or JSON (OZ-031)",
    "ansible": "Ansible playbooks, roles' tasks/handlers (OZ-031)",
    "kustomize": "kustomization.yaml (OZ-031)",
    "mcp-config": "MCP client configs (.mcp.json, claude_desktop_config.json, .cursor/mcp.json, "
                  ".roo/mcp.json, .continue/**, .gemini/settings.json, Zed settings.json "
                  "(context_servers), ~/.codex/config.toml (mcp_servers), ... OZ-032)",
    "claude-plugin": ".claude-plugin/plugin.json and marketplace.json (OZ-032)",
    "claude-settings": ".claude/settings*.json",
    "vscode-settings": ".vscode/settings.json, VS Code user settings",
    "agent-instructions": "CLAUDE.md, AGENTS.md, .cursorrules, .cursor/rules, SKILL.md, ...",
    "npm-package": "package.json",
    "npmrc": ".npmrc",
    "pypirc": ".pypirc",
    "python-requirements": "requirements*.txt / constraints*.txt",
    "env-file": ".env, .env.*",
    "shell": "*.sh / *.bash / *.zsh",
    "yaml": "any YAML file",
    "json": "any JSON file",
}

STRUCTURED_YAML = {"github-workflow", "github-action", "dependabot", "gitlab-ci",
                   "docker-compose", "kubernetes", "yaml", "helm-values", "azure-pipelines",
                   "circleci", "bitbucket-pipelines", "cloudformation", "ansible", "kustomize"}
STRUCTURED_JSON = {"mcp-config", "claude-settings", "vscode-settings", "npm-package", "json", "claude-plugin"}

_AGENT_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "agent.md", "gemini.md",
    ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md",
    "skill.md", ".goosehints", "conventions.md",
}
_MCP_NAMES = {
    "mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_settings.json",
    "cline_mcp_settings.json", "mcp_config.json", ".claude.json",
}
_TEMPLATED = re.compile(r"\{\{-?\s*(\.|\$|include|if|else|end|range|with|define|template|toYaml|tpl|default|required|printf|quote)")
# Go-template action that is clearly Helm (not a GitHub ``${{ }}`` expression).
_HELM_ACTION = re.compile(r"(?<!\$)\{\{-?[ \t]{0,20}(\.|\$|include\b|if\b|else\b|end\b|range\b|with\b|define\b|template\b|toYaml\b|tpl\b|default\b|required\b|printf\b|quote\b)")
_CFN_TYPE_RE = re.compile(r"[\"']?Type[\"']?[ \t]{0,10}:[ \t]{0,10}[\"']?AWS::")
_K8S_RE = re.compile(r"^apiVersion:\s*\S+", re.M)
_K8S_KIND_RE = re.compile(r"^kind:\s*\S+", re.M)


_CI_TYPES = {"github-workflow", "github-action", "dependabot", "gitlab-ci", "azure-pipelines",
             "circleci", "bitbucket-pipelines", "docker-compose", "kustomize"}


_AZ_TOP = re.compile(r"^(?:trigger|pr|pool|stages|jobs|steps|resources|variables)[ \t]*:", re.M)
_AZ_TOP_STRONG = re.compile(r"^(?:trigger|pr|pool|stages|jobs|steps)[ \t]*:", re.M)
_AZ_STEP = re.compile(r"^[ \t]*-[ \t]+(?:task[ \t]*:[ \t]*[\w.-]+@\d|(?:script|bash|powershell|pwsh|checkout|download|publish|template)[ \t]*:)", re.M)
_AZ_TASK = re.compile(r"^[ \t]*(?:-[ \t]+)?task[ \t]*:[ \t]*[\w.-]+@\d", re.M)
_AZ_POOL = re.compile(r"^[ \t]*vmImage[ \t]*:", re.M)
_AZ_NOT = re.compile(r"^[ \t]*(?:runs-on|uses)[ \t]*:|^on[ \t]*:|^\s*(?:apiVersion|AWSTemplateFormatVersion|hosts)[ \t]*:|"
                     r"^[ \t]*(?:stage)[ \t]*:[ \t]*\S+[ \t]*$|^[ \t]*script[ \t]*:[ \t]*$", re.M)


def _looks_like_azure(text: str, types: set) -> bool:
    """OZ-030 / QA2: Azure Pipelines by content (a pipeline under any file name): a top-level
    trigger/pr/pool/stages/jobs/steps key AND an Azure step (``- task: Name@1``,
    ``- script:``, ``- bash:`` ...) or ``vmImage``. GitHub workflows (runs-on/uses/on),
    GitLab CI (``script:`` keys, ``stage:``), Kubernetes and Ansible stay what they are."""
    if types & (_CI_TYPES | {"ansible", "kubernetes", "cloudformation", "helm-values"}):
        return False
    if len(text) > 1_000_000 or not _AZ_TOP_STRONG.search(text):
        return False
    if _AZ_NOT.search(text):
        return False
    return bool(_AZ_TASK.search(text) or _AZ_STEP.search(text) or _AZ_POOL.search(text))


def classify(rel: str, text: Optional[str] = None) -> set:
    """Return the set of file types for a relative path (and optional content)."""
    p = rel.replace("\\", "/")
    low = p.lower()
    name = low.rsplit("/", 1)[-1]
    ext = os.path.splitext(name)[1]
    types = {"text"}

    is_yaml = ext in (".yml", ".yaml")
    is_json = ext in (".json", ".jsonc", ".json5") or name in (".mcp.json", ".claude.json")

    if is_yaml:
        types.add("yaml")
    if is_json:
        types.add("json")
    if ext in SOURCE_EXT:
        types.add("source")
    if ext in (".sh", ".bash", ".zsh"):
        types.add("shell")

    if is_yaml and re.search(r"(^|/)\.github/workflows/[^/]+$", low):
        types.add("github-workflow")
    if name in ("action.yml", "action.yaml"):
        types.add("github-action")
    if is_yaml and re.search(r"(^|/)\.github/dependabot\.ya?ml$", low):
        types.add("dependabot")
    if name == ".gitlab-ci.yml" or (is_yaml and "/.gitlab/ci/" in "/" + low):
        types.add("gitlab-ci")
    if (name in ("dockerfile", "containerfile") or name.startswith(("dockerfile.", "dockerfile-", "dockerfile_"))
            or name.endswith(".dockerfile") or name.endswith(".containerfile")):
        types.add("dockerfile")
    if is_yaml and re.match(r"^(docker-)?compose([.-][\w.-]*)?\.ya?ml$", name):
        types.add("docker-compose")
    if ext in (".tf", ".tfvars"):
        types.add("terraform")
    if name == "package.json":
        types.add("npm-package")
    if name == ".npmrc":
        types.add("npmrc")
    if name == ".pypirc":
        types.add("pypirc")
    if re.match(r"^(requirements|constraints)([\w.-]*)\.(txt|in)$", name):
        types.add("python-requirements")
    if name == ".env" or (name.startswith(".env.") and not name.endswith((".example", ".sample", ".template", ".dist"))):
        types.add("env-file")

    if name in _MCP_NAMES or re.search(r"(^|/)\.(cursor|vscode|windsurf|codeium/windsurf|amazonq|aws/amazonq|roo|kiro/settings|gemini)/mcp(_config)?\.json$", low):
        types.add("mcp-config")
    # OZ-032: Gemini CLI, Continue, Zed (context_servers), Amazon Q agents, Codex (TOML)
    if (re.search(r"(^|/)\.gemini/settings\.json$", low)
            or re.search(r"(^|/)\.continue/(config\.(ya?ml|json)|mcpservers/(.*/)?[^/]+\.(ya?ml|json))$", low)
            or re.search(r"(^|/)\.?zed/settings\.json$", low)
            or re.search(r"(^|/)\.(aws/)?amazonq/(cli-)?agents?/[^/]+\.json$|(^|/)\.amazonq/default\.json$", low)):
        types.add("mcp-config")
    if re.search(r"(^|/)\.codex/config\.toml$", low):
        types.add("mcp-config")
        types.add("toml")
    if re.search(r"(^|/)\.claude-plugin/(plugin|marketplace)\.json$", low):
        types.add("claude-plugin")
    if re.search(r"(^|/)\.claude/settings(\.local)?\.json$", low) or name == "managed-settings.json":
        types.add("claude-settings")
    if re.search(r"(^|/)(\.vscode|code/user|code - insiders/user|cursor/user|vscodium/user)/settings\.json$", low):
        types.add("vscode-settings")
    if (name in _AGENT_NAMES
            or re.search(r"(^|/)\.cursor/rules/[^/]+\.mdc?$", low)
            or re.search(r"(^|/)\.claude/(commands|agents|rules|skills)/(.*/)?[^/]+\.md$", low)
            or re.search(r"(^|/)\.github/(instructions|prompts|chatmodes)/[^/]+\.md$", low)
            or re.search(r"(^|/)\.(windsurf|clinerules|kiro/steering|amazonq/rules|roo/rules|continue/rules|trae/rules)/(.*/)?[^/]+\.mdc?$", low)):
        types.add("agent-instructions")

    if is_yaml and (re.match(r"^azure-pipelines([.-][\w.-]*)?\.ya?ml$", name)
                    or re.search(r"(^|/)\.azure-pipelines/(.*/)?[^/]+\.ya?ml$", low)):
        types.add("azure-pipelines")
    if is_yaml and re.search(r"(^|/)\.circleci/config\.ya?ml$", low):
        types.add("circleci")
    if name in ("bitbucket-pipelines.yml", "bitbucket-pipelines.yaml"):
        types.add("bitbucket-pipelines")
    if name == "jenkinsfile" or name.startswith("jenkinsfile.") or name.endswith(".jenkinsfile"):
        types.add("jenkinsfile")
    if name in ("kustomization.yaml", "kustomization.yml"):
        types.add("kustomize")
    if is_yaml and not (types & _CI_TYPES) and (
            re.search(r"(^|/)(tasks|handlers)/[^/]+\.ya?ml$", low)
            or re.search(r"(^|/)roles/[^/]+/(tasks|handlers)/(.*/)?[^/]+\.ya?ml$", low)
            or re.search(r"(^|/)playbooks/(.*/)?[^/]+\.ya?ml$", low)
            or re.match(r"^(site|playbook[\w.-]*)\.ya?ml$", name)):
        types.add("ansible")

    if text is not None:
        if (is_yaml or is_json) and "AWSTemplateFormatVersion" in text or (
                (is_yaml or is_json) and "Resources" in text and _CFN_TYPE_RE.search(text)):
            types.add("cloudformation")
        if is_yaml and "azure-pipelines" not in types and _looks_like_azure(text, types):
            types.add("azure-pipelines")
        if is_yaml and "github-workflow" not in types and "gitlab-ci" not in types:
            if _K8S_RE.search(text) and _K8S_KIND_RE.search(text):
                types.add("kubernetes")
        if is_json and "mcp-config" not in types:
            if '"mcpServers"' in text:
                types.add("mcp-config")
            elif "\\" in text and any(s == "mcpServers" for _, s in json_escaped_strings(text)):
                types.add("mcp-config")  # "mcp\u0053ervers": the parsed key is what counts
    return types


_JSON_STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
MAX_ESCAPED_STRINGS = 50_000


def json_escaped_strings(text: str) -> list:
    """[(offset, decoded)] for every JSON string token that contains a backslash escape
    (``\\u200b``, ``\\udb40\\udc41`` ...). Comments are blanked first, so quotes inside them
    cannot pair up with real strings. Offsets index ``text``."""
    cleaned = strip_jsonc(text) if ("//" in text or "/*" in text) else text
    out = []
    for m in _JSON_STRING.finditer(cleaned):
        body = m.group(1)
        if "\\" not in body:
            continue
        try:
            out.append((m.start(), json.loads(m.group(0), strict=False)))
        except ValueError:
            continue
        if len(out) >= MAX_ESCAPED_STRINGS:
            break
    return out


@dataclass
class Target:
    rel: str                       # path shown in reports (posix style)
    text: str
    types: set = field(default_factory=set)
    abs_path: Optional[str] = None
    root_rel: Optional[str] = None   # path relative to its scan root (for context checks)
    fp_path: str = ""                # stable path used in fingerprints/baselines
    _docs: object = None
    _lines: Optional[list] = None
    _nl: Optional[list] = None
    _view: Optional[tuple] = None
    _escaped: Optional[list] = None
    parse_error: Optional[str] = None
    templated: bool = False          # Go-templated YAML we could not neutralize (structural checks skipped)
    helm: bool = False               # Helm template: parsed after Go-template neutralization (OZ-029)
    inline_suppressed: int = 0       # findings silenced by zirh-ignore comments
    scan_errors: list = field(default_factory=list)   # per-file problems (time budget, crashes)
    tainted_lines: set = field(default_factory=set)   # lines holding a secret we cannot mask exactly

    @property
    def lines(self) -> list:
        """Single line model: split on "\\n" only (a trailing "\\r" is dropped). Snippets,
        ``zirh-ignore`` and offset->line all use this, so \\f, \\v, \\x85, U+2028 ...
        cannot shift line numbers."""
        if self._lines is None:
            self._lines = [ln[:-1] if ln.endswith("\r") else ln for ln in self.text.split("\n")]
        return self._lines

    def line_text(self, n: int) -> str:
        ls = self.lines
        return ls[n - 1] if 1 <= n <= len(ls) else ""

    @property
    def scan_view(self) -> tuple:
        """(text, newline offsets, line map) that content regexes run on (SEC2-#3, OZ-028).
        Normally the file itself. A line longer than LONG_LINE is split into overlapping
        windows of LONG_LINE characters, each a line of its own in the view, so one ``re``
        call never sees a huge line (Python's ``re`` cannot be interrupted). ``line map``
        translates a view line back to the real line (None = identity). Beyond
        MAX_WINDOWS windows per line the rest is not scanned and a note is added to
        ``scan_errors``."""
        if self._view is None:
            text = self.text
            if len(text) <= LONG_LINE or max(map(len, text.split("\n"))) <= LONG_LINE:
                self._view = (text, self.newlines, None)
            else:
                out, lmap, skipped = [], [], []
                for i, ln in enumerate(text.split("\n"), 1):
                    if len(ln) <= LONG_LINE:
                        out.append(ln)
                        lmap.append(i)
                        continue
                    step = LONG_LINE - LONG_OVERLAP
                    for w, start in enumerate(range(0, len(ln), step)):
                        if w >= MAX_WINDOWS:
                            skipped.append(i)
                            break
                        out.append(ln[start:start + LONG_LINE])
                        lmap.append(i)
                        if start + LONG_LINE >= len(ln):
                            break
                if skipped:
                    self.scan_errors.append(
                        f"line(s) {', '.join(map(str, skipped[:3]))} are longer than "
                        f"{MAX_WINDOWS * LONG_LINE // 1024} KB: the rest of such lines was "
                        "not scanned by content rules")
                vt = "\n".join(out)
                self._view = (vt, newline_offsets(vt), lmap)
        return self._view

    @property
    def newlines(self) -> list:
        if self._nl is None:
            self._nl = newline_offsets(self.text)
        return self._nl

    def line_of_offset(self, off: int) -> int:
        return bisect_left(self.newlines, off) + 1

    @property
    def escaped_strings(self) -> list:
        """Decoded JSON strings that were written with escapes: (offset, value)."""
        if self._escaped is None:
            self._escaped = (json_escaped_strings(self.text)
                             if "\\" in self.text and self.types & STRUCTURED_JSON else [])
        return self._escaped

    @property
    def structured(self) -> bool:
        return bool(self.types & (STRUCTURED_YAML | STRUCTURED_JSON))

    @property
    def docs(self) -> Optional[list]:
        """Parsed documents, or None if the file is not structured / invalid."""
        if self._docs is None:
            if not self.structured:
                self._docs = False
            else:
                try:
                    if "toml" in self.types:
                        self._docs = parse_toml(self.text)
                    elif self.types & STRUCTURED_JSON and "yaml" not in self.types:
                        self._docs = parse_json(self.text)
                    else:
                        src = neutralize_go_template(self.text) if self.helm else self.text
                        docs, err = parse_yaml_partial(src)
                        if err is not None:
                            if not docs:
                                raise err
                            # a later document is broken: the valid ones before it are still
                            # scanned, only the broken one is reported (QA2 / OZ-001)
                            if _TEMPLATED.search(self.text):
                                self.templated = True
                            else:
                                self.parse_error = f"{err} (the {len(docs)} valid document(s) before it were still scanned)"
                        self._docs = docs
                except ParseError as exc:
                    if _TEMPLATED.search(self.text):
                        self.templated = True
                    else:
                        self.parse_error = str(exc)
                    self._docs = False  # Go-templated YAML we cannot neutralize: structural checks skipped
        return self._docs or None


_FILL = "\x01"
_CONTROL_WORDS = {"if", "else", "end", "range", "with", "define", "block", "break", "continue"}
_ACTION_HEAD = re.compile(r"\{\{-?[ \t]*(/\*|[A-Za-z_]+|\$[\w]*[ \t]*:?=)")
_ACTION_COMMENT_END = re.compile(r"\*/[ \t]*-?\}\}")
MAX_ACTION_LINES = 100   # an action that would swallow more lines than this is not an action


def _action_close(lines: list, li: int, col: int) -> Optional[tuple]:
    """(line index, column after ``}}``) of the action opened at lines[li][col:], or None
    when it is not closed within MAX_ACTION_LINES lines."""
    head = _ACTION_HEAD.match(lines[li], col)
    comment = bool(head and head.group(1) == "/*")
    rx = _ACTION_COMMENT_END if comment else None
    start = col + 2
    for k in range(li, min(len(lines), li + MAX_ACTION_LINES + 1)):
        ln = lines[k]
        pos = start if k == li else 0
        if rx is not None:
            m = rx.search(ln, pos)
            if m:
                return k, m.end()
        else:
            e = ln.find("}}", pos)
            if e != -1:
                return k, e + 2
    return None


def _is_control(lines: list, li: int, col: int) -> bool:
    m = _ACTION_HEAD.match(lines[li], col)
    if not m:
        return False
    g = m.group(1)
    return g == "/*" or g in _CONTROL_WORDS or g.startswith("$")


_SPECIAL = re.compile(r"[{#'\"\\]")


def _go_spans(lines: list) -> dict:
    """{line index: [(start, end, kind)]} for every Go-template action outside YAML
    comments. kind: "c" control (if/end/...), "v" value, "m" interior of a multi-line action."""
    spans: dict = {}
    n = len(lines)
    li = 0
    while li < n:
        ln = lines[li]
        if "{{" not in ln:
            li += 1
            continue
        pos, quote, m = 0, None, len(ln)
        while pos < m:
            sm = _SPECIAL.search(ln, pos)
            if not sm:
                break
            pos = sm.start()
            ch = ln[pos]
            if ch == "{":
                if not ln.startswith("{{", pos):
                    pos += 1
                    continue
                close = _action_close(lines, li, pos)
                if close is None:
                    pos += 2
                    continue
                k, e = close
                kind = "c" if _is_control(lines, li, pos) else "v"
                if k == li:
                    spans.setdefault(li, []).append((pos, e, kind))
                    pos = e
                    continue
                spans.setdefault(li, []).append((pos, m, kind))
                for mid in range(li + 1, k):
                    spans.setdefault(mid, []).append((0, len(lines[mid]), "m"))
                spans.setdefault(k, []).append((0, e, "m"))
                li, ln = k, lines[k]
                pos, quote, m = e, None, len(ln)
                continue
            if ch == "#":
                if quote is None and (pos == 0 or ln[pos - 1] in " \t"):
                    break          # a YAML comment: never interpreted
            elif ch == "\\":
                if quote == '"':
                    pos += 1
            elif quote is None:
                if pos == 0 or ln[pos - 1] in " \t:-[{,":
                    quote = ch
            elif quote == ch:
                quote = None
            pos += 1
        li += 1
    return spans


def neutralize_go_template(text: str) -> str:
    """OZ-029: turn a Helm / Go template into parseable YAML WITHOUT moving any line and
    without changing any line's length.

    * ``#`` comments are never interpreted: a ``{{`` / ``}}`` inside a YAML comment can
      neither open nor close an action (SEC2-#1: ``# {{ if .a`` ... ``# }}`` used to blank
      everything in between);
    * every ``{{ ... }}`` action (also multi-line ones) is blanked in place; one that is
      not closed within MAX_ACTION_LINES lines stays text, so a stray ``{{`` cannot
      swallow the rest of the file;
    * a line that held only actions becomes a ``#`` comment line, so ``{{- if }}`` /
      ``{{- end }}`` / ``{{- include ... | nindent 4 }}`` disappear while the YAML between
      them stays content;
    * control actions (if/else/end/range/with/define, ``$x :=``, comments) sharing a line
      with YAML are blanked (a leading one moves the YAML to its column, so the content
      is never lost); value actions become a same-length placeholder ``${___}`` (a
      variable reference, which the rules already treat as "not a literal")."""
    text = text.replace(_FILL, " ")
    lines = text.split("\n")
    spans = _go_spans(lines)
    for li, sp in spans.items():
        ln = lines[li]
        width = len(ln)
        sp = sorted(sp)
        keep = list(ln)
        for s0, e0, kind in sp:
            if kind == "v":
                run = e0 - s0
                keep[s0:e0] = list("${" + "_" * (run - 3) + "}" if run >= 4 else "_" * run)
            else:
                keep[s0:e0] = [" "] * (e0 - s0)
        covered = [False] * width
        for s0, e0, _ in sp:
            for x in range(s0, e0):
                covered[x] = True
        has_yaml = any(not covered[x] and not ln[x].isspace() for x in range(width))
        if not has_yaml:
            lines[li] = "#" + " " * (width - 1) if width else ln
            continue
        out = "".join(keep)
        lead = 0
        while (lead < len(sp) and sp[lead][2] == "c"
               and not ln[:sp[lead][0]].strip()
               and (lead == 0 or not ln[sp[lead - 1][1]:sp[lead][0]].strip())):
            lead += 1
        if lead:   # leading control action(s): the YAML after them moves to their column
            s0, e0 = sp[0][0], sp[lead - 1][1]
            out = (out[:s0] + out[e0:].lstrip(" ")).ljust(width)
        lines[li] = out
    return "\n".join(lines)


@lru_cache(maxsize=512)
def _isfile(path: str) -> bool:
    return os.path.isfile(path)


_TEMPLATES_DIR = re.compile(r"(^|/)templates/")
_CHART_HINT = re.compile(r"(^|/)[\w.-]*charts?[\w.-]*/")


def _helm_chart_for(rel: str, abs_path: Optional[str]) -> bool:
    """True when the file lives under ``<chart>/templates/`` of a real Helm chart: the
    directory holding ``templates/`` has a Chart.yaml (SEC2-#1). Without file-system
    knowledge (virtual targets) the path hint ``.../templates/...`` (plus a ``chart`` name
    hint or a root-level ``templates/``) decides."""
    if abs_path:
        parts = os.path.abspath(abs_path).replace("\\", "/").split("/")
        for idx in range(len(parts) - 2, 0, -1):
            if parts[idx] == "templates":
                base = "/".join(parts[:idx])
                if _isfile(base + "/Chart.yaml"):
                    return True
                # QA corpus layout: charts/<name>/templates/ without a Chart.yaml
                if _isfile(base + "/values.yaml") or _CHART_HINT.search(base.lower() + "/"):
                    return True
        return False
    low = rel.replace("\\", "/").lower()
    m = _TEMPLATES_DIR.search(low)
    if not m:
        return False
    return m.start() == 0 or bool(_CHART_HINT.search(low[:m.start() + 1]))


def _refine_helm(t: "Target") -> None:
    """OZ-029: Helm templates (under a chart's templates/ or YAML with Go directives) and
    values files (values*.yaml beside Chart.yaml)."""
    if "yaml" not in t.types or t.types & {"github-workflow", "github-action", "gitlab-ci",
                                          "azure-pipelines", "circleci", "bitbucket-pipelines",
                                          "ansible"}:
        return
    low = t.rel.replace("\\", "/").lower()
    name = low.rsplit("/", 1)[-1]
    if re.match(r"^values([.-][\w.-]*)?\.ya?ml$", name):
        if t.abs_path:
            d = os.path.dirname(os.path.abspath(t.abs_path))
            if _isfile(os.path.join(d, "Chart.yaml")):
                t.types.add("helm-values")
        elif re.search(r"(^|/)[\w.-]*charts?[\w.-]*/", low):
            t.types.add("helm-values")  # virtual file (inline test / MCP): path hint only
        return
    if len(t.text) <= 1_000_000 and "{{" in t.text and _helm_chart_for(t.rel, t.abs_path):
        t.helm = True


def make_target(rel: str, text: str, abs_path: Optional[str] = None,
                root_rel: Optional[str] = None) -> Target:
    if text.startswith("\ufeff"):
        text = text[1:]
    types = classify(rel, text)
    if abs_path:
        # classify by the absolute path too, so `zirh scan .github` still sees
        # workflows/ci.yml as .github/workflows/ci.yml
        try:
            types |= classify(os.path.abspath(abs_path), text)
        except (ValueError, OSError):
            pass
    t = Target(rel=rel, text=text, types=types, abs_path=abs_path,
               root_rel=root_rel if root_rel is not None else rel,
               fp_path=stable_path(abs_path, rel))
    _refine_helm(t)
    _refine_kubernetes(t)
    _refine_compose(t)
    _refine_ansible(t)
    return t


_K8S_HINT = re.compile(r"apiVersion|api\\u0056ersion", re.I)


def _refine_compose(t: "Target") -> None:
    """Compose files under other names (``deploy/stack.yml`` used with ``-f``): a root
    ``services`` mapping whose entries have image/build."""
    if "docker-compose" in t.types or "yaml" not in t.types or "services" not in t.text:
        return
    if "github-workflow" in t.types or "gitlab-ci" in t.types or len(t.text) > 1_000_000:
        return
    for d in t.docs or ():
        v = d.value
        svc = v.get("services") if isinstance(v, dict) else None
        if isinstance(svc, dict) and svc and any(
                isinstance(x, dict) and ("image" in x or "build" in x) for x in svc.values()):
            t.types.add("docker-compose")
            return


_ANSIBLE_PLAY_KEYS = {"tasks", "pre_tasks", "post_tasks", "roles", "handlers"}


def _refine_ansible(t: "Target") -> None:
    """OZ-031: a playbook under any name: a root list whose entries have ``hosts`` plus
    tasks/roles."""
    if "ansible" in t.types or "yaml" not in t.types or "hosts" not in t.text:
        return
    if t.types & _CI_TYPES or "kubernetes" in t.types or "cloudformation" in t.types:
        return
    if len(t.text) > 1_000_000 or not any(k in t.text for k in _ANSIBLE_PLAY_KEYS):
        return
    for d in t.docs or ():
        v = d.value
        if isinstance(v, list) and any(isinstance(x, dict) and "hosts" in x
                                       and _ANSIBLE_PLAY_KEYS & set(x) for x in v):
            t.types.add("ansible")
            return


def _refine_kubernetes(t: "Target") -> None:
    """Kubernetes by *parsed* content: flow style, quoted keys, ``apiVersion : v1`` and
    JSON manifests carry apiVersion + kind even when no line starts with them."""
    if "kubernetes" in t.types or not (t.types & {"yaml", "json"}) or "gitlab-ci" in t.types:
        return
    if len(t.text) > 1_000_000 or not ("kind" in t.text and _K8S_HINT.search(t.text)):
        return
    docs = t.docs
    for d in docs or ():
        v = d.value
        if isinstance(v, dict) and isinstance(v.get("apiVersion"), str) and isinstance(v.get("kind"), str):
            if "github-workflow" in t.types and ("jobs" in v or "on" in v):
                continue
            t.types.add("kubernetes")
            return


def stable_path(abs_path: Optional[str], rel: str) -> str:
    """Path used for fingerprints: relative to the current directory when the file is
    inside it (so `zirh scan .` and `zirh scan file` agree), else as shown."""
    if abs_path:
        try:
            r = os.path.relpath(os.path.abspath(abs_path))
            if not r.startswith(".."):
                return r.replace(os.sep, "/")
        except ValueError:  # different drive on Windows
            pass
    return rel


def _is_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def read_text_ex(path: str, max_bytes: int, allow_binary: bool = False) -> tuple:
    """Return (text or None, reason). ``reason`` explains a skip; with ``allow_binary`` a
    NUL-containing file is still decoded (reason ``binary``) so it can be scanned."""
    try:
        st = os.lstat(path)
    except OSError:
        return None, "unreadable"
    if not os.path.isfile(path) or os.path.islink(path):
        return None, "not a regular file"
    if st.st_size > max_bytes:
        return None, "larger than --max-file-size"
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError:
        return None, "unreadable"
    if len(data) > max_bytes:
        return None, "larger than --max-file-size"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16"), ""
        except UnicodeDecodeError:
            return None, "undecodable UTF-16"
    if _is_binary(data[:8192]):
        if allow_binary:
            return data.decode("utf-8", errors="replace"), "binary"
        return None, "binary (NUL byte)"
    return data.decode("utf-8", errors="replace"), ""


def read_text(path: str, max_bytes: int) -> Optional[str]:
    return read_text_ex(path, max_bytes)[0]


SECURITY_TYPES = {"github-workflow", "github-action", "mcp-config", "claude-settings",
                  "vscode-settings", "agent-instructions",
                  "env-file", "npmrc", "pypirc"}


def is_security_path(rel: str, abs_path: Optional[str] = None) -> bool:
    """True for files whose silent skipping would be an evasion (workflows, MCP / agent /
    Claude configs). Decided from the path alone."""
    types = classify(rel)
    if abs_path:
        try:
            types |= classify(os.path.abspath(abs_path))
        except (ValueError, OSError):
            pass
    return bool(types & SECURITY_TYPES)


def _excluded(rel: str, patterns: Iterable[str]) -> bool:
    for pat in patterns:
        pat = pat.strip()
        if not pat:
            continue
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat.rstrip("/") + "/*"):
            return True
        if "/" not in pat.rstrip("/") and any(fnmatch.fnmatch(part, pat.rstrip("/")) for part in rel.split("/")):
            return True
    return False


@dataclass
class DiscoveryStats:
    files_seen: int = 0
    skipped_large_or_binary: int = 0
    skipped_excluded: int = 0
    skipped_symlinks: int = 0
    unreadable_dirs: int = 0
    unreadable_paths: list = field(default_factory=list)


def discover(paths: list, excludes: Iterable[str] = (), max_bytes: int = DEFAULT_MAX_BYTES,
             stats: Optional[DiscoveryStats] = None) -> Iterable[tuple]:
    """Yield (shown_path, abs_path, root_relative_path) for candidate files.
    Never follows symlinks."""
    excludes = list(excludes)
    stats = stats or DiscoveryStats()
    seen: set = set()
    for raw in paths:
        root = Path(raw).expanduser()
        if root.is_file() and not root.is_symlink():
            key = os.path.realpath(root)
            if key in seen:
                continue
            seen.add(key)
            cwd_rel = stable_path(str(root), root.as_posix())
            if _excluded(cwd_rel, excludes):
                stats.skipped_excluded += 1
                continue
            stats.files_seen += 1
            yield root.as_posix(), str(root), cwd_rel
            continue
        if root.is_symlink():
            stats.skipped_symlinks += 1
            continue
        if not root.is_dir():
            continue
        def _onerror(exc: OSError) -> None:
            stats.unreadable_dirs += 1
            stats.unreadable_paths.append(str(getattr(exc, "filename", "") or root))

        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_onerror):
            rel_dir = os.path.relpath(dirpath, root)
            rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
            keep = []
            for d in sorted(dirnames):
                rel = f"{rel_dir}/{d}" if rel_dir else d
                if d in SKIP_DIRS or os.path.islink(os.path.join(dirpath, d)):
                    continue
                if _excluded(rel, excludes):
                    stats.skipped_excluded += 1
                    continue
                keep.append(d)
            dirnames[:] = keep
            for f in sorted(filenames):
                rel = f"{rel_dir}/{f}" if rel_dir else f
                full = os.path.join(dirpath, f)
                if os.path.islink(full):
                    stats.skipped_symlinks += 1
                    continue
                rp = os.path.realpath(full)
                if rp in seen:
                    continue
                seen.add(rp)
                if _excluded(rel, excludes):
                    stats.skipped_excluded += 1
                    continue
                stats.files_seen += 1
                shown = rel if len(paths) == 1 else f"{root.as_posix().rstrip('/')}/{rel}"
                yield shown, full, rel


def agent_config_locations() -> list:
    """Well-known *global* AI-agent config files on this machine."""
    home = Path.home()
    cands = [
        home / ".claude.json",
        home / ".claude" / "settings.json",
        home / ".claude" / "settings.local.json",
        home / ".claude" / "CLAUDE.md",
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".gemini" / "settings.json",
        home / ".gemini" / "GEMINI.md",
        home / ".codex" / "AGENTS.md",
        home / ".codex" / "config.toml",
        home / ".continue" / "config.yaml",
        home / ".continue" / "config.json",
        home / ".roo" / "mcp.json",
        home / ".amazonq" / "default.json",
        home / ".amazonq" / "mcp.json",
        home / ".kiro" / "settings" / "mcp.json",
        home / ".aws" / "amazonq" / "mcp.json",
    ]
    # Cline / Roo keep their MCP settings in the VS Code extension storage, Zed under its config dir.
    ext = ("saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
           "rooveterinaryinc.roo-cline/settings/mcp_settings.json")
    if sys.platform == "darwin":
        sup = home / "Library" / "Application Support"
        cands += [sup / "Claude" / "claude_desktop_config.json",
                  sup / "Code" / "User" / "settings.json",
                  sup / "Code" / "User" / "mcp.json",
                  sup / "Cursor" / "User" / "settings.json",
                  home / ".config" / "zed" / "settings.json"]
        cands += [sup / "Code" / "User" / "globalStorage" / Path(e) for e in ext]
    elif os.name == "nt":
        appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        cands += [appdata / "Claude" / "claude_desktop_config.json",
                  appdata / "Code" / "User" / "settings.json",
                  appdata / "Code" / "User" / "mcp.json",
                  appdata / "Cursor" / "User" / "settings.json",
                  appdata / "Zed" / "settings.json"]
        cands += [appdata / "Code" / "User" / "globalStorage" / Path(e) for e in ext]
    else:
        cfg = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
        cands += [cfg / "Claude" / "claude_desktop_config.json",
                  cfg / "Code" / "User" / "settings.json",
                  cfg / "Code" / "User" / "mcp.json",
                  cfg / "Cursor" / "User" / "settings.json",
                  cfg / "zed" / "settings.json"]
        cands += [cfg / "Code" / "User" / "globalStorage" / Path(e) for e in ext]
    return [str(p) for p in cands if p.is_file()]
