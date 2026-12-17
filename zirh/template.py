"""Template model, loading and schema validation.

A template is a YAML file:

    id: gha-unpinned-action            # unique, kebab-case
    info:
      name: Third-party action not pinned to a commit SHA
      severity: medium                 # info|low|medium|high|critical
      description: ...
      remediation: ...
      references: [https://...]
      tags: [github-actions, supply-chain]
      cwe: CWE-829                     # optional
      secret: false                    # true -> matched values are redacted
    target:
      types: [github-workflow]         # see `zirh types`
      paths: ['regex on relative path'] # optional extra filter
    scope: jobs.*.steps.*              # optional: evaluate per structured node
    matchers-condition: and            # and|or (default and)
    matchers:
      - type: structure|regex|word|unicode|entropy
        ...
    tests:                             # executed by `zirh templates validate`
      - file: .github/workflows/ci.yml
        expect: match                  # match|no-match
        content: |
          ...

Templates are pure data: they cannot execute code.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from zirh.query import QueryError, parse_query
from zirh.targets import FILE_TYPES

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
MATCHER_TYPES = {"structure", "regex", "word", "unicode", "entropy", "group"}
UNICODE_CATEGORIES = {"bidi", "invisible", "tag"}
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,79}$")
BUILTIN_DIR = Path(__file__).parent / "templates"
# Patterns of every loaded secret template (with a "secret" group); used to scrub
# secret-looking values from every report line, whichever rule produced it.
SECRET_PATTERNS: list = []
_SECRET_SRC: set = set()


class TemplateError(ValueError):
    pass


@dataclass
class Matcher:
    type: str
    part: str = "content"           # content|value|filename (regex/word)
    query: Optional[list] = None      # list of parsed queries (union)
    query_src: Any = ""
    matchers: list = field(default_factory=list)   # sub-matchers for type: group
    patterns: list = field(default_factory=list)   # compiled regex
    words: list = field(default_factory=list)
    condition: str = "or"
    negative: bool = False
    case_insensitive: bool = False
    equals: Optional[list] = None
    key_patterns: list = field(default_factory=list)
    value_patterns: list = field(default_factory=list)
    exclude: list = field(default_factory=list)
    categories: list = field(default_factory=list)
    min_entropy: float = 3.5
    min_length: int = 12
    group: Optional[str] = None
    context: bool = False   # condition only: its evidence is not reported
    line_group: bool = False      # regex/entropy: report the line of the captured group, not of the match start
    exclude_defined: list = field(default_factory=list)   # regex/entropy: skip values defined earlier by these regexes
    duplicate_key: bool = False   # structure: only keys defined twice / differing only in case (OZ-032)


@dataclass
class Template:
    id: str
    name: str
    severity: str
    description: str
    remediation: str
    tags: list
    references: list
    cwe: Optional[str]
    secret: bool
    types: set
    path_patterns: list
    scope: Optional[tuple]
    condition: str
    matchers: list
    tests: list
    source: str = ""
    raw: dict = field(default_factory=dict, repr=False)

    @property
    def needs_structure(self) -> bool:
        return self.scope is not None or any(_needs_structure(m) for m in self.matchers)


def _needs_structure(m: "Matcher") -> bool:
    if m.type == "group":
        return any(_needs_structure(x) for x in m.matchers)
    return m.type == "structure" or m.part == "value"


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _compile(pats: list, ci: bool, where: str) -> list:
    out = []
    for p in pats:
        if not isinstance(p, str):
            raise TemplateError(f"{where}: pattern must be a string, got {p!r}")
        try:
            out.append(re.compile(p, (re.I if ci else 0) | re.M))
        except re.error as exc:
            raise TemplateError(f"{where}: invalid regex {p!r}: {exc}") from exc
    return out


def _query(src: Any, where: str) -> tuple:
    if not isinstance(src, str):
        raise TemplateError(f"{where}: query must be a string")
    try:
        return parse_query(src)
    except QueryError as exc:
        raise TemplateError(f"{where}: {exc}") from exc


def _queries(src: Any, where: str) -> list:
    srcs = src if isinstance(src, list) else [src]
    if not srcs:
        raise TemplateError(f"{where}: empty query list")
    return [_query(q, where) for q in srcs]


_MATCHER_KEYS = {
    "type", "part", "query", "regex", "words", "condition", "negative",
    "case-insensitive", "equals", "key-regex", "value-regex", "exclude-regex",
    "categories", "min-entropy", "min-length", "group", "name", "matchers", "context",
    "duplicate-key", "line-group", "exclude-defined-before",
}


def _build_matcher(m: dict, where: str) -> Matcher:
    if not isinstance(m, dict):
        raise TemplateError(f"{where}: matcher must be a mapping")
    unknown = set(m) - _MATCHER_KEYS
    if unknown:
        raise TemplateError(f"{where}: unknown matcher keys {sorted(unknown)}")
    mtype = m.get("type")
    if mtype not in MATCHER_TYPES:
        raise TemplateError(f"{where}: type must be one of {sorted(MATCHER_TYPES)}")
    ci = bool(m.get("case-insensitive", False))
    mt = Matcher(type=mtype, negative=bool(m.get("negative", False)), case_insensitive=ci,
                 context=bool(m.get("context", False)))
    mt.condition = m.get("condition", "or")
    if mt.condition not in ("and", "or"):
        raise TemplateError(f"{where}: condition must be and|or")
    mt.part = m.get("part", "value" if mtype == "structure" else "content")
    if mt.part not in ("content", "value", "filename"):
        raise TemplateError(f"{where}: part must be content|value|filename")
    if "query" in m:
        mt.query_src = m["query"]
        mt.query = _queries(m["query"], where)
    mt.exclude = _compile(_as_list(m.get("exclude-regex")), True, where)

    if mtype == "group":
        subs = m.get("matchers")
        if not isinstance(subs, list) or not subs:
            raise TemplateError(f"{where}: group matcher needs a non-empty 'matchers' list")
        mt.matchers = [_build_matcher(x, f"{where}.{i + 1}") for i, x in enumerate(subs)]
        mt.part = "content"
    elif mtype == "structure":
        if mt.query is None:
            raise TemplateError(f"{where}: structure matcher needs a query")
        if "equals" in m:
            mt.equals = _as_list(m["equals"])
        mt.duplicate_key = bool(m.get("duplicate-key", False))
        mt.key_patterns = _compile(_as_list(m.get("key-regex")), ci, where)
        mt.value_patterns = _compile(_as_list(m.get("value-regex")), ci, where)
    elif mtype == "regex":
        pats = _as_list(m.get("regex"))
        if not pats:
            raise TemplateError(f"{where}: regex matcher needs 'regex'")
        mt.patterns = _compile(pats, ci, where)
        mt.group = m.get("group")
        mt.line_group = bool(m.get("line-group", False))
        mt.exclude_defined = _compile(_as_list(m.get("exclude-defined-before")), True, where)
        for rx in mt.exclude_defined:
            if rx.groups < 1:
                raise TemplateError(f"{where}: exclude-defined-before needs one capture group")
        if mt.part == "value" and mt.query is None:
            raise TemplateError(f"{where}: part: value needs a query")
    elif mtype == "word":
        words = _as_list(m.get("words"))
        if not words or not all(isinstance(w, str) for w in words):
            raise TemplateError(f"{where}: word matcher needs a list of strings")
        mt.words = words
        mt.patterns = _compile([re.escape(w) for w in words], ci, where)
        if mt.part == "value" and mt.query is None:
            raise TemplateError(f"{where}: part: value needs a query")
    elif mtype == "unicode":
        cats = _as_list(m.get("categories")) or ["bidi", "invisible", "tag"]
        bad = set(cats) - UNICODE_CATEGORIES
        if bad:
            raise TemplateError(f"{where}: unknown unicode categories {sorted(bad)}")
        mt.categories = cats
    elif mtype == "entropy":
        pats = _as_list(m.get("regex"))
        if not pats:
            raise TemplateError(f"{where}: entropy matcher needs 'regex' with a capture group")
        mt.patterns = _compile(pats, ci, where)
        mt.group = m.get("group")
        mt.min_entropy = float(m.get("min-entropy", 3.5))
        mt.min_length = int(m.get("min-length", 12))
    return mt


_TOP_KEYS = {"id", "info", "target", "scope", "matchers-condition", "matchers", "tests"}
_INFO_KEYS = {"name", "severity", "description", "remediation", "references", "tags",
              "cwe", "secret", "author"}


def build_template(data: Any, source: str = "<memory>") -> Template:
    if not isinstance(data, dict):
        raise TemplateError(f"{source}: template must be a mapping")
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise TemplateError(f"{source}: unknown top-level keys {sorted(unknown)}")
    tid = data.get("id")
    if not isinstance(tid, str) or not _ID_RE.match(tid):
        raise TemplateError(f"{source}: id must be kebab-case (3-80 chars), got a {type(tid).__name__} of length {len(tid) if isinstance(tid, str) else 0}")
    where = f"{source} [{tid}]"
    info = data.get("info") or {}
    if not isinstance(info, dict):
        raise TemplateError(f"{where}: info must be a mapping")
    bad_info = set(info) - _INFO_KEYS
    if bad_info:
        raise TemplateError(f"{where}: unknown info keys {sorted(bad_info)}")
    for req in ("name", "severity", "description", "remediation"):
        if not isinstance(info.get(req), str) or not info[req].strip():
            raise TemplateError(f"{where}: info.{req} is required")
    sev = info["severity"].lower()
    if sev not in SEV_RANK:
        raise TemplateError(f"{where}: severity must be one of {SEVERITIES}")
    tags = [str(t) for t in _as_list(info.get("tags"))]
    target = data.get("target") or {}
    types = set(_as_list(target.get("types"))) or {"text"}
    unknown_types = types - set(FILE_TYPES)
    if unknown_types:
        raise TemplateError(f"{where}: unknown target types {sorted(unknown_types)}")
    path_patterns = _compile(_as_list(target.get("paths")), True, where)
    scope = _query(data["scope"], where) if "scope" in data else None
    cond = data.get("matchers-condition", "and")
    if cond not in ("and", "or"):
        raise TemplateError(f"{where}: matchers-condition must be and|or")
    raw_m = data.get("matchers")
    if not isinstance(raw_m, list) or not raw_m:
        raise TemplateError(f"{where}: at least one matcher is required")
    matchers = [_build_matcher(m, f"{where} matcher#{i + 1}") for i, m in enumerate(raw_m)]
    tests = data.get("tests") or []
    if not isinstance(tests, list):
        raise TemplateError(f"{where}: tests must be a list")
    for i, t in enumerate(tests):
        if not isinstance(t, dict) or not isinstance(t.get("content"), str) or not isinstance(t.get("file"), str):
            raise TemplateError(f"{where}: test #{i + 1} needs 'file' and 'content'")
        if t.get("expect", "match") not in ("match", "no-match"):
            raise TemplateError(f"{where}: test #{i + 1} expect must be match|no-match")
    if bool(info.get("secret", False)):
        for mt in matchers:
            if mt.type in ("regex", "entropy") and mt.group == "secret" and mt.part == "content":
                for rx in mt.patterns:
                    if rx.pattern not in _SECRET_SRC and "(?P<secret>" in rx.pattern:
                        _SECRET_SRC.add(rx.pattern)
                        SECRET_PATTERNS.append(rx)
    return Template(
        id=tid, name=info["name"].strip(), severity=sev,
        description=" ".join(info["description"].split()),
        remediation=" ".join(info["remediation"].split()),
        tags=tags, references=[str(r) for r in _as_list(info.get("references"))],
        cwe=info.get("cwe"), secret=bool(info.get("secret", False)), types=types,
        path_patterns=path_patterns, scope=scope, condition=cond, matchers=matchers,
        tests=tests, source=source, raw=data,
    )


def load_file(path: str) -> list:
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError as exc:
        # never echo the parser's context: the file may be any file (e.g. .git/config)
        mark = getattr(exc, "problem_mark", None)
        where = f" (invalid YAML at line {mark.line + 1})" if mark is not None else ""
        raise TemplateError(f"{path}: not a valid template file{where}") from None
    if not docs or not all(isinstance(d, dict) for d in docs):
        raise TemplateError(f"{path}: not a valid template file")
    return [build_template(d, path) for d in docs]


def iter_template_files(dirs: list) -> list:
    files = []
    for d in dirs:
        p = Path(d)
        if p.is_file():
            files.append(str(p))
            continue
        for root, _dirs, names in os.walk(p):
            for n in sorted(names):
                if n.endswith((".yml", ".yaml")):
                    files.append(os.path.join(root, n))
    return sorted(files)


def load_templates(dirs: Optional[list] = None, builtin: bool = True) -> list:
    sources = ([str(BUILTIN_DIR)] if builtin else []) + list(dirs or [])
    templates, seen = [], {}
    for f in iter_template_files(sources):
        for t in load_file(f):
            if t.id in seen:
                raise TemplateError(f"duplicate template id {t.id!r} in {f} and {seen[t.id]}")
            seen[t.id] = f
            templates.append(t)
    return templates
