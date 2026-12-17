"""Safe structured-data parsing with line numbers.

Design goals (a scanner must never be the weakest link):

* Nothing in a scanned file is ever *constructed* or executed. YAML is only
  *composed* into a node graph; we build plain Python values ourselves, so
  tags such as ``!!python/object/apply`` are inert strings/dicts.
* Alias expansion ("billion laughs") is bounded by a node budget, and nesting
  is bounded by a depth limit.
* Every value keeps the 1-based line it came from, so findings point at the
  exact line.
* YAML 1.1 "Norway problem": ``on:``/``yes``/``no`` are NOT booleans here
  (otherwise a GitHub workflow's ``on:`` key would turn into ``True``).
"""

from __future__ import annotations

import json
import re
from bisect import bisect_left
from dataclasses import dataclass, field
from typing import Any

import yaml

MAX_NODES = 250_000      # per FILE (all YAML documents together), not per document
MAX_DEPTH = 256
MAX_DOCS = 1000          # YAML documents per file


class ParseError(Exception):
    pass


class _Loader(yaml.SafeLoader):
    """SafeLoader whose implicit bool resolver follows YAML 1.2 (true/false)."""


_Loader.yaml_implicit_resolvers = {
    k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:bool"]
    for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_Loader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
    list("tTfF"),
)

_INT_RE = re.compile(r"^[-+]?(0|[1-9][0-9_]*)$")


@dataclass
class Document:
    value: Any
    lines: dict = field(default_factory=dict)  # path tuple -> 1-based line
    dups: dict = field(default_factory=dict)   # path of a REPEATED mapping key -> line of the repeat (OZ-032)

    def line_of(self, path: tuple) -> int:
        p = tuple(path)
        while p:
            if p in self.lines:
                return self.lines[p]
            p = p[:-1]
        return self.lines.get((), 1)


def newline_offsets(text: str) -> list:
    """Offsets of every ``\\n``: the ONE line model used everywhere (parser marks,
    snippets, ``zirh-ignore``, offset -> line). Other "line breaks" that PyYAML or
    ``str.splitlines`` know (\\f, \\v, \\x85, U+2028 ...) are ordinary characters."""
    out = []
    find = text.find
    i = find("\n")
    while i != -1:
        out.append(i)
        i = find("\n", i + 1)
    return out


class _Builder:
    """Builds plain values from a composed node graph. One instance (= one node
    budget) is shared by every document of a file."""

    def __init__(self, nl: list) -> None:
        self.count = 0
        self.nl = nl
        self.dups: dict = {}

    def _line(self, mark: yaml.Mark) -> int:
        # PyYAML counts \x85, U+2028/9 and a lone \r as line breaks; we map the character
        # index through our own table instead of trusting mark.line.
        return bisect_left(self.nl, mark.index) + 1

    def build(self, node: yaml.Node, path: tuple, lines: dict, depth: int = 0) -> Any:
        self.count += 1
        if self.count > MAX_NODES:
            raise ParseError("document too large or alias bomb (node budget exceeded)")
        if depth > MAX_DEPTH:
            raise ParseError("document nested too deeply")
        lines.setdefault(path, self._line(node.start_mark))

        if isinstance(node, yaml.MappingNode):
            out: dict = {}
            explicit: set = set()
            for knode, vnode in node.value:
                if knode.tag == "tag:yaml.org,2002:merge":
                    # lines of the anchored source stay real: a finding inside a merged
                    # block points at the anchor's line, not at the ``<<:`` line (OZ-040)
                    merged = self.build(vnode, path, lines, depth + 1)
                    items = merged if isinstance(merged, list) else [merged]
                    for m in items:
                        if isinstance(m, dict):
                            for mk, mv in m.items():
                                out.setdefault(mk, mv)
                    continue
                if isinstance(knode, yaml.ScalarNode):
                    key = knode.value
                else:  # complex keys are rare; stringify them
                    key = str(self.build(knode, path + ("<key>",), {}, depth + 1))
                # Report a mapping entry at its key's line (more intuitive than
                # the value's line for block mappings/sequences).
                if key in explicit:
                    lines.setdefault(path + (key,), self._line(knode.start_mark))
                    self.dups[path + (key,)] = self._line(knode.start_mark)
                else:   # an explicit key overrides a merged one (also its line)
                    lines[path + (key,)] = self._line(knode.start_mark)
                explicit.add(key)
                out[key] = self.build(vnode, path + (key,), lines, depth + 1)
            return out
        if isinstance(node, yaml.SequenceNode):
            return [
                self.build(child, path + (i,), lines, depth + 1)
                for i, child in enumerate(node.value)
            ]
        return _scalar(node)


def _scalar(node: yaml.ScalarNode) -> Any:
    tag, val = node.tag, node.value
    if tag == "tag:yaml.org,2002:bool":
        return val.lower() == "true"
    if tag == "tag:yaml.org,2002:null":
        return None
    if tag == "tag:yaml.org,2002:int" and _INT_RE.match(val):
        try:
            return int(val.replace("_", ""))
        except ValueError:
            return val
    if tag == "tag:yaml.org,2002:float":
        try:
            return float(val.replace("_", ""))
        except ValueError:
            return val
    return val  # strings, timestamps, custom/unsafe tags -> plain text


def parse_yaml_partial(text: str) -> tuple:
    """Parse every document of a YAML stream, keeping the valid documents that precede a
    broken one (QA2 / OZ-001). Returns ``(docs, error)``; ``error`` is a ParseError for the
    first broken document (``docs`` then holds the ones before it) or None. Budget
    problems (too many documents, alias bombs, depth) still raise ParseError."""
    docs: list[Document] = []
    builder = _Builder(newline_offsets(text))
    try:
        for node in yaml.compose_all(text, Loader=_Loader):
            if node is None:
                continue
            if len(docs) >= MAX_DOCS:
                raise ParseError(f"too many YAML documents (limit {MAX_DOCS})")
            lines: dict = {}
            builder.dups = {}
            value = builder.build(node, (), lines)
            docs.append(Document(value, lines, builder.dups))
    except ParseError:
        raise
    except RecursionError as exc:
        raise ParseError("document nested too deeply") from exc
    except yaml.YAMLError as exc:
        return docs, ParseError(f"invalid YAML: {str(exc).splitlines()[0]}")
    return docs, None


def parse_yaml(text: str) -> list[Document]:
    """Parse every document of a YAML stream. Raises ParseError."""
    docs, err = parse_yaml_partial(text)
    if err is not None:
        raise err
    return docs


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas from JSONC, keeping
    every newline so line numbers stay correct."""
    out = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in text[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    cleaned = "".join(out)
    # Second, string-aware pass: drop trailing commas before "}" / "]".
    res = []
    in_str = False
    i, n = 0, len(cleaned)
    while i < n:
        c = cleaned[i]
        if in_str:
            res.append(c)
            if c == "\\" and i + 1 < n:
                res.append(cleaned[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
        elif c == ",":
            j = i + 1
            while j < n and cleaned[j] in " \t\r\n":
                j += 1
            if j < n and cleaned[j] in "}]":
                res.append(" ")
                i += 1
                continue
        res.append(c)
        i += 1
    return "".join(res)


def parse_json(text: str) -> list[Document]:
    """Parse JSON / JSONC with line numbers. Raises ParseError."""
    cleaned = strip_jsonc(text)
    # Raw tabs are illegal inside JSON strings, so replacing them is lossless
    # for valid JSON and keeps the YAML composer happy.
    yaml_ready = cleaned.replace("\t", " ")
    try:
        docs = parse_yaml(yaml_ready)
        if len(docs) == 1 and isinstance(docs[0].value, (dict, list)):
            return docs
    except ParseError as exc:
        if "budget" in str(exc) or "deeply" in str(exc):
            raise
    # Fallback: strict JSON without precise lines.
    try:
        value = json.loads(cleaned)
    except (ValueError, RecursionError) as exc:
        raise ParseError(f"invalid JSON: {exc}") from exc
    return [Document(value, _approx_lines(value, cleaned))]


_JSON_TOKEN = re.compile(r'''\s*("(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^\s{}\[\]:,"]+)''', re.S)


def _approx_lines(value: Any, text: str) -> dict:
    """Line numbers for already-validated JSON, in linear time: one tokenizer pass,
    a newline-offset table and bisect (keys are matched by position, never searched)."""
    nl = newline_offsets(text)
    lines: dict = {(): 1}
    budget = 0
    # frames: [is_object, path, key_or_index]; for objects the slot holds the pending key
    stack: list = []
    pos, n = 0, len(text)
    match = _JSON_TOKEN.match
    while pos < n:
        m = match(text, pos)
        if not m:
            break
        pos = m.end()
        tok = m.group(1)
        start = m.start(1)
        budget += 1
        if budget > MAX_NODES * 4:
            raise ParseError("document too large")
        c = tok[0]
        top = stack[-1] if stack else None
        if c == ":":
            continue
        if c == ",":
            if top is not None:
                if top[0]:
                    top[2] = None
                else:
                    top[2] += 1
            continue
        if c in "}]":
            if stack:
                stack.pop()
            if stack and stack[-1][0]:
                stack[-1][2] = None
            continue
        if top is not None and top[0] and top[2] is None:
            # an object key
            try:
                key = json.loads(tok, strict=False) if c == '"' else tok
            except ValueError:
                key = tok[1:-1]
            top[2] = key
            lines.setdefault(top[1] + (key,), bisect_left(nl, start) + 1)
            continue
        # a value (scalar or container opener)
        if top is None:
            path = ()
        else:
            path = top[1] + (top[2],)
            lines.setdefault(path, bisect_left(nl, start) + 1)
        if c in "{[":
            stack.append([c == "{", path, None if c == "{" else 0])
        elif top is not None and top[0]:
            top[2] = None
    return lines


# --------------------------------------------------------------------------- #
# TOML (OZ-032: Codex ~/.codex/config.toml, [mcp_servers.<name>])
# --------------------------------------------------------------------------- #
try:  # Python 3.11+, or the ``tomli`` backport when installed
    import tomllib as _toml
except ImportError:  # pragma: no cover - depends on the interpreter
    try:
        import tomli as _toml  # type: ignore
    except ImportError:
        _toml = None

TOML_AVAILABLE = _toml is not None

_TOML_TABLE = re.compile(r"^[ \t]*\[\[?[ \t]*([^\]\n]{1,300}?)[ \t]*\]\]?[ \t]*(?:#.*)?$")
_TOML_KEY = re.compile(r"^[ \t]*((?:[A-Za-z0-9_-]+|\"[^\"\n]*\"|'[^'\n]*')(?:[ \t]*\.[ \t]*(?:[A-Za-z0-9_-]+|\"[^\"\n]*\"|'[^'\n]*'))*)[ \t]*=")
_TOML_PART = re.compile(r"[A-Za-z0-9_-]+|\"[^\"\n]*\"|'[^'\n]*'")


def _toml_path(dotted: str) -> tuple:
    return tuple(p[1:-1] if p[:1] in "\"'" else p for p in _TOML_PART.findall(dotted))


def _mask_toml_multiline(text: str) -> list:
    """Lines of ``text`` with the bodies of multi-line strings (``\"\"\"`` / ``\'\'\'``) blanked,
    so a ``[table]`` or ``key =`` written inside a string is not taken for a definition."""
    out = []
    ml = None            # the open multi-line delimiter
    for ln in text.replace("\r\n", "\n").split("\n"):  # CRLF files: keep `$` anchors working
        if ml is not None:
            end = -1
            i = 0
            while True:
                j = ln.find(ml, i)
                if j == -1:
                    break
                bs = 0
                k = j - 1
                while ml == '"""' and k >= 0 and ln[k] == "\\":
                    bs += 1
                    k -= 1
                if bs % 2 == 0:
                    end = j
                    break
                i = j + 1
            if end == -1:
                out.append("")
                continue
            cut = end + 3
            while ln[cut:cut + 1] == ml[0]:   # up to two quotes may directly precede the delimiter
                cut += 1
            ml = None
            ln = " " * cut + ln[cut:]
        # scan the rest of the line for strings / comments / an opening multi-line string
        i, n, res = 0, len(ln), None
        while i < n:
            c = ln[i]
            if c == "#":
                break
            if c in "\"'":
                if ln.startswith(c * 3, i):
                    ml = c * 3
                    res = ln[:i + 3]
                    # a single-line multi-line string: close on the same line
                    j = i + 3
                    while True:
                        e = ln.find(ml, j)
                        if e == -1:
                            break
                        bs, k = 0, e - 1
                        while ml == '"""' and k >= 0 and ln[k] == "\\":
                            bs += 1
                            k -= 1
                        if bs % 2 == 0:
                            ml = None
                            break
                        j = e + 1
                    if ml is None:
                        i = e + 3
                        while ln[i:i + 1] == c:
                            i += 1
                        res = None
                        continue
                    break
                j = i + 1
                while j < n and ln[j] != c:
                    j += 2 if (c == '"' and ln[j] == "\\") else 1
                i = j + 1
                continue
            i += 1
        out.append(res if res is not None else ln)
    return out


def _expand_array_path(path: tuple, arr: dict) -> tuple:
    """Insert the current ``[[array]]`` element index after every array-of-tables prefix."""
    full = []
    for j in range(1, len(path) + 1):
        full.append(path[j - 1])
        idx = arr.get(path[:j])
        if idx is not None:
            full.append(idx)
    return tuple(full)


def parse_toml(text: str) -> list[Document]:
    """Parse TOML with approximate line numbers (table headers and ``key =`` lines).
    Multi-line strings are masked before the line scan, array-of-tables elements get their
    own index, and a repeated definition maps to its LAST line (SEC2-#5).
    Needs ``tomllib`` (Python 3.11+) or ``tomli``; otherwise raises ParseError and the
    structural checks of that file are skipped."""
    if _toml is None:
        raise ParseError("TOML needs Python 3.11+ (tomllib) or the tomli package")
    try:
        value = _toml.loads(text)
    except (_toml.TOMLDecodeError, RecursionError, ValueError) as exc:
        raise ParseError(f"invalid TOML: {str(exc).splitlines()[0]}") from exc
    lines: dict = {(): 1}
    table: tuple = ()
    arr: dict = {}
    for i, ln in enumerate(_mask_toml_multiline(text), 1):
        m = _TOML_TABLE.match(ln)
        if m:
            raw = _toml_path(m.group(1))
            if ln.lstrip().startswith("[["):
                for k in [k for k in arr if len(k) > len(raw) and k[:len(raw)] == raw]:
                    del arr[k]
                arr[raw] = arr.get(raw, -1) + 1
            table = _expand_array_path(raw, arr)
            for j in range(1, len(table)):
                lines.setdefault(table[:j], i)
            lines[table] = i
            continue
        m = _TOML_KEY.match(ln)
        if m:
            key = _toml_path(m.group(1))
            base = table
            for j in range(1, len(key)):
                lines.setdefault(base + key[:j], i)
            lines[base + key] = i
    return [Document(value, lines)]
