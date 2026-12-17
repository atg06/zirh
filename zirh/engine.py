"""Matching engine: runs templates against targets and produces findings."""

from __future__ import annotations

import hashlib
import math
import re
import time
from bisect import bisect_left
import unicodedata
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Optional

from zirh.query import select
from zirh.targets import STRUCTURED_JSON, Target
from zirh.template import SECRET_PATTERNS, SEV_RANK, Matcher, Template

MAX_EVIDENCE = 50


@dataclass
class Evidence:
    line: int
    text: str
    detail: str = ""


@dataclass
class Finding:
    template_id: str
    name: str
    severity: str
    path: str
    line: int
    snippet: str
    description: str
    remediation: str
    tags: list
    references: list
    cwe: Optional[str]
    detail: str = ""
    fingerprint: str = ""
    context: str = ""          # "test" when the file looks like a test/fixture/doc/vendored path

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Unicode classes
# --------------------------------------------------------------------------- #
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
_INVISIBLE = ({0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF,
               0x180E, 0x3164, 0x115F, 0x1160, 0xFFA0, 0x2800, 0x00AD, 0x034F,
               0x2028, 0x2029} | set(range(0xFFF9, 0xFFFC)))
_TAG = set(range(0xE0000, 0xE0080))
_BIDI_CHARS = "".join(chr(c) for c in _BIDI)
_INVISIBLE_CHARS = "".join(chr(c) for c in _INVISIBLE)


def _char_class(cps: set) -> str:
    return "".join(f"\\U{cp:08x}" for cp in sorted(cps))


_PRECHECK = {
    "bidi": re.compile(f"[{_char_class(_BIDI)}]"),
    "invisible": re.compile(f"[{_char_class(_INVISIBLE)}\\uFE00-\\uFE0D\\U000E0100-\\U000E01EF]|[\\uFE00-\\uFE0F]{{2}}"),
    "tag": re.compile(f"[{_char_class(_TAG)}]"),
}


def _zwnj_in_word(prev: str, nxt: str) -> bool:
    """A lone ZWNJ with a (non-Latin) letter/mark on both sides is ordinary orthography
    ("می‌خواهم"); runs of them or ones next to non-letters are not."""
    if not prev or not nxt or ord(prev) < 0x0590:
        return False
    return unicodedata.category(prev)[0] in "LM" and unicodedata.category(nxt)[0] in "LM"


def _unicode_hits(text: str, cats: list) -> list:
    """Return [(line_no, description)] per offending line."""
    if not any(_PRECHECK[c].search(text) for c in cats):
        return []  # fast path: C-level scan, no suspicious code points at all
    want_bidi, want_inv, want_tag = "bidi" in cats, "invisible" in cats, "tag" in cats
    out = []
    line_no = 1
    line_hits: Counter = Counter()
    hidden_tag_text: list = []
    prev = ""

    def flush() -> None:
        if line_hits:
            desc = ", ".join(
                f"U+{cp:04X} {unicodedata.name(chr(cp), 'UNKNOWN')} x{n}"
                for cp, n in sorted(line_hits.items())[:6])
            if hidden_tag_text:
                decoded = "".join(hidden_tag_text)[:120]
                desc += f" | hidden text decoded: {decoded!r}"
            out.append((line_no, desc))

    chars = text
    n = len(chars)
    flag_run: list = []   # tag characters following U+1F3F4 (emoji subdivision flag)

    def close_flag() -> None:
        # A legitimate subdivision flag is 1F3F4 + 2-7 tags from [a-z0-9] + E007F.
        if flag_run:
            body = flag_run[:-1] if flag_run[-1] == 0xE007F else flag_run
            ok = (flag_run[-1] == 0xE007F and 2 <= len(body) <= 7 and
                  all(0xE0061 <= c <= 0xE007A or 0xE0030 <= c <= 0xE0039 for c in body))
            if not ok and want_tag:
                for c in flag_run:
                    line_hits[c] += 1
                    if 0xE0020 <= c <= 0xE007E:
                        hidden_tag_text.append(chr(c - 0xE0000))
            flag_run.clear()

    in_flag = False
    for i in range(n):
        ch = chars[i]
        cp = ord(ch)
        if ch == "\n":
            close_flag()
            in_flag = False
            flush()
            line_hits.clear()
            hidden_tag_text.clear()
            line_no += 1
            prev = ch
            continue
        if cp in _TAG:
            if in_flag:
                flag_run.append(cp)
                if cp == 0xE007F:
                    close_flag()
                    in_flag = False
            elif want_tag:
                line_hits[cp] += 1
                if 0xE0020 <= cp <= 0xE007E:
                    hidden_tag_text.append(chr(cp - 0xE0000))
            prev = ch
            continue
        if in_flag:
            close_flag()
        in_flag = cp == 0x1F3F4
        nxt = chars[i + 1] if i + 1 < n else ""
        if want_bidi and cp in _BIDI:
            if prev in "[-\\" or (prev and prev in _BIDI_CHARS) or nxt in "-]":
                pass  # e.g. /[\u202a-\u202e]/ in code that strips these characters
            else:
                line_hits[cp] += 1
        elif want_inv and cp in _INVISIBLE:
            visible_prev = bool(prev) and ord(prev) > 0x2000 and prev not in _INVISIBLE_CHARS
            visible_next = bool(nxt) and ord(nxt) > 0x2000 and nxt not in _INVISIBLE_CHARS
            if cp == 0x200D and visible_prev and visible_next:
                pass  # zero-width joiner between two visible emoji / complex-script chars
            elif cp == 0x200C and _zwnj_in_word(prev, nxt):
                pass  # single ZWNJ between two letters of Persian/Arabic/Indic words
            elif cp == 0xFEFF and line_no == 1 and prev == "":
                pass  # byte-order mark
            else:
                line_hits[cp] += 1
        elif want_inv and (0xE0100 <= cp <= 0xE01EF or 0xFE00 <= cp <= 0xFE0F):
            # Variation selectors: legit after an emoji/CJK char once; sequences of them
            # (or VS17+ after non-CJK text) can smuggle data ("emoji smuggling").
            prev_is_vs = bool(prev) and (0xE0100 <= ord(prev) <= 0xE01EF or 0xFE00 <= ord(prev) <= 0xFE0F)
            cjk = bool(prev) and (0x3400 <= ord(prev) <= 0x9FFF or 0x20000 <= ord(prev) <= 0x3FFFF)
            if prev_is_vs or (cp >= 0xE0100 and not cjk) or (cp < 0xFE0E and not cjk):
                line_hits[cp] += 1
        prev = ch
    close_flag()
    flush()
    return out


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


# --------------------------------------------------------------------------- #
# Matchers
# --------------------------------------------------------------------------- #
def _scalar_str(v: Any) -> Optional[str]:
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return ""
    if isinstance(v, (str, int, float)):
        return str(v)
    return None


def _excluded(m: Matcher, s: str) -> bool:
    return any(rx.search(s) for rx in m.exclude)


def _pick(match: re.Match, group: Optional[str]) -> str:
    if group:
        try:
            g = match.group(group)
        except IndexError:
            g = None
        if g is not None:
            return g
    return match.group(0)


class Context:
    __slots__ = ("target", "doc", "node", "base")

    def __init__(self, target: Target, doc: Any, node: Any, base: tuple) -> None:
        self.target, self.doc, self.node, self.base = target, doc, node, base

    def line(self, path: tuple) -> int:
        return self.doc.line_of(path) if self.doc is not None else 1


def _norm_name(k: Any) -> str:
    return unicodedata.normalize("NFKC", str(k)).strip().casefold()


def _duplicate_line(ctx: "Context", path: tuple) -> int:
    """OZ-032: line of the *second* definition when mapping key ``path[-1]`` is written
    twice in its parent (a JSON/YAML parser keeps only the last, a reviewer reads the first)
    or when a sibling differs only in case / width / surrounding spaces. 0 = not a duplicate."""
    doc = ctx.doc
    if doc is None or not path:
        return 0
    line = getattr(doc, "dups", {}).get(tuple(path))
    if line:
        return line
    node = doc.value
    for seg in path[:-1]:
        try:
            node = node[seg]
        except (KeyError, IndexError, TypeError):
            return 0
    if not isinstance(node, dict):
        return 0
    # normalized-name map, built once per parent mapping (linear; SEC2-#4)
    cache = ctx.target.__dict__.setdefault("_normmaps", {})
    hit = cache.get(id(node))
    if hit is None or hit[0] is not node:
        groups: dict = {}
        for k in node:
            groups.setdefault(_norm_name(k), []).append(k)
        hit = (node, groups)
        cache[id(node)] = hit
    group = hit[1].get(_norm_name(path[-1]), ())
    if len(group) < 2 or group[-1] != path[-1]:
        return 0       # not a clash, or not the later definition (reported once, on the last)
    return doc.line_of(tuple(path[:-1]) + (path[-1],))


def _value_items(m: Matcher, ctx: Context) -> list:
    if ctx.doc is None or m.query is None:
        return []
    if len(m.query) == 1:
        return select(ctx.node, m.query[0], ctx.base)
    out, seen = [], set()
    for q in m.query:
        for path, v in select(ctx.node, q, ctx.base):
            if path not in seen:
                seen.add(path)
                out.append((path, v))
    return out


def _run_patterns_on_string(m: Matcher, s: str) -> tuple:
    """Return (per-pattern hit flags, list of matched strings)."""
    flags, hits = [], []
    for rx in m.patterns:
        found = False
        for mt in rx.finditer(s):
            _check_deadline()
            val = _pick(mt, m.group)
            if _excluded(m, val):
                continue
            found = True
            hits.append(val)
            break
        flags.append(found)
    return flags, hits


def _view_line(t: Target, off: int) -> int:
    """Offset in ``t.scan_view[0]`` (the text content regexes run on) -> 1-based line."""
    _, nl, lmap = t.scan_view
    ln = bisect_left(nl, off) + 1
    return lmap[ln - 1] if lmap is not None else ln


class TimeBudgetExceeded(Exception):
    """The per-file time budget ran out inside a template (checked between regex matches)."""


_DEADLINE = float("inf")


def _check_deadline() -> None:
    if _DEADLINE != float("inf") and time.monotonic() > _DEADLINE:
        raise TimeBudgetExceeded()


def _match_line(t: Target, mt: re.Match) -> int:
    """Line of the first non-whitespace character of a match (a leading ``\\s*``
    under re.MULTILINE may start on a preceding blank line)."""
    txt = mt.group(0)
    return _view_line(t, mt.start() + (len(txt) - len(txt.lstrip())))


def _group_line(m: Matcher, t: Target, mt: re.Match) -> int:
    """Line to report: the match start, or with ``line-group`` the captured group's start
    (a pattern that needs context before the offending value cannot start on its line)."""
    if m.line_group and m.group:
        try:
            if mt.start(m.group) >= 0:
                return _view_line(t, mt.start(m.group))
        except IndexError:
            pass
    return _match_line(t, mt)


_HEREDOC = re.compile(r"<<-?[ \t]*([\"']?)([A-Za-z_][\w.-]*)\1")


def _non_instruction_lines(t: Target) -> set:
    """Dockerfile lines that are NOT instruction starts: heredoc bodies (``<<EOF`` /
    ``<<-EOF`` ... terminator line) and continuation lines (previous line ended in ``\\``).
    A ``FROM x AS stage`` written there defines no stage (SEC2-#11)."""
    cached = t.__dict__.get("_noninstr")
    if cached is not None:
        return cached
    skip: set = set()
    pending: list = []     # heredoc terminators waiting for their body: (word, strip_tabs)
    cont = False
    lines = t.scan_view[0].split("\n")
    for i, raw in enumerate(lines, 1):
        ln = raw[:-1] if raw.endswith("\r") else raw
        if pending:
            skip.add(i)
            word, dash = pending[0]
            if (ln.lstrip("\t") if dash else ln) == word:
                pending.pop(0)
            continue
        if cont:
            skip.add(i)
            st = ln.strip()
            if st.startswith("#") or not st:
                continue          # comment / blank line inside a continued instruction
            cont = ln.rstrip().endswith("\\")
            for hm in _HEREDOC.finditer(ln):
                pending.append((hm.group(2), "<<-" in hm.group(0)))
            continue
        if ln.lstrip().startswith("#"):
            continue
        for hm in _HEREDOC.finditer(ln):
            pending.append((hm.group(2), "<<-" in hm.group(0)))
        cont = ln.rstrip().endswith("\\")
    t.__dict__["_noninstr"] = skip
    return skip


def _defined_before(m: Matcher, t: Target, pos: int, val: str) -> bool:
    """``exclude-defined-before``: True when ``val`` was captured by one of the matcher's
    definition regexes at an earlier offset (Dockerfile ``FROM x AS stage`` -> a later
    ``FROM stage`` is a stage reference, not an image). Linear: definitions are collected
    once per file and matcher."""
    cache = t.__dict__.setdefault("_defs", {})
    defs = cache.get(id(m))
    if defs is None:
        defs = {}
        vtext = t.scan_view[0]
        skip = _non_instruction_lines(t) if "dockerfile" in t.types else ()
        for rx in m.exclude_defined:
            for dm in rx.finditer(vtext):
                _check_deadline()
                if skip and _view_line(t, dm.start() + (len(dm.group(0)) - len(dm.group(0).lstrip()))) in skip:
                    continue
                defs.setdefault(dm.group(1).lower(), dm.start())
        cache[id(m)] = defs
    at = defs.get(val.lower())
    return at is not None and at < pos


def _combine(m: Matcher, flags: list) -> bool:
    return all(flags) if m.condition == "and" else any(flags)


def eval_matcher(m: Matcher, ctx: Context) -> tuple:
    """Return (matched: bool, evidence: list[Evidence]) honoring m.negative."""
    ok, ev = _eval_positive(m, ctx)
    if m.negative:
        return (not ok), []
    return ok, ev


def _eval_positive(m: Matcher, ctx: Context) -> tuple:
    t = ctx.target
    ev: list = []

    if m.type == "group":
        results = [eval_matcher(x, ctx) for x in m.matchers]
        oks = [r[0] for r in results]
        ok = all(oks) if m.condition == "and" else any(oks)
        if ok:
            for (sok, sev), x in zip(results, m.matchers):
                if sok and not x.negative and not x.context:
                    ev.extend(sev)
        return ok, ev

    if m.type == "structure":
        for path, v in _value_items(m, ctx):
            _check_deadline()
            dup_line = 0
            if m.duplicate_key:
                dup_line = _duplicate_line(ctx, path)
                if not dup_line:
                    continue
            if m.key_patterns:
                key = str(path[-1]) if path else ""
                if not any(rx.search(key) for rx in m.key_patterns):
                    continue
            if m.equals is not None:
                if not any(_eq(v, e, m.case_insensitive) for e in m.equals):
                    continue
            s = _scalar_str(v)
            if m.exclude and s is not None and _excluded(m, s):
                continue  # exclusions apply to the whole scalar value
            if m.value_patterns:
                if s is None:
                    continue
                flags = [bool(rx.search(s)) for rx in m.value_patterns]
                if not _combine(m, flags):
                    continue
            ev.append(Evidence(dup_line or ctx.line(path), s if s is not None else ""))
            if len(ev) >= MAX_EVIDENCE:
                break
        return bool(ev), ev

    if m.type in ("regex", "word"):
        if m.part == "filename":
            flags, hits = _run_patterns_on_string(m, t.rel)
            return _combine(m, flags), [Evidence(1, h) for h in hits]
        if m.part == "value":
            for path, v in _value_items(m, ctx):
                s = _scalar_str(v)
                if s is None:
                    continue
                flags, hits = _run_patterns_on_string(m, s)
                if _combine(m, flags):
                    ev.extend(Evidence(ctx.line(path), h) for h in hits)
                    if len(ev) >= MAX_EVIDENCE:
                        break
            return bool(ev), ev
        # content: independent of the scope context, so a scoped template (one context per
        # MCP server, per container ...) runs it once per file, not once per context (SEC2-#4)
        cache = t.__dict__.setdefault("_content_cache", {})
        hit = cache.get(id(m))
        if hit is not None and hit[0] is m:
            return hit[1], list(hit[2])
        ok, ev = _eval_content(m, t)
        cache[id(m)] = (m, ok, ev)
        return ok, list(ev)

    if m.type in ("unicode", "entropy"):
        cache = t.__dict__.setdefault("_content_cache", {})
        hit = cache.get(id(m))
        if hit is None or hit[0] is not m:
            ok, ev = _eval_unicode(m, t) if m.type == "unicode" else _eval_entropy(m, t)
            hit = cache[id(m)] = (m, ok, ev)
        return hit[1], list(hit[2])

    return False, []


def _eval_content(m: Matcher, t: Target) -> tuple:
    ev: list = []
    flags = []
    vtext = t.scan_view[0]
    for rx in m.patterns:
        found = False
        for mt in rx.finditer(vtext):
            _check_deadline()
            val = _pick(mt, m.group)
            if _excluded(m, val) or (m.exclude_defined and _defined_before(m, t, mt.start(), val)):
                continue
            found = True
            ev.append(Evidence(_group_line(m, t, mt), val))
            if len(ev) >= MAX_EVIDENCE:
                break
        if len(ev) < MAX_EVIDENCE:
            # JSON: the same patterns also run on the *decoded* value of every string
            # written with escapes, so "instructi\\u006fns" cannot hide a phrase
            for off, dec in t.escaped_strings:
                mt = rx.search(dec)
                if mt:
                    val = _pick(mt, m.group)
                    if _excluded(m, val):
                        continue
                    found = True
                    ev.append(Evidence(t.line_of_offset(off), val))
                    if len(ev) >= MAX_EVIDENCE:
                        break
        flags.append(found)
    ok = _combine(m, flags)
    return ok, (ev if ok else [])


def _eval_unicode(m: Matcher, t: Target) -> tuple:
    hits = _unicode_hits(t.text, m.categories)
    seen = {ln for ln, _ in hits}
    for off, dec in t.escaped_strings:   # JSON "\\u200b", "\\udb40\\udc41" ... decoded
        ln = t.line_of_offset(off)
        if ln in seen:
            continue
        dh = _unicode_hits(dec, m.categories)
        if dh:
            seen.add(ln)
            hits.append((ln, dh[0][1] + " (written as an escape)"))
        if len(hits) >= MAX_EVIDENCE:
            break
    hits.sort()
    return bool(hits), [Evidence(ln, "", d) for ln, d in hits[:MAX_EVIDENCE]]


def _eval_entropy(m: Matcher, t: Target) -> tuple:
    ev: list = []
    for rx in m.patterns:
        for mt in rx.finditer(t.scan_view[0]):
            _check_deadline()
            val = _pick(mt, m.group)
            if len(val) < m.min_length or _excluded(m, val):
                continue
            ent = shannon(val)
            if ent >= m.min_entropy:
                ev.append(Evidence(_match_line(t, mt), val,
                                   f"entropy {ent:.2f} bits/char"))
                if len(ev) >= MAX_EVIDENCE:
                    break
    return bool(ev), ev


def _eq(v: Any, e: Any, ci: bool) -> bool:
    if isinstance(e, bool) or isinstance(v, bool):
        return isinstance(v, bool) and isinstance(e, bool) and v == e or (
            isinstance(v, str) and isinstance(e, bool) and v.lower() == str(e).lower())
    if isinstance(v, str) and isinstance(e, str):
        return v.lower() == e.lower() if ci else v == e
    if isinstance(e, (int, float)) and isinstance(v, str):
        return v.strip() == str(e)
    return v == e


# --------------------------------------------------------------------------- #
# Running templates
# --------------------------------------------------------------------------- #
INLINE_IGNORE = True   # False (--no-inline-ignore): zirh-ignore comments are not honoured
FILE_TIME_BUDGET = 10.0   # seconds of template work per file before the rest is skipped
_IGNORE_RE = re.compile(r"zirh-ignore(?:\s*:\s*([a-z0-9][a-z0-9-]*(?:\s*,\s*[a-z0-9][a-z0-9-]*)*))?")
_COMMENT_ONLY = re.compile(r"^\s*(#|//|;|--|/\*|\*|<!--|rem\b|')", re.I)
# Hidden-text / prompt-injection checks cannot be silenced from inside the scanned file
# (an attacker would simply add the comment); use a baseline or .zirh.yml instead.
_NO_INLINE_IGNORE_TAGS = {"prompt-injection", "unicode", "trojan-source", "malware"}


def _ignored(target: Target, line: int, tpl: Template) -> bool:
    if not INLINE_IGNORE:
        return False
    if _NO_INLINE_IGNORE_TAGS & set(tpl.tags):
        return False
    for ln in (line, line - 1):
        txt = target.line_text(ln)
        if "zirh-ignore" not in txt:
            continue
        if ln != line and not _COMMENT_ONLY.match(txt):
            continue  # a trailing comment only covers its own line
        mt = _IGNORE_RE.search(txt)
        if not mt:
            continue
        ids = mt.group(1)
        if not ids:
            return True  # bare zirh-ignore (any trailing text is the reason)
        if tpl.id in {i.strip() for i in ids.split(",")}:
            return True
    return False


_PLACEHOLDER_WORDS = re.compile(
    r"(?i)(example|placeholder|redacted|dummy|fake|sample|synthetic|insert[_-]|your[_-]?(?:own|api|secret|token|key|password)|"
    r"changeme|replace[_-]?me|xxxxxx|\*\*\*\*|abcdefghij|0123456789abcdef|1234567890)")
_REPEAT = re.compile(r"(.)\1{7,}|(.{3,12}?)\2{2,}")


def is_placeholder(value: str) -> bool:
    """True for obviously fake secret values (ghp_xxxx..., sk-abcdef..., REDACTED).
    Repetition only counts when it dominates the value, because real key material
    (e.g. OpenSSH private keys) legitimately contains runs like AAAAAAAA."""
    if _PLACEHOLDER_WORDS.search(value):
        return True
    rep = sum(len(m.group(0)) for m in _REPEAT.finditer(value))
    return rep * 3 >= len(value) * 2 or (len(value) < 64 and rep * 3 >= len(value))


TEST_PATH = re.compile(
    r"(?i)(^|/)(tests?|testing|testdata|test[_-]data|__tests__|__mocks__|__fixtures__|fixtures?|"
    r"e2e|specs?|mocks?|examples?|samples?|demos?|docs?|docs_src|documentation|vendor|"
    r"third[_-]party|hack)/"
    r"|_test\.(go|py|rb|exs?)$|_tests?\.rs$|(^|/)test_[^/]*\.py$|(^|/)conftest\.py$"
    r"|\.(test|spec|stories)\.[cm]?[jt]sx?$|(Test|Tests|Spec|IT)\.(java|kt|cs|scala|swift)$"
    r"|\.(md|mdx|rst|adoc)$")


def is_test_context(target: Target) -> bool:
    if "agent-instructions" in target.types:
        return False  # CLAUDE.md, SKILL.md ... are loaded by agents wherever they live
    return bool(TEST_PATH.search(target.root_rel or target.rel))


def redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    keep = min(6, len(value) // 4)
    return value[:keep] + "*" * min(len(value) - keep, 24)


def applies(tpl: Template, target: Target) -> bool:
    if not (tpl.types & target.types):
        return False
    if tpl.path_patterns and not any(rx.search(target.rel) for rx in tpl.path_patterns):
        return False
    return True


def _contexts(tpl: Template, target: Target) -> list:
    if not tpl.needs_structure:
        return [Context(target, None, None, ())]
    docs = target.docs
    if not docs:
        return []
    ctxs = []
    for doc in docs:
        if tpl.scope is None:
            ctxs.append(Context(target, doc, doc.value, ()))
        else:
            for path, node in select(doc.value, tpl.scope):
                ctxs.append(Context(target, doc, node, path))
    return ctxs


def run_template(tpl: Template, target: Target) -> list:
    findings: dict = {}
    for ctx in _contexts(tpl, target):
        _check_deadline()
        results = [eval_matcher(m, ctx) for m in tpl.matchers]
        oks = [r[0] for r in results]
        matched = all(oks) if tpl.condition == "and" else any(oks)
        if not matched:
            continue
        evidence: list = []
        for (ok, ev), m in zip(results, tpl.matchers):
            if ok and not m.negative and not m.context:
                evidence.extend(ev)
        if not evidence:
            line = ctx.line(ctx.base) if ctx.doc is not None and ctx.base else 1
            evidence = [Evidence(line, "")]
        # One finding per distinct line; first evidence on a line wins.
        per_line: dict = {}
        for e in evidence:
            per_line.setdefault(e.line, e)
        # Scoped templates report the scope node once (its first evidence line);
        # unscoped templates report every evidence line.
        chosen = [min(per_line.values(), key=lambda e: e.line)] if tpl.scope is not None else sorted(
            per_line.values(), key=lambda e: e.line)
        if tpl.secret:
            chosen = [e for e in chosen if not (e.text and is_placeholder(e.text))]
        for e in chosen:
            if (e.line) in findings:
                continue
            if _ignored(target, e.line, tpl):
                target.inline_suppressed += 1
                continue
            findings[e.line] = _make_finding(tpl, target, e)
    return list(findings.values())


_GENERIC_SCRUB = [
    # user:password@ in URLs
    re.compile(r"(?P<pre>://[^:/\s@]{1,64}:)(?P<secret>[^@\s/]{3,})(?=@)"),
    # key = "quoted value with spaces"
    re.compile(r"(?i)(?P<pre>(passw(?:or)?d|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
               r"credentials?|client[_-]?secret)[\w.-]{0,64}[\"']?\s{0,16}[:=]\s{0,16})(?P<q>[\"'])(?P<secret>[^\"'\n]{4,})(?P=q)"),
    # key = value / key: value for credential-named keys (unquoted)
    re.compile(r"(?i)(?P<pre>(passw(?:or)?d|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
               r"auth(?:orization)?|credentials?|client[_-]?secret)[\w.-]{0,64}[\"']?\s{0,16}[:=]\s{0,16}[\"']?"
               r"(?:Bearer\s+|Basic\s+)?)(?P<secret>[^\s\"',;&]{4,})"),
]


_NOT_SECRET_VALUE = re.compile(
    r"(?i)^(inherit|true|false|yes|no|null|none|nil|required|optional|enabled|disabled|read|"
    r"write|write-all|read-all|\{\}|\[\]|secrets?\.|env\.|vars\.|inputs\.|process\.env|os\.environ)")


def scrub(text: str, mask: Optional[str] = None) -> str:
    """Redact anything secret-shaped in a line shown to humans: every built-in secret
    pattern plus generic key=value / URL credentials. Applied to every finding, not only
    secret rules, because e.g. a pip rule's line may contain a token in a URL."""
    for rx in SECRET_PATTERNS + _GENERIC_SCRUB:
        def _sub(m: re.Match) -> str:
            try:
                val = m.group("secret")
            except IndexError:
                val = None
            if not val:
                return m.group(0)
            if val.startswith(("$", "{{", "<")) or _NOT_SECRET_VALUE.match(val):
                return m.group(0)
            s, e = m.span("secret")
            base = m.start()
            whole = m.group(0)
            return whole[: s - base] + (mask if mask is not None else redact(val)) + whole[e - base:]
        text = rx.sub(_sub, text)
    return text


_SCRUB_WINDOW = 2000
REDACTED_SNIPPET = "<redacted: secret value on this line>"


def _fingerprint(tid: str, fp_path: str, norm_line: str) -> str:
    src = "\x1f".join([tid, fp_path, norm_line])
    return hashlib.sha256(src.encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _make_finding(tpl: Template, target: Target, e: Evidence) -> Finding:
    raw_line = target.line_text(e.line)
    snippet = raw_line.strip()
    detail = e.detail
    # A structural match returns the *decoded* value. If the raw line does not contain it
    # verbatim (JSON \u / \/ escapes, YAML \x escapes, multi-line values) we cannot mask
    # it by position: show nothing of the line, and remember that this line is tainted so
    # that findings of OTHER templates on it are blanked too (see scan_target).
    unlocatable = bool(tpl.secret and e.text and e.text not in raw_line)
    if unlocatable:
        target.tainted_lines.add(e.line)
    if tpl.secret and e.text and not unlocatable:
        snippet = snippet.replace(e.text, redact(e.text))
    # Cut first, scrub the window, cut again: scrub cost no longer depends on line length
    # and nothing outside the shown 240 characters needs masking (OZ-028).
    snippet = scrub(snippet[:_SCRUB_WINDOW])
    if tpl.secret and e.text and (unlocatable or e.text in snippet):
        snippet = REDACTED_SNIPPET
    if len(snippet) > 240:
        snippet = snippet[:237] + "..."
    # Fingerprints never contain a secret, nor a hash of one (a low-entropy secret could be
    # brute-forced from the published fingerprint): for secret rules the value is cut out of
    # the line, and every other secret-shaped span is masked completely before hashing.
    if unlocatable:
        norm_line = "<unlocatable-secret-line>"
    else:
        base = raw_line.replace(e.text, "\x00") if (tpl.secret and e.text) else raw_line
        norm_line = " ".join(scrub(base, mask="\x00").split())
    return Finding(
        template_id=tpl.id, name=tpl.name, severity=tpl.severity, path=target.rel,
        line=e.line, snippet=snippet, description=tpl.description,
        remediation=tpl.remediation, tags=list(tpl.tags), references=list(tpl.references),
        cwe=tpl.cwe, detail=detail, fingerprint=_fingerprint(tpl.id, target.fp_path, norm_line),
    )


def configure(*, inline_ignore: bool = True, time_budget: Optional[float] = None) -> None:
    """Process-wide scan options (called in every worker process)."""
    global INLINE_IGNORE, FILE_TIME_BUDGET
    INLINE_IGNORE = inline_ignore
    if time_budget is not None:
        FILE_TIME_BUDGET = time_budget


def scan_target(target: Target, templates: Iterable[Template], isolate: bool = True) -> list:
    """Run every applicable template. With ``isolate`` a crashing template or an exhausted
    per-file time budget is recorded in ``target.scan_errors`` instead of aborting the scan.
    The budget is checked between templates AND between matches / contexts inside a
    template (a single ``re`` call cannot be interrupted; long lines are cut instead, see
    ``Target.scan_view``)."""
    global _DEADLINE
    out = []
    t0 = time.monotonic()
    prev = _DEADLINE
    _DEADLINE = t0 + FILE_TIME_BUDGET if isolate else float("inf")
    try:
        for tpl in templates:
            if not applies(tpl, target):
                continue
            if isolate and time.monotonic() - t0 > FILE_TIME_BUDGET:
                target.scan_errors.append("time budget exceeded")
                break
            try:
                out.extend(run_template(tpl, target))
            except TimeBudgetExceeded:
                target.scan_errors.append(f"time budget exceeded (in {tpl.id})")
                break
            except Exception as exc:  # noqa: BLE001 - one bad template/file must not stop the scan
                if not isolate:
                    raise
                target.scan_errors.append(f"{tpl.id}: {type(exc).__name__}: {exc}")
    finally:
        _DEADLINE = prev
    if target.tainted_lines:
        for f in out:
            if f.line in target.tainted_lines and f.snippet != REDACTED_SNIPPET:
                f.snippet = REDACTED_SNIPPET
                f.fingerprint = _fingerprint(f.template_id, target.fp_path, "<unlocatable-secret-line>")
    specific = {f.line for f in out if f.template_id.startswith("secret-")
                and f.template_id != "secret-generic-high-entropy"}
    if specific:
        out = [f for f in out if not (f.template_id == "secret-generic-high-entropy"
                                      and f.line in specific)]
    if out and is_test_context(target):
        for f in out:
            f.context = "test"
    return out


def sort_findings(findings: list) -> list:
    return sorted(findings, key=lambda f: (-SEV_RANK[f.severity], f.path, f.line, f.template_id))
