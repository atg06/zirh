"""``zirh fix`` - mechanical, line-based auto-fixes (OZ-033).

Design rules:

* No YAML re-serialisation. Every fixer is a minimal text edit anchored on the line
  number of a finding, so comments, quoting and layout survive untouched.
* Every edit is verified: the edited text is scanned again and the fix is only kept if
  the finding went away without new findings appearing. Otherwise it is reverted and
  reported as "skipped".
* Dry-run (unified diff on stdout) is the default; ``--write`` replaces files atomically
  through :func:`zirh.scanner.safe_write_text` (mkstemp + os.replace, no symlinks).
* Idempotent: a fixed file produces no further findings, hence no further changes.
"""

from __future__ import annotations

import difflib
import os
import re
import sys
from collections import Counter
from typing import Callable, Optional

from zirh.engine import scan_target
from zirh.scanner import filter_templates, load_config, safe_write_text, scan_paths
from zirh.targets import DEFAULT_MAX_BYTES, discover, make_target
from zirh.template import load_templates

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
MAX_PASSES = 4
MAX_ITERATIONS = MAX_PASSES   # kept for backward compatibility
MAX_VERIFIED_FALLBACK = 20

# Findings that are never changed automatically; only a suggestion is printed.
MANUAL_HINTS = {
    "dockerfile-latest-tag": "pin the base image to an explicit version or digest "
                             "(FROM image:1.2.3 or image@sha256:...)",
    "mcp-unpinned-package": "pin the package to an exact version in args "
                            "(for example package@1.2.3) and review it before use",
}


# --------------------------------------------------------------------------- #
# Line document (keeps per-line CR so CRLF files stay CRLF)
# --------------------------------------------------------------------------- #
class Doc:
    def __init__(self, text: str):
        parts = text.split("\n")
        self.cr = [p.endswith("\r") for p in parts]
        self.lines = [p[:-1] if p.endswith("\r") else p for p in parts]
        self.default_cr = sum(self.cr[:-1]) * 2 > max(1, len(parts) - 1)

    def text(self) -> str:
        return "\n".join(ln + ("\r" if c else "") for ln, c in zip(self.lines, self.cr))

    def insert(self, idx: int, *new: str) -> None:
        for k, ln in enumerate(new):
            self.lines.insert(idx + k, ln)
            self.cr.insert(idx + k, self.default_cr)

    def delete(self, idx: int) -> None:
        del self.lines[idx]
        del self.cr[idx]

    def __len__(self) -> int:
        return len(self.lines)


def _indent(s: str) -> int:
    return len(s) - len(s.lstrip(" "))


def _blank(s: str) -> bool:
    return not s.strip()


def _blank_or_comment(s: str) -> bool:
    t = s.strip()
    return not t or t.startswith("#")


def _unit(doc: Doc) -> int:
    """Indent step of the file: the smallest positive indentation seen (default 2)."""
    best = 0
    for ln in doc.lines:
        if ln.strip() and not ln.lstrip().startswith("#"):
            i = _indent(ln)
            if i > 0 and (best == 0 or i < best):
                best = i
    return best or 2


_DASH = re.compile(r"^(\s*)-(\s+)(?=\S)")


def _step_bounds(doc: Doc, i: int) -> Optional[tuple]:
    """(start, end_exclusive, key_col, dash_indent) of the sequence item holding line ``i``."""
    L = doc.lines
    if not (0 <= i < len(L)):
        return None
    start = None
    if _DASH.match(L[i]):
        start = i
    else:
        ind = _indent(L[i])
        for j in range(i - 1, -1, -1):
            m = _DASH.match(L[j])
            if m and len(m.group(1)) < ind:
                start = j
                break
    if start is None:
        return None
    m = _DASH.match(L[start])
    dash_indent, kc = len(m.group(1)), m.end()
    j = start + 1
    while j < len(L):
        if L[j].strip() and _indent(L[j]) <= dash_indent:
            break
        j += 1
    end = j
    while end - 1 > start and _blank_or_comment(L[end - 1]):
        end -= 1
    return start, end, kc, dash_indent


def _key_line(doc: Doc, start: int, end: int, kc: int, key: str) -> Optional[int]:
    rx = re.compile(r"^" + re.escape(key) + r"\s*:(?:\s|$)")
    for j in range(start, end):
        ln = doc.lines[j]
        if j == start:
            if rx.match(ln[kc:]):
                return j
        elif _indent(ln) == kc and rx.match(ln[kc:]):
            return j
    return None


def _block_end(doc: Doc, key_idx: int, key_indent: int, limit: int) -> int:
    """Exclusive end of the block under the key at ``key_idx`` (trailing blanks excluded)."""
    L = doc.lines
    k = key_idx + 1
    while k < limit and (_blank(L[k]) or _indent(L[k]) > key_indent):
        k += 1
    while k - 1 > key_idx and _blank_or_comment(L[k - 1]) and _indent(L[k - 1]) <= key_indent:
        k -= 1
    while k - 1 > key_idx and _blank(L[k - 1]):
        k -= 1
    return k


def _child_indent(doc: Doc, key_idx: int, key_indent: int, end: int) -> int:
    for j in range(key_idx + 1, end):
        if doc.lines[j].strip():
            return _indent(doc.lines[j])
    return key_indent + _unit(doc)


# --------------------------------------------------------------------------- #
# Fixers: fn(doc, line_index, finding) -> bool (True when the text was changed)
# --------------------------------------------------------------------------- #
def fix_checkout_persist(doc: Doc, i: int, f) -> bool:
    b = _step_bounds(doc, i)
    if not b:
        return False
    start, end, kc, _ = b
    wj = _key_line(doc, start, end, kc, "with")
    entry = "persist-credentials: false"
    if wj is None:
        doc.insert(end, " " * kc + "with:", " " * (kc + _unit(doc)) + entry)
        return True
    val = doc.lines[wj][kc:] if wj != start else doc.lines[wj][kc:]
    if not re.match(r"^with\s*:\s*(#.*)?$", val):
        return False  # flow mapping / anchors: leave to a human
    bend = _block_end(doc, wj, kc, end)
    ci = _child_indent(doc, wj, kc, end)
    if ci <= kc:
        return False
    doc.insert(bend, " " * ci + entry)
    return True


def fix_missing_permissions(doc: Doc, i: int, f) -> bool:
    L = doc.lines
    top_key = re.compile(r"^[^\s#-][^:]*:(\s|$)")
    on_idx = None
    for j, ln in enumerate(L):
        if re.match(r"""^(on|"on"|'on'|true)\s*:""", ln):
            on_idx = j
            break
    target = None
    if on_idx is not None:
        for j in range(on_idx + 1, len(L)):
            if top_key.match(L[j]):
                target = j
                break
    if target is None:
        for j, ln in enumerate(L):
            if re.match(r"^jobs\s*:", ln):
                target = j
                break
    if target is None:
        return False
    at = target
    while at - 1 >= 0 and L[at - 1].startswith("#"):
        at -= 1  # comments directly above a key belong to it
    new = ["permissions:", " " * _unit(doc) + "contents: read"]
    if at > 0 and _blank(L[at - 1]):
        new.append("")
    doc.insert(at, *new)
    return True


_PATH_RE = re.compile(r"^[A-Za-z_][\w-]*(?:\.[\w-]+)*$")
_DANGEROUS = re.compile(
    r"^github\.(?:head_ref"
    r"|event\.(?:issue\.(?:title|body)"
    r"|pull_request\.(?:title|body|head\.(?:ref|label))"
    r"|comment\.body|review\.body|review_comment\.body"
    r"|discussion\.(?:title|body)"
    r"|head_commit\.(?:message|author\.(?:email|name))"
    r"|workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:email|name)))))$")
_EXPR = re.compile(r"\$\{\{(.*?)\}\}")


def _env_name(path: str) -> str:
    p = path
    for pre in ("github.event.", "github."):
        if p.startswith(pre):
            p = p[len(pre):]
            break
    p = p.replace("pull_request", "pr")
    return re.sub(r"[^A-Za-z0-9]+", "_", p).strip("_").upper() or "VALUE"


def _dangerous_exprs(lines: list) -> list:
    out = []
    for ln in lines:
        for m in _EXPR.finditer(ln):
            e = m.group(1).strip()
            if _PATH_RE.match(e) and _DANGEROUS.match(e) and e not in out:
                out.append(e)
    return out


def _rewrite_shell(lines: list, names: dict) -> list:
    """Replace dangerous ``${{ expr }}`` by shell variables, tracking shell quote state."""
    out, state = [], None  # state: None | '"' | "'"
    for ln in lines:
        res, i, n = [], 0, len(ln)
        comment = False
        while i < n:
            if ln.startswith("${{", i):
                m = _EXPR.match(ln, i)
                if m:
                    e = m.group(1).strip()
                    if e in names:
                        var = names[e]
                        nxt = ln[m.end():m.end() + 1]
                        bare = "${%s}" % var if (nxt.isalnum() or nxt == "_") else "$" + var
                        if comment or state == '"':
                            res.append(bare)
                        elif state == "'":
                            res.append("'\"$%s\"'" % var)
                        else:
                            res.append('"$%s"' % var)
                    else:
                        res.append(m.group(0))
                    i = m.end()
                    continue
            c = ln[i]
            if comment:
                pass
            elif state is None:
                if c == "\\" and i + 1 < n:
                    res.append(c)
                    i += 1
                    c = ln[i]
                elif c in "\"'":
                    state = c
                elif c == "#" and (i == 0 or ln[i - 1] in " \t"):
                    comment = True
            elif state == '"':
                if c == "\\" and i + 1 < n:
                    res.append(c)
                    i += 1
                    c = ln[i]
                elif c == '"':
                    state = None
            elif c == "'":
                state = None
            res.append(c)
            i += 1
        out.append("".join(res))
    return out


def _step_shell(doc: Doc, start: int, end: int, kc: int) -> str:
    """Normalised shell family of a step: 'bash' (default), 'pwsh', 'cmd' or 'other'."""
    L = doc.lines
    val = None
    sj = _key_line(doc, start, end, kc, "shell")
    if sj is not None:
        val = L[sj][kc:].split(":", 1)[1] if sj != start else L[sj][kc:].split(":", 1)[1]
    else:
        for j, ln in enumerate(L):  # defaults: run: shell: ...
            m = re.match(r"^(\s*)shell\s*:(.*)$", ln)
            if m and len(m.group(1)) < kc and j > 0 and L[j - 1].strip() == "run:":
                val = m.group(2)
                break
    if val is None:
        return "bash"
    val = re.sub(r"\s#.*$", "", val).strip().strip("\"'").strip().lower()
    word = val.split()[0] if val.split() else ""
    if word in ("bash", "sh"):
        return "bash"
    if word in ("pwsh", "powershell"):
        return "pwsh"
    if word == "cmd":
        return "cmd"
    return "other"          # python, perl, ruby, custom templates, ...: never rewritten


def _rewrite_other(lines: list, names: dict, kind: str):
    """pwsh -> $env:VAR, cmd -> %VAR%. Returns None when the quoting makes it unsafe."""
    out, state = [], None
    for ln in lines:
        res, i, n = [], 0, len(ln)
        while i < n:
            if ln.startswith("${{", i):
                m = _EXPR.match(ln, i)
                if m:
                    e = m.group(1).strip()
                    if e in names:
                        var = names[e]
                        if kind == "cmd":
                            res.append("%" + var + "%")
                        elif state == "'":
                            return None            # no expansion inside a pwsh literal string
                        else:
                            nxt = ln[m.end():m.end() + 1]
                            res.append("$($env:%s)" % var if (state == '"' and (nxt.isalnum() or nxt == "_"))
                                       else "$env:" + var)
                    else:
                        res.append(m.group(0))
                    i = m.end()
                    continue
            c = ln[i]
            if kind == "pwsh":
                if c == "`" and i + 1 < n:
                    res.append(c)
                    i += 1
                    c = ln[i]
                elif state is None and c in "\"'":
                    state = c
                elif state == c:
                    state = None
            elif kind == "cmd" and c == "\"":
                state = None if state == '"' else '"'
            res.append(c)
            i += 1
        out.append("".join(res))
    return out


def fix_script_injection(doc: Doc, i: int, f) -> bool:
    b = _step_bounds(doc, i)
    if not b:
        return False
    start, end, kc, _ = b
    rj = _key_line(doc, start, end, kc, "run")
    if rj is None:
        return False
    L = doc.lines
    m = re.match(r"^run\s*:[ \t]*(.*)$", L[rj][kc:])
    val = m.group(1) if m else ""
    block = bool(re.match(r"^[|>][+-]?\d?[+-]?\s*(#.*)?$", val))
    region = None  # (first_line, last_line_exclusive)
    if block:
        k = rj + 1
        while k < end and (_blank(L[k]) or _indent(L[k]) > kc):
            k += 1
        region = (rj + 1, k)
        texts = L[rj + 1:k]
    else:
        if not val or val[0] in "\"'{[&*!%@|>":
            return False
        if rj + 1 < end and L[rj + 1].strip() and _indent(L[rj + 1]) > kc:
            return False  # multi-line plain scalar
        cut = re.search(r"\s#", val)
        body = val[:cut.start()] if cut else val
        texts = [body]
    exprs = _dangerous_exprs(texts)
    if not exprs:
        return False

    # env block of the step (existing entries decide names)
    ej = _key_line(doc, start, end, kc, "env")
    existing: dict = {}
    env_end = ci = None
    if ej is not None:
        if not re.match(r"^env\s*:\s*(#.*)?$", L[ej][kc:]):
            return False
        env_end = _block_end(doc, ej, kc, end)
        ci = _child_indent(doc, ej, kc, end)
        for j in range(ej + 1, env_end):
            em = re.match(r"^\s*([A-Za-z_][\w]*)\s*:\s*(.*?)\s*$", L[j])
            if em and _indent(L[j]) == ci:
                existing[em.group(1)] = em.group(2)
    names: dict = {}
    add: list = []
    used = set(existing)
    for e in exprs:
        value = "${{ %s }}" % e
        base = _env_name(e)
        name, n = base, 1
        while True:
            if name in existing and _norm_expr(existing[name]) == e:
                break  # same value already provided
            if name not in used:
                add.append((name, value))
                used.add(name)
                break
            n += 1
            name = "%s_%d" % (base, n)
        names[e] = name
    kind = _step_shell(doc, start, end, kc)
    if kind == "other":
        return False        # python/perl/custom shell: "$VAR" would change the meaning (manual)
    rewritten = (_rewrite_shell(texts, names) if kind == "bash"
                 else _rewrite_other(texts, names, kind))
    if rewritten is None:
        return False
    if block:
        L[region[0]:region[1]] = rewritten
    else:
        (new_body,) = rewritten
        if new_body[:1] in "\"'":
            new_body = "'" + new_body.replace("'", "''") + "'"
        tail = val[len(body):] if cut else ""
        head = L[rj][:kc] + L[rj][kc:].split(":", 1)[0] + ": "
        L[rj] = head + new_body + tail
    if not add:
        return True
    if ej is not None:
        doc.insert(env_end, *[" " * ci + "%s: %s" % kv for kv in add])
    else:
        lines = [" " * kc + "env:"] + [" " * (kc + _unit(doc)) + "%s: %s" % kv for kv in add]
        if rj > start:
            doc.insert(rj, *lines)
        else:
            doc.insert(_step_bounds(doc, start)[1], *lines)
    return True


def _norm_expr(v: str) -> str:
    m = re.match(r"^\$\{\{\s*(.*?)\s*\}\}$", v.strip())
    return m.group(1) if m else v


def fix_unsecure_commands(doc: Doc, i: int, f) -> bool:
    L = doc.lines
    if not (0 <= i < len(L)) or not re.match(
            r"""^\s*["']?ACTIONS_ALLOW_UNSECURE_COMMANDS["']?\s*:""", L[i]):
        return False
    ind = _indent(L[i])
    doc.delete(i)
    # drop a now-empty parent `env:` mapping
    p = i - 1
    if p >= 0 and re.match(r"^\s*env\s*:\s*$", doc.lines[p]) and _indent(doc.lines[p]) < ind:
        nxt = next((x for x in doc.lines[i:] if x.strip()), None)
        if nxt is None or _indent(nxt) <= _indent(doc.lines[p]):
            doc.delete(p)
    return True


_DATASTORE_PORTS = "5432|3306|6379|27017|9200|9300|11211|5984|8086|9042|2379|1433|1521|26257|7687"
_PORT_TOKEN = re.compile(
    r"""(?P<pre>(?:^|(?<=[\s\[,\-])))(?P<q>["']?)(?P<host>(?:0\.0\.0\.0:|\[?::\]?:))?"""
    r"""(?P<port>(?:%s))(?P<rest>:\d+)(?P<proto>/tcp)?(?P=q)(?=\s*(?:[,\]#]|$))""" % _DATASTORE_PORTS)


def fix_compose_datastore(doc: Doc, i: int, f) -> bool:
    L = doc.lines
    if not (0 <= i < len(L)):
        return False
    ln = L[i]
    changed = False

    def sub(m):
        nonlocal changed
        changed = True
        return "%s127.0.0.1:%s%s%s%s" % (m.group("q"), m.group("port"), m.group("rest"),
                                         m.group("proto") or "", m.group("q"))

    new = _PORT_TOKEN.sub(sub, ln)
    if changed:
        L[i] = new
        return True
    m = re.match(r"^(\s*(?:-\s+)?)published\s*:\s*[\"']?\d+[\"']?\s*(#.*)?$", ln)
    if m:  # long syntax without host_ip
        doc.insert(i + 1, " " * len(m.group(1)) + "host_ip: 127.0.0.1")
        return True
    return False


def fix_k8s_priv_escalation(doc: Doc, i: int, f) -> bool:
    L = doc.lines
    if not (0 <= i < len(L)):
        return False
    new = re.sub(r"""(allowPrivilegeEscalation["']?\s*:\s*["']?)(?i:true)(?=["']?\s*(?:[,}#]|$))""",
                 r"\1false", L[i])
    if new == L[i]:
        return False
    L[i] = new
    return True


FIXERS: dict = {
    "gha-checkout-persist-credentials": fix_checkout_persist,
    "gha-missing-permissions": fix_missing_permissions,
    "gha-script-injection": fix_script_injection,
    "gha-unsecure-commands": fix_unsecure_commands,
    "compose-exposed-datastore": fix_compose_datastore,
    "k8s-privilege-escalation": fix_k8s_priv_escalation,
}


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
class FileFix:
    def __init__(self, shown: str, full: str, original: str, bom: bool):
        self.shown, self.full, self.original, self.bom = shown, full, original, bom
        self.text = original
        self.applied: list = []    # (template_id, line)
        self.skipped: list = []    # (template_id, line, reason)
        self.incomplete = False    # fixable findings remain after the last pass


def _read(full: str, max_bytes: int) -> Optional[tuple]:
    try:
        st = os.lstat(full)
        if os.path.islink(full) or not os.path.isfile(full) or st.st_size > max_bytes:
            return None
        with open(full, "rb") as fh:
            data = fh.read()
        text = data.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    if "\x00" in text:
        return None
    bom = text.startswith("\ufeff")
    return (text[1:] if bom else text), bom


def _scan_text(shown, full, root_rel, text, templates) -> list:
    t = make_target(shown, text, full, root_rel)
    return scan_target(t, templates)


def _counts(findings) -> Counter:
    return Counter(x.template_id for x in findings)


def _apply_batch(text: str, batch: list) -> tuple:
    """Apply the fixers of ``batch`` (findings, bottom-up so line numbers stay valid) to one
    document. Returns (new_text, [(template_id, line, fingerprint) that changed text])."""
    doc = Doc(text)
    done = []
    for f in sorted(batch, key=lambda f: (-f.line, f.template_id)):
        try:
            ok = FIXERS[f.template_id](doc, f.line - 1, f)
        except Exception:  # noqa: BLE001 - a fixer bug must never corrupt a file
            ok = False
        if ok:
            done.append((f.template_id, f.line, f.fingerprint))
    return doc.text(), done


def fix_file(ff: FileFix, root_rel: str, templates: list) -> None:
    """Fix a file with a constant number of scans (SEC2-#7): each pass applies every
    fixable finding bottom-up, then re-scans once and keeps the pass only if no template
    got more findings than before. Residual findings (a fixer declined, or the cap was hit)
    are reported in ``ff.skipped`` / ``ff.incomplete``; a failed pass falls back to a few
    individually verified fixes."""
    skip: set = set()
    ff.incomplete = False
    cur = _scan_text(ff.shown, ff.full, root_rel, ff.text, templates)
    for _ in range(MAX_PASSES):
        batch = [f for f in cur if f.template_id in FIXERS
                 and (f.template_id, f.fingerprint) not in skip]
        if not batch:
            break
        before = _counts(cur)
        new, done = _apply_batch(ff.text, batch)
        if not done or new == ff.text:
            for f in batch:
                skip.add((f.template_id, f.fingerprint))
                ff.skipped.append((f.template_id, f.line, "pattern not supported for automatic fix"))
            break
        nxt = _scan_text(ff.shown, ff.full, root_rel, new, templates)
        after = _counts(nxt)
        if all(after[k] <= before[k] for k in after) and sum(after.values()) < sum(before.values()):
            ff.text = new
            ff.applied.extend((t, ln) for t, ln, _ in done)
            cur = nxt
            continue
        # Batch not confirmed: fall back to a bounded number of individually verified fixes.
        for f in sorted(batch, key=lambda f: (-f.line, f.template_id))[:MAX_VERIFIED_FALLBACK]:
            one, d1 = _apply_batch(ff.text, [f])
            ok = False
            if d1:
                chk = _scan_text(ff.shown, ff.full, root_rel, one, templates)
                a1 = _counts(chk)
                b1 = _counts(_scan_text(ff.shown, ff.full, root_rel, ff.text, templates))
                if a1[f.template_id] < b1[f.template_id] and all(a1[k] <= b1[k] for k in a1):
                    ff.text = one
                    ff.applied.append((f.template_id, f.line))
                    ok = True
            if not ok:
                skip.add((f.template_id, f.fingerprint))
                ff.skipped.append((f.template_id, f.line, "re-scan did not confirm the fix; reverted"))
        cur = _scan_text(ff.shown, ff.full, root_rel, ff.text, templates)
        break
    left = [f for f in cur if f.template_id in FIXERS and (f.template_id, f.fingerprint) not in skip]
    if left:
        ff.incomplete = True
        known = {(t, ln) for t, ln, _ in ff.skipped}
        for f in left:
            if (f.template_id, f.line) not in known:
                ff.skipped.append((f.template_id, f.line,
                                   "fixable finding remains (fix limit reached); run zirh fix again"))


_DIFF_MAX_LINE = 2000


def mask_diff_line(line: str) -> str:
    """Display-only masking of one diff line (SEC2-#6): secret-shaped values (built-in secret
    templates + generic key=value / URL credentials) are redacted and control/bidi
    characters neutralised. The files themselves are never altered by this."""
    from zirh.engine import scrub
    from zirh.report import safe
    nl = line.endswith("\n")
    body = line[:-1] if nl else line
    if body.endswith("\r"):
        body = body[:-1]
    if len(body) > _DIFF_MAX_LINE:
        body = body[:_DIFF_MAX_LINE] + " ...[truncated]"
    return safe(scrub(body)) + ("\n" if nl else "")


def unified_diff(ff: FileFix, mask: bool = True) -> str:
    def split(t: str) -> list:
        parts = t.split("\n")
        return [p + "\n" for p in parts[:-1]] + ([parts[-1]] if parts[-1] else [])

    a = split(ff.original)
    b = split(ff.text)
    out = list(difflib.unified_diff(a, b, "a/" + ff.shown, "b/" + ff.shown))
    res = []
    for ln in out:
        if mask:
            ln = mask_diff_line(ln)
        res.append(ln if ln.endswith("\n") else ln + "\n\\ No newline at end of file\n")
    return "".join(res)


def run_fix(paths: list, *, write: bool = False, ids=None, tags=None, excludes=(),
            max_bytes: int = DEFAULT_MAX_BYTES, repo_config: bool = True) -> dict:
    """Programmatic entry point. Returns files (list of FileFix), manual, errors."""
    cfg = load_config(None, paths, repo_config=repo_config)
    templates = load_templates([], builtin=True)
    wanted = set(FIXERS) | set(MANUAL_HINTS)
    templates = [t for t in templates if t.id in wanted]
    templates = filter_templates(templates, tags=tags or None, ids=ids or None,
                                 exclude_ids=cfg.disable)
    fixable_tpls = [t for t in templates if t.id in FIXERS]
    res = scan_paths(paths, templates, excludes=list(excludes) + cfg.exclude,
                     max_bytes=max_bytes, jobs=1, min_severity="info", test_paths="keep")
    shown_map = {s: (full, root_rel) for s, full, root_rel
                 in discover(paths, list(excludes) + cfg.exclude, max_bytes)}
    manual = [(f.path, f.line, f.template_id, MANUAL_HINTS[f.template_id])
              for f in res.findings if f.template_id in MANUAL_HINTS]
    files, errors = [], []
    for shown in sorted({f.path for f in res.findings if f.template_id in FIXERS}):
        if shown not in shown_map:
            continue
        full, root_rel = shown_map[shown]
        got = _read(full, max_bytes)
        if got is None:
            errors.append((shown, "cannot read file as UTF-8 text"))
            continue
        ff = FileFix(shown, full, got[0], got[1])
        fix_file(ff, root_rel, fixable_tpls)
        files.append(ff)
        if write and ff.text != ff.original:
            try:
                safe_write_text(full, ("\ufeff" if ff.bom else "") + ff.text)
            except (OSError, ValueError) as exc:
                errors.append((shown, str(exc)))
    return {"files": files, "manual": sorted(manual), "errors": errors}


# --------------------------------------------------------------------------- #
# CLI glue
# --------------------------------------------------------------------------- #
def _csv(values) -> list:
    out = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


_REASON_KEYS = {
    "pattern not supported for automatic fix": "fix.reason.unsupported",
    "re-scan did not confirm the fix; reverted": "fix.reason.unconfirmed",
    "fixable finding remains (fix limit reached); run zirh fix again": "fix.reason.limit",
}


def add_parser(sub) -> None:
    p = sub.add_parser("fix", help="auto-fix common findings (dry-run diff by default)")
    p.add_argument("paths", nargs="*", help="files/directories (default: .)")
    p.add_argument("--write", action="store_true", help="apply the fixes in place")
    p.add_argument("--dry-run", action="store_true", help="print a diff only (default)")
    p.add_argument("--id", action="append", dest="ids", help="only fix these template ids")
    p.add_argument("-t", "--tags", action="append", help="only templates with these tags")
    p.add_argument("-e", "--exclude", action="append", default=[], help="glob of paths to skip")
    p.add_argument("--no-repo-config", action="store_true",
                   help="do not read .zirh.yml from the scanned tree")
    p.add_argument("--lang", help="message language, e.g. en, tr (default: ZIRH_LANG or the OS language)")


def cmd_fix(a) -> int:
    from zirh import i18n
    from zirh.i18n import tr
    from zirh.report import safe
    code, _ = i18n.resolve(getattr(a, "lang", None))
    i18n.set_language(code)
    paths = a.paths or ["."]
    for pth in paths:
        if not os.path.exists(pth):
            print(tr("cli.path_not_found", path=safe(pth)), file=sys.stderr)
            return EXIT_ERROR
    if a.write and a.dry_run:
        print(tr("fix.exclusive"), file=sys.stderr)
        return EXIT_ERROR
    r = run_fix(paths, write=a.write, ids=_csv(a.ids), tags=_csv(a.tags), excludes=a.exclude,
                repo_config=not a.no_repo_config)
    changed = [ff for ff in r["files"] if ff.text != ff.original]
    for ff in changed:
        out = unified_diff(ff).encode("utf-8", "backslashreplace").decode("utf-8")
        try:
            sys.stdout.write(out)
        except UnicodeEncodeError:
            sys.stdout.write(out.encode("ascii", "backslashreplace").decode("ascii"))
    n_applied = sum(len(ff.applied) for ff in r["files"])
    n_skipped = sum(len(ff.skipped) for ff in r["files"])
    verb = tr("fix.verb_applied" if a.write else "fix.verb_available")
    print(tr("fix.summary", applied=n_applied, verb=verb, files=len(changed),
             skipped=n_skipped, manual=len(r["manual"])), file=sys.stderr)
    for ff in r["files"]:
        for tid, line, why in ff.skipped:
            why_t = tr(_REASON_KEYS[why]) if why in _REASON_KEYS else safe(why)
            print(tr("fix.skipped_line", where=f"{safe(ff.shown)}:{line}", tid=tid, why=why_t),
                  file=sys.stderr)
    for shown, line, tid, hint in r["manual"]:
        key = "fix.hint." + tid
        hint_t = tr(key) if tr(key) != key else hint
        print(tr("fix.manual_line", where=f"{safe(shown)}:{line}", tid=tid, hint=hint_t),
              file=sys.stderr)
    for shown, msg in r["errors"]:
        print(tr("cli.error", msg=f"{safe(shown)}: {safe(msg)}"), file=sys.stderr)
    if r["errors"]:
        return EXIT_ERROR
    incomplete = [ff for ff in r["files"] if getattr(ff, "incomplete", False)]
    for ff in incomplete:
        print(tr("fix.incomplete", file=safe(ff.shown)), file=sys.stderr)
    if a.write:
        return EXIT_FINDINGS if incomplete else EXIT_OK
    return EXIT_FINDINGS if (n_applied or incomplete) else EXIT_OK
