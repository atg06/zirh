"""Report renderers: text, json, sarif, markdown."""

from __future__ import annotations

import json
import re
from collections import Counter

from urllib.parse import quote

from zirh import __version__
from zirh.i18n import language, tr
from zirh.template import SEVERITIES

INFO_URI = "https://github.com/atg06/zirh"

_COLORS = {
    "critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[1;33m",
    "low": "\033[1;36m", "info": "\033[2m",
}
_RESET, _DIM, _BOLD = "\033[0m", "\033[2m", "\033[1m"
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


_UNSAFE = re.compile(
    "[\x00-\x08\x0a-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff"
    "\U000e0000-\U000e007f]")


def safe(s: str) -> str:
    """Neutralise control / bidi / invisible characters so a scanned file cannot inject
    terminal escape sequences, fake log lines or reordered text into a report."""
    return _UNSAFE.sub(lambda m: f"\\u{{{ord(m.group()):04x}}}", s)


def _low(s: str) -> str:
    """Lower-case that is correct for Turkish dotted/dotless I."""
    return s.replace("İ", "i").replace("I", "ı" if language() == "tr" else "I").lower()


def _counts(findings: list) -> Counter:
    return Counter(f.severity for f in findings)


def render_text(result, color: bool = True, verbose: bool = True) -> str:
    c = (lambda code, s: f"{code}{s}{_RESET}") if color else (lambda code, s: s)
    lines = []
    for f in result.findings:
        sev = tr(f"severity.{f.severity}")
        lines.append(f"{c(_COLORS[f.severity], f'[{sev}]')} {c(_BOLD, safe(f.name))}")
        lines.append(f"  {safe(f.path)}:{f.line}  {c(_DIM, safe(f.template_id))}")
        if f.snippet:
            lines.append(f"  {c(_DIM, '>')} {safe(f.snippet)}")
        if f.detail:
            detail = f.detail.replace("hidden text decoded", tr("hidden_decoded"), 1)
            lines.append(f"  {c(_DIM, '!')} {safe(detail)}")
        if verbose:
            lines.append(f"  {c(_DIM, tr('fix'))} {safe(f.remediation)}")
        lines.append("")
    cnt = _counts(result.findings)
    summary = "  ".join(
        c(_COLORS[s], f"{_low(tr('severity.' + s))}: {cnt.get(s, 0)}") for s in reversed(SEVERITIES))
    lines.append(c(_BOLD, f"Zirh {__version__}") + " — " + tr(
        "summary", findings=len(result.findings), files=result.files_scanned,
        templates=result.templates_run, seconds=f"{result.duration_s:.2f}"))
    lines.append(summary)
    if result.suppressed_baseline:
        lines.append(c(_DIM, tr("suppressed", n=result.suppressed_baseline)))
    if getattr(result, "suppressed_inline", 0):
        lines.append(c(_DIM, tr("suppressed_inline", n=result.suppressed_inline)))
    if result.parse_errors:
        lines.append(c(_DIM, tr("parse_errors", n=len(result.parse_errors))))
    if getattr(result, "templated", 0):
        lines.append(c(_DIM, tr("templated", n=result.templated)))
    if result.skipped or getattr(result, "unreadable_dirs", 0):
        lines.append(c(_DIM, tr("skipped", n=result.skipped, d=result.unreadable_dirs)))
    return "\n".join(lines) + "\n"


def render_json(result) -> str:
    data = {
        "tool": "zirh",
        "version": __version__,
        "summary": {
            "findings": len(result.findings),
            "by_severity": {s: _counts(result.findings).get(s, 0) for s in SEVERITIES},
            "files_scanned": result.files_scanned,
            "templates": result.templates_run,
            "duration_seconds": round(result.duration_s, 3),
            "suppressed_by_baseline": result.suppressed_baseline,
            "suppressed_by_inline_ignore": getattr(result, "suppressed_inline", 0),
            "skipped_files": result.skipped,
            "templated_yaml_files": getattr(result, "templated", 0),
        },
        "findings": [f.to_dict() for f in result.findings],
        "parse_errors": [{"path": p, "error": e} for p, e in result.parse_errors],
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_sarif(result, templates: list) -> str:
    used = {f.template_id for f in result.findings}
    rules, index = [], {}
    for t in sorted(templates, key=lambda t: t.id):
        if t.id not in used:
            continue
        index[t.id] = len(rules)
        help_md = f"{_md_text(t.description)}\n\n**Remediation:** {_md_text(t.remediation)}"
        refs = http_refs(t.references)
        if refs:
            help_md += "\n\n**References:**\n" + "\n".join(f"- {r}" for r in refs)
        props = {"tags": ["security"] + list(t.tags), "precision": "high",
                 "security-severity": _SECURITY_SEVERITY[t.severity]}
        if t.cwe:
            props["tags"].append(f"external/cwe/{str(t.cwe).lower()}")
        rule = {
            "id": t.id,
            "name": "".join(p.capitalize() for p in t.id.split("-")),
            "shortDescription": {"text": safe(t.name)},
            "fullDescription": {"text": safe(t.description)},
            "help": {"text": safe(f"{t.description}\n\nRemediation: {t.remediation}").replace("\\u{000a}", "\n"), "markdown": help_md},
            "defaultConfiguration": {"level": _SARIF_LEVEL[t.severity]},
            "properties": props,
        }
        if refs:
            rule["helpUri"] = refs[0]
        rules.append(rule)
    if "zirh-skipped-security-file" in used and "zirh-skipped-security-file" not in index:
        f0 = next(f for f in result.findings if f.template_id == "zirh-skipped-security-file")
        index[f0.template_id] = len(rules)
        rules.append({
            "id": f0.template_id, "name": "ZirhSkippedSecurityFile",
            "shortDescription": {"text": f0.name}, "fullDescription": {"text": f0.description},
            "help": {"text": f"{f0.description}\n\nRemediation: {f0.remediation}"},
            "defaultConfiguration": {"level": _SARIF_LEVEL[f0.severity]},
            "properties": {"tags": ["security", "zirh", "evasion"], "precision": "high",
                           "security-severity": _SECURITY_SEVERITY[f0.severity]},
        })
    results = []
    for f in result.findings:
        msg = safe(f.name + (f" — {f.detail}" if f.detail else ""))
        res = {
            "ruleId": f.template_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": _artifact(f.path),
                    "region": {"startLine": max(1, f.line)},
                }
            }],
            "partialFingerprints": {"zirh/v1": f.fingerprint},
            "properties": {"severity": f.severity},
        }
        if f.template_id in index:
            res["ruleIndex"] = index[f.template_id]
        results.append(res)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Zirh", "version": __version__,
                                "semanticVersion": __version__,
                                "informationUri": INFO_URI, "rules": rules}},
            "results": results,
            "columnKind": "utf16CodeUnits",
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def _artifact(path: str) -> dict:
    from pathlib import PurePosixPath, PureWindowsPath
    if path.startswith("/") or PureWindowsPath(path).is_absolute():
        p = PureWindowsPath(path) if "\\" in path or ":" in path[:3] else PurePosixPath(path)
        try:
            return {"uri": p.as_uri()}
        except (UnicodeEncodeError, ValueError):
            return {"uri": "file://" + _quote(path)}
    while path.startswith("./"):
        path = path[2:]
    return {"uri": _quote(path), "uriBaseId": "%SRCROOT%"}


def _quote(path: str) -> str:
    """Percent-encode a path; undecodable file-name bytes (surrogateescape) become %XX."""
    try:
        return quote(path, safe="/", errors="surrogateescape")
    except UnicodeEncodeError:
        return quote(path.encode("utf-8", "backslashreplace").decode("ascii", "replace"), safe="/")


def http_refs(refs) -> list:
    """Only plain http(s) URLs may reach SARIF helpUri / markdown (no javascript:, data:, file:)."""
    out = []
    for r in refs or []:
        r = str(r).strip()
        if re.match(r"^https?://[^\s<>\"'`()\[\]\x00-\x1f\x7f-\x9f]+$", r, re.I) and r not in out:
            out.append(r)
    return out


def _md_text(s: str) -> str:
    """Full Markdown escape for untrusted prose (template names / remediation)."""
    s = _md_escape(s)
    return re.sub(r"([\\\[\]()*_~!#])", r"\\\1", s)


def _md_escape(s: str) -> str:
    s = safe(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return s.replace("|", "\\|").replace("`", "'").replace("\n", " ").replace("@", "@\u200b")


def render_markdown(result) -> str:
    cnt = _counts(result.findings)
    out = [f"## 🛡️ {tr('md.title')}", ""]
    if not result.findings:
        out.append("✅ " + tr("md.clean", files=result.files_scanned, templates=result.templates_run))
        return "\n".join(out) + "\n"
    out.append(" · ".join(f"**{_low(tr('severity.' + s))}**: {cnt.get(s, 0)}" for s in reversed(SEVERITIES)))
    out += ["", f"| {tr('md.severity')} | {tr('md.finding')} | {tr('md.location')} | {tr('md.template')} |",
            "|---|---|---|---|"]
    for f in result.findings:
        out.append(f"| {_low(tr('severity.' + f.severity))} | {_md_text(f.name)} | "
                   f"`{_md_escape(f.path)}:{f.line}` | `{_md_escape(f.template_id)}` |")
    out += ["", f"<details><summary>{tr('md.howto')}</summary>", ""]
    seen = set()
    for f in result.findings:
        if f.template_id in seen:
            continue
        seen.add(f.template_id)
        out.append(f"- **{_md_text(f.template_id)}** — {_md_text(f.remediation)}")
    out += ["", "</details>", ""]
    return "\n".join(out) + "\n"


def render_html(result) -> str:
    """OZ-035: self-contained HTML report (see zirh.report_html)."""
    from zirh.report_html import render_html as _r
    return _r(result)
