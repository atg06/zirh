"""Localization.

English is built in. Other languages live in ``zirh/locales/<code>.yml``:

    language: Türkçe
    ui: {key: text, ...}                 # report / CLI strings ({placeholders} allowed)
    templates:
      <template-id>: {name: ..., description: ..., remediation: ...}

Anything missing falls back to English, so a partial translation is always safe.
Language selection: ``--lang`` > ``ZIRH_LANG`` > the OS locale (text/markdown
reports only; JSON and SARIF stay English unless a language is chosen explicitly).
"""

from __future__ import annotations

import locale
import os
from dataclasses import replace
from pathlib import Path
from typing import Optional

import yaml

LOCALE_DIR = Path(__file__).parent / "locales"

EN_UI = {
    "severity.critical": "CRITICAL",
    "severity.high": "HIGH",
    "severity.medium": "MEDIUM",
    "severity.low": "LOW",
    "severity.info": "INFO",
    "fix": "fix:",
    "summary": "{findings} finding(s) in {files} file(s), {templates} template(s), {seconds}s",
    "suppressed": "{n} finding(s) suppressed by baseline",
    "suppressed_inline": "{n} finding(s) suppressed by inline zirh-ignore comments",
    "parse_errors": "{n} file(s) could not be parsed (structural checks skipped; regex checks "
                    "still ran). Use --verbose to list.",
    "templated": "{n} templated (Helm/Go) YAML file(s): structural checks skipped, regex checks ran.",
    "skipped": "{n} file(s) skipped (binary, too large, unreadable or symlink); {d} unreadable "
               "director(y/ies).",
    "unparsable": "Unparsable files:",
    "skipped_files": "Skipped files and directories:",
    "hidden_decoded": "hidden text decoded",
    "demoted": "test/fixture/doc/vendored path: demoted from {severity}",
    "md.title": "Zirh security scan",
    "md.clean": "No findings in {files} file(s) ({templates} templates).",
    "md.severity": "Severity",
    "md.finding": "Finding",
    "md.location": "Location",
    "md.template": "Template",
    "md.howto": "How to fix",
    "templates.count": "{n} templates. Top tags:",
    "html.title": "Zirh security report",
    "html.search": "Search findings...",
    "html.severity": "Severity",
    "html.tag": "Tag",
    "html.file": "File",
    "html.all": "all",
    "html.theme": "Theme",
    "html.no_results": "No findings match the filters.",
    "html.fix": "How to fix",
    "html.references": "References",
    "html.showing": "Showing",
    "html.findings": "Findings",
    "html.files": "Files scanned",
    "html.templates": "Templates",
    "html.clean": "No findings.",
    "html.reset": "Reset",
    "cli.error": "zirh: error: {msg}",
    "cli.internal": "zirh: internal error: {kind}: {msg} (set ZIRH_DEBUG=1 for a traceback)",
    "cli.path_not_found": "zirh: path not found: {path}",
    "cli.no_templates": "zirh: no templates selected",
    "cli.no_files": "zirh: warning: no files were scanned (check paths and 'exclude' patterns)",
    "cli.skipped_warn": "zirh: warning: {n} file(s) skipped (binary, larger than --max-file-size, "
                        "or unreadable); {d} unreadable director(y/ies)",
    "cli.change_mode": "zirh: change mode: {files} changed file(s); {hidden} finding(s) outside "
                       "the change hidden",
    "cli.baseline_wrote": "zirh: wrote {n} finding(s) to baseline {path}",
    "cli.no_template": "zirh: no template {id!r}",
    "templates.created": "created {path}\nnext: zirh templates validate {path}",
    "templates.validated": "{ok} template(s) passed, {bad} failed",
    "fix.exclusive": "zirh: --write and --dry-run are mutually exclusive",
    "fix.verb_applied": "applied",
    "fix.verb_available": "available",
    "fix.summary": "zirh fix: {applied} fix(es) {verb} in {files} file(s); {skipped} skipped; "
                   "{manual} manual",
    "fix.skipped_line": "  skipped  {where} {tid}: {why}",
    "fix.manual_line": "  manual   {where} {tid}: {hint}",
    "fix.incomplete": "zirh: fixable findings remain in {file} (fix limit reached or not confirmed); "
                      "run `zirh fix` again and review the file",
    "fix.reason.unsupported": "pattern not supported for automatic fix",
    "fix.reason.unconfirmed": "re-scan did not confirm the fix; reverted",
    "fix.reason.limit": "fixable finding remains (fix limit reached); run zirh fix again",
    "fix.hint.dockerfile-latest-tag": "pin the base image to an explicit version or digest "
                                      "(FROM image:1.2.3 or image@sha256:...)",
    "fix.hint.mcp-unpinned-package": "pin the package to an exact version in args "
                                     "(for example package@1.2.3) and review it before use",
}

_state = {"lang": "en", "ui": dict(EN_UI), "templates": {}}


def available() -> dict:
    """{code: language name} for every shipped locale, English included."""
    out = {"en": "English"}
    if LOCALE_DIR.is_dir():
        for p in sorted(LOCALE_DIR.glob("*.yml")):
            try:
                with open(p, encoding="utf-8") as fh:
                    data = yaml.safe_load(fh) or {}
                out[p.stem] = str(data.get("language", p.stem))
            except (OSError, yaml.YAMLError):
                continue
    return out


def _os_language() -> Optional[str]:
    for var in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        v = os.environ.get(var)
        if v and v not in ("C", "POSIX") and not v.startswith("C."):
            return v.split(":")[0].split(".")[0].split("_")[0].lower()
    if os.name == "nt":
        try:
            import ctypes
            lcid = ctypes.windll.kernel32.GetUserDefaultUILanguage()  # type: ignore[attr-defined]
            name = locale.windows_locale.get(lcid)
            if name:
                return name.split("_")[0].lower()
        except Exception:  # pragma: no cover - platform specific
            return None
    return None


def resolve(explicit: Optional[str]) -> tuple:
    """Return (language code, chosen_explicitly)."""
    langs = available()
    for cand, is_explicit in ((explicit, True), (os.environ.get("ZIRH_LANG"), True)):
        if cand:
            code = cand.lower().replace("-", "_").split("_")[0]
            if code not in langs:
                raise ValueError(f"unknown language {cand!r}; available: {', '.join(langs)}")
            return code, is_explicit
    code = _os_language()
    return (code if code in langs else "en"), False


def set_language(code: str) -> None:
    ui, tpls = dict(EN_UI), {}
    if code != "en":
        path = LOCALE_DIR / f"{code}.yml"
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        ui.update({str(k): str(v) for k, v in (data.get("ui") or {}).items()})
        tpls = data.get("templates") or {}
    _state.update(lang=code, ui=ui, templates=tpls)


def language() -> str:
    return _state["lang"]


def tr(key: str, **kw) -> str:
    text = _state["ui"].get(key) or EN_UI.get(key, key)
    try:
        return text.format(**kw)
    except (KeyError, IndexError, ValueError):
        return EN_UI.get(key, key).format(**kw)


def localize_templates(templates: list) -> list:
    """Return copies of the templates with translated name/description/remediation."""
    table = _state["templates"]
    if not table:
        return templates
    out = []
    for t in templates:
        entry = table.get(t.id) or {}
        changes = {}
        for field in ("name", "description", "remediation"):
            val = entry.get(field)
            if isinstance(val, str) and val.strip():
                changes[field] = " ".join(val.split())
        out.append(replace(t, **changes) if changes else t)
    return out
