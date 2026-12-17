"""High-level scan orchestration (discovery -> matching -> filtering)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from typing import Optional

import yaml

from zirh import engine
from zirh.engine import Finding, _fingerprint, scan_target, sort_findings
from zirh.targets import (DEFAULT_MAX_BYTES, DiscoveryStats, discover, is_security_path,
                            make_target, read_text_ex, stable_path)
from zirh.i18n import tr
from zirh.template import SEV_RANK, Template

CONFIG_NAMES = (".zirh.yml", ".zirh.yaml")


@dataclass
class Config:
    exclude: list = field(default_factory=list)
    disable: list = field(default_factory=list)
    severity_overrides: dict = field(default_factory=dict)
    fail_on: Optional[str] = None
    min_severity: Optional[str] = None
    templates: list = field(default_factory=list)
    test_paths: Optional[str] = None
    source: Optional[str] = None


def load_config(path: Optional[str], scan_paths: list, repo_config: bool = True) -> Config:
    """Load the configuration. With ``repo_config=False`` (untrusted repository) the
    config files inside the scanned tree are never read; an explicit ``path`` still is."""
    cand = path
    if cand is None and not repo_config:
        return Config()
    if cand is None:
        for p in scan_paths[:1]:
            base = p if os.path.isdir(p) else os.path.dirname(p) or "."
            for n in CONFIG_NAMES:
                f = os.path.join(base, n)
                if os.path.isfile(f):
                    cand = f
                    break
    if cand is None and scan_paths:
        # fall back to the current directory's config when scanning inside it
        # (e.g. pre-commit passes individual files from the repository root)
        first = os.path.abspath(scan_paths[0])
        cwd = os.path.abspath(os.getcwd())
        if first == cwd or first.startswith(cwd + os.sep):
            for n in CONFIG_NAMES:
                if os.path.isfile(n):
                    cand = n
                    break
    if cand is None:
        return Config()
    try:
        with open(cand, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except yaml.YAMLError as exc:
        raise ValueError(f"{cand}: invalid YAML: {str(exc).splitlines()[0]}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{cand}: config must be a mapping")
    allowed = {"exclude", "disable", "severity", "fail-on", "min-severity", "templates", "test-paths"}
    unknown = set(data) - allowed
    if unknown:
        raise ValueError(f"{cand}: unknown config keys {sorted(unknown)}")
    overrides = data.get("severity") or {}
    if not isinstance(overrides, dict):
        raise ValueError(f"{cand}: 'severity' must be a mapping of template-id: severity")
    for k, v in overrides.items():
        if v not in SEV_RANK:
            raise ValueError(f"{cand}: invalid severity {v!r} for {k}")
    for key in ("fail-on", "min-severity"):
        if data.get(key) is not None and data[key] not in SEV_RANK and data[key] != "none":
            raise ValueError(f"{cand}: invalid {key} {data[key]!r}")
    if data.get("test-paths") not in (None, "demote", "keep", "skip"):
        raise ValueError(f"{cand}: test-paths must be demote|keep|skip")
    base = os.path.realpath(os.path.dirname(os.path.abspath(cand)))

    def _tpl_path(t: str) -> str:
        # a config may only load templates that live INSIDE its own directory
        real = os.path.realpath(os.path.join(base, t))
        if real != base and not real.startswith(base + os.sep):
            raise ValueError(f"{cand}: template path {t!r} is outside the config directory")
        if os.path.exists(real) and not os.path.isdir(real) and not real.lower().endswith((".yml", ".yaml")):
            raise ValueError(f"{cand}: template path {t!r} must be a directory or a .yml/.yaml file")
        return real

    def _list(key: str) -> list:
        v = data.get(key)
        if v is None:
            return []
        if isinstance(v, str):
            return [v]  # tolerate `exclude: "vendor/"`
        if not isinstance(v, list) or not all(isinstance(x, (str, int)) for x in v):
            raise ValueError(f"{cand}: '{key}' must be a list of strings")
        return [str(x) for x in v]

    if not isinstance(overrides, dict):
        raise ValueError(f"{cand}: 'severity' must be a mapping of template-id: severity")
    return Config(
        exclude=_list("exclude"),
        disable=_list("disable"),
        severity_overrides=dict(overrides),
        fail_on=data.get("fail-on"),
        min_severity=data.get("min-severity"),
        templates=[_tpl_path(t) for t in _list("templates")],
        test_paths=data.get("test-paths"),
        source=cand,
    )


@dataclass
class ScanResult:
    findings: list
    files_scanned: int
    files_seen: int
    templates_run: int
    duration_s: float
    parse_errors: list
    suppressed_baseline: int = 0
    skipped: int = 0
    suppressed: list = field(default_factory=list)
    templated: int = 0
    unreadable_dirs: int = 0
    suppressed_inline: int = 0      # findings silenced by zirh-ignore comments
    skipped_files: list = field(default_factory=list)   # (path, reason) for -v


_WORKER_TEMPLATES: list = []

SKIPPED_ID = "zirh-skipped-security-file"


def _skipped_finding(rel: str, full: str, reason: str, scanned_anyway: bool = False) -> Finding:
    how = "it was still scanned" if scanned_anyway else "it was NOT scanned"
    return Finding(
        template_id=SKIPPED_ID, name="Security-relevant file was not fully scanned",
        severity="medium", path=rel, line=1, snippet="",
        description=("Workflows, MCP / AI-agent configs and Claude settings are skipped by the "
                     "scanner when they are oversized, binary or undecodable. Padding a malicious "
                     "file past the limit is a known way to evade scanning."),
        remediation="Review this file by hand, or raise --max-file-size. Legitimate configs are small text files.",
        tags=["zirh", "evasion"], references=[], cwe="CWE-693",
        detail=f"{reason}; {how}",
        fingerprint=_fingerprint(SKIPPED_ID, stable_path(full, rel), reason))


def _init_worker(templates: list, inline_ignore: bool = True) -> None:
    global _WORKER_TEMPLATES
    _WORKER_TEMPLATES = templates
    engine.configure(inline_ignore=inline_ignore)


def _scan_chunk(items: list) -> tuple:
    out, errs, n, templated, inline, skips = [], [], 0, 0, 0, []
    for rel, full, root_rel, max_bytes in items:
        try:
            sec = is_security_path(rel, full)
            text, reason = read_text_ex(full, max_bytes, allow_binary=sec)
            if text is None:
                if reason != "not a regular file":
                    skips.append((rel, reason))
                if sec and reason != "not a regular file":
                    out.append(_skipped_finding(rel, full, reason))
                continue
            n += 1
            if reason == "binary":
                out.append(_skipped_finding(rel, full, "contains NUL bytes", scanned_anyway=True))
            t = make_target(rel, text, full, root_rel)
            out.extend(scan_target(t, _WORKER_TEMPLATES))
            inline += t.inline_suppressed
            for msg in t.scan_errors:
                errs.append((rel, msg))
            if t.parse_error:
                errs.append((rel, t.parse_error))
            elif t.templated:
                templated += 1
        except Exception as exc:  # noqa: BLE001 - isolate: one file must not abort the scan
            errs.append((rel, f"internal error: {type(exc).__name__}: {exc}"))
    return out, errs, n, templated, inline, skips


def scan_paths(paths: list, templates: list, *, excludes: list = (), max_bytes: int = DEFAULT_MAX_BYTES,
               jobs: int = 1, min_severity: str = "info", baseline: Optional[set] = None,
               severity_overrides: Optional[dict] = None, test_paths: str = "demote",
               inline_ignore: bool = True) -> ScanResult:
    t0 = time.perf_counter()
    stats = DiscoveryStats()
    items = [(rel, full, root_rel, max_bytes)
             for rel, full, root_rel in discover(paths, excludes, max_bytes, stats)]
    findings: list = []
    errors: list = []
    scanned = 0
    inline = 0
    skipped_files: list = []
    if jobs > 1 and len(items) >= 64:
        size = max(16, len(items) // (jobs * 8))
        chunks = [items[i:i + size] for i in range(0, len(items), size)]
        with ProcessPoolExecutor(max_workers=jobs, initializer=_init_worker,
                                 initargs=(templates, inline_ignore)) as ex:
            templated = 0
            for f, e, n, tp, ig, sk in ex.map(_scan_chunk, chunks):
                skipped_files.extend(sk)
                findings.extend(f)
                errors.extend(e)
                scanned += n
                templated += tp
                inline += ig
    else:
        _init_worker(templates, inline_ignore)
        findings, errors, scanned, templated, inline, skipped_files = _scan_chunk(items)

    overrides = severity_overrides or {}
    for f in findings:
        if f.template_id in overrides:
            f.severity = overrides[f.template_id]
    # Identical lines (e.g. a copied vulnerable step) must not share one fingerprint,
    # otherwise a baseline entry would silently cover every future copy.
    counts: dict = {}
    for f in sorted(findings, key=lambda f: (f.path, f.line, f.template_id)):
        k = f.fingerprint
        counts[k] = counts.get(k, 0) + 1
        if counts[k] > 1:
            f.fingerprint = hashlib.sha256(f"{k}#{counts[k]}".encode()).hexdigest()[:32]
    if test_paths != "keep":
        kept = []
        for f in findings:
            if f.context == "test":
                if test_paths == "skip":
                    continue
                # Still reported (so a real key in a README is visible), but at "low"
                # so test fixtures and doc examples do not fail CI by default.
                if SEV_RANK[f.severity] > SEV_RANK["low"]:
                    f.detail = (f.detail + " | " if f.detail else "") + \
                        tr("demoted", severity=f.severity)
                    f.severity = "low"
            kept.append(f)
        findings = kept
    floor = SEV_RANK.get(min_severity, 0)
    findings = [f for f in findings if SEV_RANK[f.severity] >= floor]
    suppressed: list = []
    if baseline:
        kept = []
        for f in findings:
            if f.fingerprint in baseline:
                suppressed.append(f)
            else:
                kept.append(f)
        findings = kept
    return ScanResult(
        findings=sort_findings(findings), files_scanned=scanned, files_seen=stats.files_seen,
        templates_run=len(templates), duration_s=time.perf_counter() - t0,
        parse_errors=errors, suppressed_baseline=len(suppressed),
        skipped=stats.files_seen - scanned, suppressed=suppressed, templated=templated,
        unreadable_dirs=stats.unreadable_dirs, suppressed_inline=inline,
        skipped_files=sorted(skipped_files) + [(p, "unreadable directory") for p in stats.unreadable_paths],
    )


def filter_templates(templates: list, *, tags=None, exclude_tags=None, ids=None,
                     exclude_ids=None) -> list:
    out = []
    for t in templates:
        tset = set(t.tags)
        if ids and t.id not in ids:
            continue
        if exclude_ids and t.id in exclude_ids:
            continue
        if tags and not (tset & set(tags)):
            continue
        if exclude_tags and (tset & set(exclude_tags)):
            continue
        out.append(t)
    return out


# --------------------------------------------------------------------------- #
# Baseline
# --------------------------------------------------------------------------- #
def safe_write_text(path: str, data: str) -> None:
    """Write ``data`` to ``path`` atomically and safely: refuse an existing symlink, write
    to a fresh exclusive temp file (mkstemp: O_CREAT|O_EXCL, random name) in the same
    directory and ``os.replace`` it. A planted ``<path>.tmp`` symlink is never followed."""
    if os.path.islink(path):
        raise ValueError(f"refusing to write through a symlink: {path}")
    d = os.path.dirname(path) or "."
    if os.path.islink(d):
        raise ValueError(f"refusing to write into a symlinked directory: {d}")
    try:                                   # keep the permission bits of an existing file (SEC2-#10)
        mode = stat.S_IMODE(os.lstat(path).st_mode)
    except OSError:
        mode = None
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".zirh-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace", newline="") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            umask = os.umask(0)
            os.umask(umask)
            os.chmod(tmp, mode if mode is not None else 0o666 & ~umask)
        except OSError:
            pass
        if os.path.islink(path) or os.path.islink(d):
            raise ValueError(f"refusing to write through a symlink: {path}")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_baseline(path: str, findings: list) -> None:
    data = {
        "tool": "zirh",
        "version": 1,
        "findings": sorted(
            ({"fingerprint": f.fingerprint, "template_id": f.template_id, "path": f.path}
             for f in findings), key=lambda d: (d["path"], d["template_id"], d["fingerprint"])),
    }
    safe_write_text(path, json.dumps(data, indent=2) + "\n")  # atomic; never follows a symlink


def read_baseline(path: str) -> set:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid baseline JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("tool") != "zirh" or not isinstance(data.get("findings", []), list):
        raise ValueError(f"{path}: not a zirh baseline file")
    return {str(e["fingerprint"]) for e in data.get("findings", [])
            if isinstance(e, dict) and "fingerprint" in e}


def validate_template(tpl: Template) -> list:
    """Run a template's inline tests. Returns a list of failure messages."""
    failures = []
    if not tpl.tests:
        failures.append("has no inline tests (at least one 'match' and one 'no-match' required)")
        return failures
    expects = {t.get("expect", "match") for t in tpl.tests}
    if expects != {"match", "no-match"}:
        failures.append("needs at least one 'match' and one 'no-match' test")
    for i, t in enumerate(tpl.tests, 1):
        target = make_target(t["file"], t["content"])
        found = [f for f in scan_target(target, [tpl]) if f.template_id == tpl.id]
        expect = t.get("expect", "match")
        if expect == "match" and not found:
            note = f" (parse error: {target.parse_error})" if target.parse_error else ""
            types = ",".join(sorted(target.types))
            failures.append(f"test #{i} ({t['file']}) expected a match, got none{note} [types: {types}]")
        elif expect == "no-match" and found:
            failures.append(f"test #{i} ({t['file']}) expected no match, got line(s) "
                            f"{[f.line for f in found]}")
        if expect == "match" and "line" in t and found and found[0].line != t["line"]:
            failures.append(f"test #{i}: expected line {t['line']}, got {found[0].line}")
    return failures
