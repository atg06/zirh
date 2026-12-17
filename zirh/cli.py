"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

from zirh import __version__
from zirh import i18n
from zirh.report import render_html, render_json, render_markdown, render_sarif, render_text
from zirh.scanner import (filter_templates, load_config, read_baseline, safe_write_text,
                            scan_paths, validate_template, write_baseline)
from zirh.targets import DEFAULT_MAX_BYTES, FILE_TYPES, agent_config_locations
from zirh.template import SEV_RANK, SEVERITIES, TemplateError, load_templates

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _safe(s: str) -> str:
    from zirh.report import safe
    return safe(s)


def _csv(values):
    out = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


def _positive_int(v: str) -> int:
    try:
        n = int(v)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer {v!r}") from None
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def _positive_float(v: str) -> float:
    try:
        n = float(v)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number {v!r}") from None
    if not (n > 0) or n == float("inf"):
        raise argparse.ArgumentTypeError("must be a positive number")
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="zirh",
        description="Zirh — offline, template-driven security scanner for repos, CI/CD, "
                    "containers, IaC and AI-agent configurations.",
    )
    p.add_argument("--version", action="version", version=f"zirh {__version__}")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="scan files and directories")
    s.add_argument("paths", nargs="*", help="files/directories to scan (default: .)")
    s.add_argument("-f", "--format", choices=["text", "json", "sarif", "markdown", "html"], default="text")
    s.add_argument("-o", "--output", help="write the report to this file")
    s.add_argument("-s", "--severity", choices=SEVERITIES, help="minimum severity to report (default: low)")
    s.add_argument("--fail-on", choices=SEVERITIES + ["none"],
                   help="exit 1 if a finding at/above this severity remains (default: high)")
    s.add_argument("-t", "--tags", action="append", help="only templates with these tags (comma list)")
    s.add_argument("--exclude-tags", action="append", help="skip templates with these tags")
    s.add_argument("--id", action="append", dest="ids", help="only these template ids")
    s.add_argument("--exclude-id", action="append", dest="exclude_ids", help="skip these template ids")
    s.add_argument("-T", "--templates", action="append", default=[], help="extra template file/dir")
    s.add_argument("--no-builtin", action="store_true", help="do not load built-in templates")
    s.add_argument("-e", "--exclude", action="append", default=[], help="glob of paths to skip")
    s.add_argument("--config", help="config file (default: <path>/.zirh.yml)")
    s.add_argument("--no-repo-config", action="store_true",
                   help="untrusted repository: do not read .zirh.yml from the scanned tree "
                        "(an explicit --config is still used)")
    s.add_argument("--no-inline-ignore", action="store_true",
                   help="untrusted repository: ignore zirh-ignore comments in scanned files")
    s.add_argument("--baseline", help="ignore findings recorded in this baseline file")
    s.add_argument("--write-baseline", metavar="FILE", help="record current findings as accepted")
    s.add_argument("--max-file-size", type=_positive_float, default=DEFAULT_MAX_BYTES / 1024 / 1024,
                   help="skip files larger than N MiB (default: 2)")
    s.add_argument("-j", "--jobs", type=_positive_int, default=max(1, min(8, os.cpu_count() or 1)),
                   help="parallel worker processes")
    s.add_argument("--test-paths", choices=["demote", "keep", "skip"],
                   help="findings in test/fixture/doc/example/vendor paths: demote to info "
                        "(default), keep their severity, or skip them")
    s.add_argument("--diff", metavar="REF",
                   help="pull-request mode (OZ-034): report only files changed since git REF "
                        "(`git diff REF...HEAD` plus uncommitted and new files)")
    s.add_argument("--changed-lines", action="store_true",
                   help="report only findings on changed lines (relative to --diff REF, or HEAD)")
    s.add_argument("--agent-configs", action="store_true",
                   help="also scan this machine's global AI-agent configs (Claude, Cursor, VS Code, ...)")
    s.add_argument("--lang", help="report language, e.g. en, tr (default: ZIRH_LANG or the "
                                   "OS language for text/markdown; English for json/sarif)")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("-q", "--quiet", action="store_true", help="text format: hide remediation lines")
    s.add_argument("-v", "--verbose", action="store_true", help="list unparsable and skipped files")

    t = sub.add_parser("templates", help="list, show or validate templates")
    tsub = t.add_subparsers(dest="tcmd")
    tl = tsub.add_parser("list", help="list templates")
    tl.add_argument("-t", "--tags", action="append")
    tl.add_argument("-T", "--templates", action="append", default=[])
    tl.add_argument("--json", action="store_true")
    tl.add_argument("--lang")
    ts = tsub.add_parser("show", help="show one template")
    ts.add_argument("id")
    ts.add_argument("-T", "--templates", action="append", default=[])
    tn = tsub.add_parser("new", help="scaffold a new template with passing tests (OZ-036)")
    tn.add_argument("id", help="kebab-case template id")
    tn.add_argument("--type", required=True, dest="ftype", help="file type to target (see `zirh types`)")
    tn.add_argument("--dir", default=".", help="directory to create the template in (default: .)")
    tn.add_argument("--severity", choices=SEVERITIES, default="medium")
    tn.add_argument("--lang", help="message language, e.g. en, tr")
    tv = tsub.add_parser("validate", help="lint templates and run their inline tests")
    tv.add_argument("paths", nargs="*", help="template files/dirs (default: built-in)")
    tv.add_argument("--lang", help="message language, e.g. en, tr")

    sub.add_parser("types", help="list file types templates can target")
    sub.add_parser("languages", help="list available report languages")
    from zirh.fix import add_parser as _add_fix_parser
    _add_fix_parser(sub)
    sub.add_parser("lsp", add_help=False,
                   help="run the language server for editors (LSP over stdio; see docs/EDITORS.md)")
    return p


def _load(extra: list, builtin: bool = True) -> list:
    return load_templates(extra, builtin=builtin)


def _emit(out: str) -> None:
    try:
        sys.stdout.write(out)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "utf-8"
        sys.stdout.write(out.encode(enc, "backslashreplace").decode(enc))


def cmd_scan(a) -> int:
    paths = a.paths or ["."]
    changes = None
    if a.diff is not None or a.changed_lines:
        from zirh import gitdiff
        if a.diff is not None:
            gitdiff.validate_ref(a.diff)   # reject before anything else runs
    for pth in paths:
        if not os.path.exists(pth):
            print(i18n.tr("cli.path_not_found", path=_safe(pth)), file=sys.stderr)
            return EXIT_ERROR
    if a.agent_configs:
        found = agent_config_locations()
        if not found:
            print("zirh: no global AI-agent config files found on this machine", file=sys.stderr)
        paths = (a.paths or []) + found
        if not paths:
            return EXIT_OK
    if a.diff is not None or a.changed_lines:
        changes = gitdiff.collect(paths[0], a.diff, a.changed_lines)
    cfg = load_config(a.config, paths, repo_config=not a.no_repo_config)
    if a.no_repo_config and a.config is None:
        for pth in paths[:1]:
            base = pth if os.path.isdir(pth) else os.path.dirname(pth) or "."
            if any(os.path.isfile(os.path.join(base, n)) for n in (".zirh.yml", ".zirh.yaml")):
                print("zirh: note: repository config ignored (--no-repo-config)", file=sys.stderr)
    code, explicit = i18n.resolve(a.lang)
    if not explicit and a.format in ("json", "sarif"):
        code = "en"  # machine-readable output stays English unless asked otherwise
    i18n.set_language(code)
    for extra in a.templates + cfg.templates:
        if not os.path.exists(extra):
            raise ValueError(f"template path not found: {extra}")
    templates = _load(a.templates + cfg.templates, builtin=not a.no_builtin)
    # severity overrides apply to the rule itself (so SARIF rule metadata agrees)
    if cfg.severity_overrides:
        from dataclasses import replace
        templates = [replace(t, severity=cfg.severity_overrides.get(t.id, t.severity)) for t in templates]
    templates = i18n.localize_templates(templates)
    templates = filter_templates(
        templates, tags=_csv(a.tags), exclude_tags=_csv(a.exclude_tags), ids=_csv(a.ids),
        exclude_ids=_csv(a.exclude_ids) + cfg.disable)
    if not templates:
        print(i18n.tr("cli.no_templates"), file=sys.stderr)
        return EXIT_ERROR
    baseline = read_baseline(a.baseline) if a.baseline else None
    min_sev = a.severity or cfg.min_severity or "low"
    result = scan_paths(
        paths, templates, excludes=a.exclude + cfg.exclude,
        max_bytes=int(a.max_file_size * 1024 * 1024), jobs=max(1, a.jobs),
        min_severity=min_sev, baseline=baseline, severity_overrides=cfg.severity_overrides,
        test_paths=a.test_paths or cfg.test_paths or "demote",
        inline_ignore=not a.no_inline_ignore)

    if changes is not None:
        before = len(result.findings)
        result.findings = gitdiff.filter_findings(result.findings, changes, paths, a.changed_lines)
        print(i18n.tr("cli.change_mode", files=len(changes.files),
                      hidden=before - len(result.findings)), file=sys.stderr)
    if a.write_baseline:
        keep = result.findings + result.suppressed  # updating a baseline keeps old entries
        write_baseline(a.write_baseline, keep)
        print(i18n.tr("cli.baseline_wrote", n=len(keep), path=_safe(a.write_baseline)),
              file=sys.stderr)
    if result.files_seen == 0:
        print(i18n.tr("cli.no_files"), file=sys.stderr)
    elif result.skipped or result.unreadable_dirs:
        print(i18n.tr("cli.skipped_warn", n=result.skipped, d=result.unreadable_dirs),
              file=sys.stderr)

    if a.format == "json":
        out = render_json(result)
    elif a.format == "sarif":
        out = render_sarif(result, templates)
    elif a.format == "markdown":
        out = render_markdown(result)
    elif a.format == "html":
        out = render_html(result)
    else:
        color = (not a.no_color and not a.output and sys.stdout.isatty()
                 and os.environ.get("NO_COLOR") is None)
        out = render_text(result, color=color, verbose=not a.quiet)
        if a.verbose and result.parse_errors:
            from zirh.report import safe
            out += "\n" + i18n.tr("unparsable") + "\n" + "".join(
                f"  {safe(p)}: {safe(e)}\n" for p, e in result.parse_errors)
        if a.verbose and result.skipped_files:
            from zirh.report import safe
            out += "\n" + i18n.tr("skipped_files") + "\n" + "".join(
                f"  {safe(p)}: {safe(r)}\n" for p, r in result.skipped_files)

    # Lone surrogates (undecodable file names / values) must never abort the report.
    out = out.encode("utf-8", "backslashreplace").decode("utf-8")
    if a.output:
        safe_write_text(a.output, out)
    else:
        _emit(out)

    if a.write_baseline:
        return EXIT_OK
    fail_on = a.fail_on or cfg.fail_on or "high"
    if fail_on == "none":
        return EXIT_OK
    worst = max((SEV_RANK[f.severity] for f in result.findings), default=-1)
    return EXIT_FINDINGS if worst >= SEV_RANK[fail_on] else EXIT_OK


def cmd_templates(a) -> int:
    if a.tcmd == "new":
        from zirh.scaffold import create_template
        path = create_template(a.id, a.ftype, a.dir, a.severity)
        code, _ = i18n.resolve(getattr(a, "lang", None))
        i18n.set_language(code)
        print(i18n.tr("templates.created", path=_safe(path)))
        return EXIT_OK
    if a.tcmd == "validate":
        from zirh.template import iter_template_files, load_file, BUILTIN_DIR
        files = iter_template_files(a.paths or [str(BUILTIN_DIR)])
        ok = bad = 0
        ids: dict = {}
        for f in files:
            try:
                tpls = load_file(f)
            except TemplateError as exc:
                print(f"FAIL {f}: {exc}")
                bad += 1
                continue
            for tpl in tpls:
                fails = validate_template(tpl)
                if tpl.id in ids:
                    fails.append(f"duplicate id (also in {ids[tpl.id]})")
                ids[tpl.id] = f
                if fails:
                    bad += 1
                    for msg in fails:
                        print(f"FAIL {tpl.id}: {msg}")
                else:
                    ok += 1
        code, _ = i18n.resolve(getattr(a, "lang", None))
        i18n.set_language(code)
        print(i18n.tr("templates.validated", ok=ok, bad=bad))
        return EXIT_OK if bad == 0 and ok > 0 else EXIT_FINDINGS

    templates = _load(getattr(a, "templates", []))
    code, _ = i18n.resolve(getattr(a, "lang", None))
    i18n.set_language(code)
    templates = i18n.localize_templates(templates)
    if a.tcmd == "show":
        for t in templates:
            if t.id == a.id:
                with open(t.source, encoding="utf-8") as fh:
                    sys.stdout.write(fh.read())
                return EXIT_OK
        print(i18n.tr("cli.no_template", id=a.id), file=sys.stderr)
        return EXIT_ERROR

    tags = _csv(getattr(a, "tags", None))
    if tags:
        templates = filter_templates(templates, tags=tags)
    if getattr(a, "json", False):
        print(json.dumps([{"id": t.id, "name": t.name, "severity": t.severity, "tags": t.tags,
                           "types": sorted(t.types)} for t in templates], indent=2))
        return EXIT_OK
    for t in sorted(templates, key=lambda t: (-SEV_RANK[t.severity], t.id)):
        print(f"{t.severity:<9} {t.id:<48} {t.name}")
    by = Counter(tag for t in templates for tag in t.tags)
    print("\n" + i18n.tr("templates.count", n=len(templates)) + " " +
          ", ".join(f"{k} ({v})" for k, v in by.most_common(12)))
    return EXIT_OK


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["lsp"]:                      # OZ-041: the language server parses its own options
        from zirh.lsp_server import main as lsp_main
        return lsp_main(args[1:])
    parser = build_parser()
    a = parser.parse_args(argv)
    try:
        if a.cmd == "scan":
            return cmd_scan(a)
        if a.cmd == "templates":
            if not a.tcmd:
                a.tcmd = "list"
                a.tags, a.templates, a.json, a.lang = None, [], False, None
            return cmd_templates(a)
        if a.cmd == "fix":
            from zirh.fix import cmd_fix
            return cmd_fix(a)
        if a.cmd == "languages":
            for k, v in i18n.available().items():
                print(f"{k:<6} {v}")
            return EXIT_OK
        if a.cmd == "types":
            for k, v in FILE_TYPES.items():
                print(f"{k:<22} {v}")
            return EXIT_OK
        parser.print_help()
        return EXIT_OK
    except (TemplateError, ValueError, OSError) as exc:
        print(i18n.tr("cli.error", msg=_safe(str(exc))), file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # never let a crash look like "findings" (exit 1) in CI
        if os.environ.get("ZIRH_DEBUG"):
            raise
        print(i18n.tr("cli.internal", kind=type(exc).__name__, msg=_safe(str(exc))),
              file=sys.stderr)
        return EXIT_ERROR
