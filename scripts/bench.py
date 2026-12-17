#!/usr/bin/env python3
"""OZ-038: measure Zirh's precision / recall on the labelled benchmark corpus.

    python3 scripts/bench.py [--json out.json] [--corpus bench/corpus]
                             [--expected bench/expected.json] [--tolerance 1] [--strict]

Scans the corpus exactly like `zirh scan --test-paths keep` (so the bench/ path is never
demoted as a "test fixture"), compares every finding with bench/expected.json
({file: [{template_id, line}]}, empty list = safe look-alike) and prints a Markdown
table with TP / FP / FN, precision and recall per rule plus the overall figures.
A finding matches an expectation when the rule id is equal and the line differs by at
most `--tolerance` (default 1).  With --strict the exit status is 1 unless overall
precision and recall are both >= 0.95.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from zirh.scanner import scan_paths  # noqa: E402
from zirh.template import load_templates  # noqa: E402

CORPUS = ROOT / "bench" / "corpus"
EXPECTED = ROOT / "bench" / "expected.json"


def _ratio(num: int, den: int):
    return None if den == 0 else num / den


def run_bench(corpus: Path = CORPUS, expected_path=EXPECTED, tolerance: int = 1,
              templates: list | None = None) -> dict:
    """`expected_path` is a labels file or an already loaded {file: [{template_id, line}]} dict."""
    expected = (expected_path if isinstance(expected_path, dict)
                else json.loads(Path(expected_path).read_text(encoding="utf-8")))
    templates = templates if templates is not None else load_templates()
    res = scan_paths([str(corpus)], templates, test_paths="keep", jobs=1)
    actual: dict = {}
    for f in res.findings:
        actual.setdefault(f.path, set()).add((f.template_id, f.line))

    per_rule: dict = {t.id: {"tp": 0, "fp": 0, "fn": 0, "vuln_files": 0} for t in templates}
    mismatches: list = []

    def bump(rule: str, key: str) -> None:
        per_rule.setdefault(rule, {"tp": 0, "fp": 0, "fn": 0, "vuln_files": 0})[key] += 1

    for path, exp in expected.items():
        want = [(e["template_id"], e["line"]) for e in exp]
        for rule in {r for r, _ in want}:
            bump(rule, "vuln_files")
        got = sorted(actual.get(path, set()))
        used = set()
        pairs = sorted(((abs(g[1] - line), wi, g) for wi, (rule, line) in enumerate(want)
                        for g in got if g[0] == rule), key=lambda p: (p[0], p[1]))
        matched_want = set()
        for diff, wi, g in pairs:                       # nearest line first
            if diff <= tolerance and wi not in matched_want and g not in used:
                matched_want.add(wi)
                used.add(g)
                bump(g[0], "tp")
        for wi, (rule, line) in enumerate(want):
            if wi not in matched_want:
                bump(rule, "fn")
                near = [g[1] for g in got if g[0] == rule]
                mismatches.append({"file": path, "kind": "FN", "template_id": rule, "expected_line": line,
                                   "actual_lines": near})
        for g in got:
            if g not in used:
                bump(g[0], "fp")
                mismatches.append({"file": path, "kind": "FP", "template_id": g[0], "line": g[1]})
    for path in sorted(set(actual) - set(expected)):          # file without a label
        for rule, line in sorted(actual[path]):
            bump(rule, "fp")
            mismatches.append({"file": path, "kind": "FP", "template_id": rule, "line": line, "note": "unlabelled file"})

    tp = sum(r["tp"] for r in per_rule.values())
    fp = sum(r["fp"] for r in per_rule.values())
    fn = sum(r["fn"] for r in per_rule.values())
    for r in per_rule.values():
        r["precision"] = _ratio(r["tp"], r["tp"] + r["fp"])
        r["recall"] = _ratio(r["tp"], r["tp"] + r["fn"])
    summary = {"files": len(expected), "vulnerable_files": sum(1 for v in expected.values() if v),
               "safe_files": sum(1 for v in expected.values() if not v), "expected_findings": tp + fn,
               "tp": tp, "fp": fp, "fn": fn, "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn),
               "rules": len(templates), "tolerance": tolerance,
               "uncovered_rules": sorted(t.id for t in templates if per_rule[t.id]["vuln_files"] == 0),
               "rules_without_safe_sample": sorted(
                   t.id for t in templates
                   if per_rule[t.id]["vuln_files"] and not any(
                       k.split("/", 1)[0].startswith(f"s-{t.id}-") for k in expected)),
               "unknown_expected_rules": sorted({e["template_id"] for v in expected.values() for e in v}
                                                - {t.id for t in templates})}
    return {"summary": summary, "rules": per_rule, "mismatches": mismatches,
            "parse_errors": [list(e) for e in res.parse_errors]}


def _fmt(x) -> str:
    return "n/a" if x is None else f"{x:.3f}"


def to_markdown(report: dict) -> str:
    s = report["summary"]
    lines = ["# Zirh benchmark (OZ-038)", "",
             f"Files: {s['files']} ({s['vulnerable_files']} vulnerable, {s['safe_files']} safe look-alikes); "
             f"expected findings: {s['expected_findings']}; rules: {s['rules']}; line tolerance: +-{s['tolerance']}", "",
             f"**Overall: precision {_fmt(s['precision'])}, recall {_fmt(s['recall'])}** "
             f"(TP {s['tp']}, FP {s['fp']}, FN {s['fn']})", "",
             "| Rule | TP | FP | FN | Precision | Recall |", "|---|---:|---:|---:|---:|---:|"]
    for rid in sorted(report["rules"]):
        r = report["rules"][rid]
        lines.append(f"| {rid} | {r['tp']} | {r['fp']} | {r['fn']} | {_fmt(r['precision'])} | {_fmt(r['recall'])} |")
    if s["uncovered_rules"]:
        lines += ["", "Rules without a vulnerable sample: " + ", ".join(s["uncovered_rules"])]
    if s["rules_without_safe_sample"]:
        lines += ["", "Rules without a safe look-alike: " + ", ".join(s["rules_without_safe_sample"])]
    if report["mismatches"]:
        lines += ["", "## Mismatches", ""]
        for m in report["mismatches"]:
            if m["kind"] == "FN":
                lines.append(f"- FN {m['template_id']} {m['file']}:{m['expected_line']} (reported lines: {m['actual_lines']})")
            else:
                lines.append(f"- FP {m['template_id']} {m['file']}:{m['line']}" + (f" ({m['note']})" if m.get("note") else ""))
    return "\n".join(lines) + "\n"


def ensure_corpus(corpus: Path, expected: Path) -> None:
    """Generate the (git-ignored) corpus on first use."""
    if corpus.exists() and expected.exists():
        return
    import bench_build
    bench_build.register_all()
    bench_build.build(corpus, expected)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Zirh precision/recall benchmark")
    ap.add_argument("--corpus", default=str(CORPUS))
    ap.add_argument("--expected", default=str(EXPECTED))
    ap.add_argument("--tolerance", type=int, default=1)
    ap.add_argument("--json", dest="json_out", help="also write the report as JSON to this path")
    ap.add_argument("--strict", action="store_true", help="exit 1 if precision or recall < 0.95")
    args = ap.parse_args(argv)
    corpus, expected = Path(args.corpus), Path(args.expected)
    ensure_corpus(corpus, expected)
    report = run_bench(corpus, expected, args.tolerance)
    sys.stdout.write(to_markdown(report))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    s = report["summary"]
    if args.strict and ((s["precision"] or 0) < 0.95 or (s["recall"] or 0) < 0.95):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
