"""OZ-038: isabet kıyaslaması — etiketli sahte-veri korpusunda precision / recall kapıları.

Korpus `scripts/bench_build.py` ile her testte geçici dizine yeniden üretilir (repoda ham sahte
sır tutulmaz; bench/corpus git'te yoktur). Etiketler bench/expected.json içindedir ve üreticiyle
senkron olmalıdır. Kapsama (her kuralın zafiyetli + güvenli-benzer örneği) şimdilik uyarıdır;
ZIRH_BENCH_STRICT=1 ile zorunlu olur.
"""
import json
import os
import sys
import warnings
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import bench  # noqa: E402
import bench_build  # noqa: E402

EXPECTED = ROOT / "bench" / "expected.json"
MIN_FILES = 150
MIN_PRECISION = 0.95
MIN_RECALL = 0.95
MIN_RULE_PRECISION = 0.8
STRICT = os.environ.get("ZIRH_BENCH_STRICT") == "1"


def check_coverage(uncovered: list, no_safe: list, strict: bool = STRICT) -> None:
    """Warn (default) or fail (strict) for rules lacking a vulnerable / safe look-alike sample."""
    msgs = []
    if uncovered:
        msgs.append("rules without a vulnerable bench sample: " + ", ".join(sorted(uncovered)))
    if no_safe:
        msgs.append("rules without a safe look-alike bench sample: " + ", ".join(sorted(no_safe)))
    if not msgs:
        return
    text = "; ".join(msgs)
    if strict:
        pytest.fail("ZIRH_BENCH_STRICT=1: " + text)
    warnings.warn("OZ-038 coverage gap (set ZIRH_BENCH_STRICT=1 to enforce): " + text, stacklevel=2)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("bench") / "corpus"
    bench_build.register_all()
    expected = bench_build.build(out)
    return out, expected


@pytest.fixture(scope="module")
def report(built, templates):
    out, expected = built
    return bench.run_bench(out, expected, templates=templates)


def test_labels_in_sync_with_generator(built):
    """OZ-038: bench/expected.json, bench_build.py çıktısıyla birebir aynı."""
    _, expected = built
    assert json.loads(EXPECTED.read_text(encoding="utf-8")) == expected


def test_corpus_size_and_shape(built):
    """OZ-038: en az 150 dosya; zafiyetli ve güvenli-benzer dosyalar var; her etiketli dosya yazılmış."""
    out, expected = built
    assert len(expected) >= MIN_FILES
    assert sum(1 for v in expected.values() if v) >= 50
    assert sum(1 for v in expected.values() if not v) >= 50
    for rel in expected:
        assert (out / rel).is_file(), rel


def test_no_raw_secret_literals_in_sources():
    """OZ-038: üretici ve etiketler ham token içermez (push protection)."""
    import re
    shapes = re.compile(r"gh[pousr]_[A-Za-z0-9]{36}|AKIA[A-Z2-7]{16}|sk-ant-api|xox[bap]-\d{6}|sk_live_[A-Za-z0-9]{12}"
                        r"|sk_test_[A-Za-z0-9]{12}|AIza[0-9A-Za-z_-]{35}|github_pat_[A-Za-z0-9_]{22}")
    for p in (ROOT / "scripts" / "bench_build.py", EXPECTED):
        for lineno, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            assert not shapes.search(line), f"{p.name}:{lineno}"


def test_expected_template_ids_exist(report):
    """OZ-038: expected.json içindeki her template_id gerçekten yüklü bir şablon."""
    assert report["summary"]["unknown_expected_rules"] == []


def test_overall_precision(report):
    """OZ-038: genel precision >= 0.95."""
    s = report["summary"]
    assert s["precision"] >= MIN_PRECISION, (s["precision"], [m for m in report["mismatches"] if m["kind"] == "FP"])


def test_overall_recall(report):
    """OZ-038: genel recall >= 0.95."""
    s = report["summary"]
    assert s["recall"] >= MIN_RECALL, (s["recall"], [m for m in report["mismatches"] if m["kind"] == "FN"])


def test_no_rule_below_minimum_precision(report):
    """OZ-038: hiçbir kuralın precision değeri 0.8'in altında değil."""
    low = {k: round(v["precision"], 2) for k, v in report["rules"].items()
           if v["precision"] is not None and v["precision"] < MIN_RULE_PRECISION}
    assert not low, low


def test_coverage_report(report):
    """OZ-038: bench'te zafiyetli / güvenli-benzer örneği olmayan kurallar (şimdilik uyarı; STRICT=1 zorunlu)."""
    s = report["summary"]
    check_coverage(s["uncovered_rules"], s["rules_without_safe_sample"])


def test_coverage_strict_mode_fails_on_gaps():
    """OZ-038: strict parametresi boşlukta testi düşürür, boşluk yokken geçer; varsayılan sadece uyarır."""
    check_coverage([], [], strict=True)
    with pytest.warns(UserWarning, match="coverage gap"):
        check_coverage(["some-rule"], [], strict=False)
    with pytest.raises(pytest.fail.Exception):
        check_coverage(["some-rule"], ["other-rule"], strict=True)


def test_own_scan_excludes_bench():
    """OZ-038: repo kökündeki .zirh.yml bench/ dizinini hariç tutar."""
    cfg = yaml.safe_load((ROOT / ".zirh.yml").read_text(encoding="utf-8"))
    assert any(str(e).strip().rstrip("/") == "bench" for e in cfg["exclude"])


def test_bench_path_is_not_demoted(built, templates):
    """OZ-038: test_paths="keep" ile bench/ altındaki bulgular 'low'a indirilmez (context boş)."""
    out, expected = built
    case = next(k for k, v in expected.items() if k.startswith("v-secret-github-token-01") and v)
    from zirh.scanner import scan_paths
    res = scan_paths([str(out / case.split("/")[0])], templates, test_paths="keep")
    gh = [f for f in res.findings if f.template_id == "secret-github-token"]
    assert gh and all(f.severity == "critical" for f in gh)
