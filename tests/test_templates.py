from pathlib import Path

import pytest

from zirh.scanner import validate_template
from zirh.template import BUILTIN_DIR, TemplateError, build_template, load_templates


def test_builtin_template_count(templates):
    """OZ-004: yerleşik şablon sayısı."""
    assert len(templates) >= 100


def test_ids_unique_and_match_filenames(templates):
    """OZ-004: şablon kimlikleri benzersiz ve dosya adıyla eşleşir."""
    ids = [t.id for t in templates]
    assert len(ids) == len(set(ids))
    for t in templates:
        assert Path(t.source).stem == t.id, t.source


def test_metadata_quality(templates):
    """OZ-004: şablon meta verisi (referans, çözüm) yeterli."""
    for t in templates:
        assert t.references, t.id
        assert t.tags, t.id
        assert len(t.description) > 40, t.id
        assert len(t.remediation) > 20, t.id


@pytest.mark.parametrize("tpl", load_templates(), ids=lambda t: t.id)
def test_inline_tests(tpl):
    """OZ-004, OZ-017..OZ-025: her yerleşik şablonun satır içi testleri geçer."""
    assert validate_template(tpl) == []


def test_templates_are_validated():
    """OZ-004: şablon doğrulaması hatalı şablonu reddeder."""
    base = {"id": "x-test", "info": {"name": "n", "severity": "high", "description": "d",
                                       "remediation": "r"},
            "matchers": [{"type": "regex", "regex": "a"}]}
    build_template(base)
    for bad in (
        {**base, "id": "Bad Id"},
        {**base, "info": {**base["info"], "severity": "urgent"}},
        {**base, "matchers": [{"type": "regex", "regex": "("}]},
        {**base, "matchers": [{"type": "exec", "cmd": "rm -rf /"}]},
        {**base, "matchers": [{"type": "regex", "regex": "a", "code": "x"}]},
        {**base, "target": {"types": ["nope"]}},
        {**base, "extra": 1},
    ):
        with pytest.raises(TemplateError):
            build_template(bad)


def test_cli_validate_builtin(run_cli):
    """OZ-004: templates validate CLI komutu yerleşik şablonları doğrular."""
    code, out, _ = run_cli("templates", "validate")
    assert code == 0
    assert "0 failed" in out


def test_template_validate_reports_failures(tmp_path, run_cli):
    """OZ-004: başarısız şablon testi raporlanır."""
    (tmp_path / "t.yml").write_text(
        "id: always-wrong\ninfo: {name: n, severity: low, description: d, remediation: r}\n"
        "matchers: [{type: regex, regex: 'zzz'}]\n"
        "tests:\n  - {file: a.txt, expect: match, content: 'abc'}\n"
        "  - {file: a.txt, expect: no-match, content: 'abc'}\n")
    code, out, _ = run_cli("templates", "validate", tmp_path)
    assert code == 1 and "expected a match" in out
