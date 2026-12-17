"""OZ-000: Özellik kaydı (ofis/OZELLIKLER.md) ile testler arasındaki izlenebilirlik kontrolü."""
import ast
import pathlib
import re

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
REGISTRY = ROOT / "ofis" / "OZELLIKLER.md"
# Kayıtta olmasa da zorunlu olan kimlikler (güvenilmeyen repo modu ve ReDoS dayanıklılığı).
FIXED_IDS = ["OZ-026", "OZ-027", "OZ-028"]


def _registry_ids():
    text = REGISTRY.read_text(encoding="utf-8")
    ids = set(re.findall(r"^## (OZ-\d{3})\b", text, flags=re.MULTILINE))
    return ids | set(FIXED_IDS)


def _docstring_ids():
    found = set()
    for path in TESTS.glob("test_*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
                doc = ast.get_docstring(node)
                if doc:
                    found.update(re.findall(r"OZ-\d{3}", doc))
                    # "OZ-017..OZ-025" gibi aralıkları da aç
                    for lo, hi in re.findall(r"OZ-(\d{3})\.\.(?:OZ-)?(\d{3})", doc):
                        found.update(f"OZ-{n:03d}" for n in range(int(lo), int(hi) + 1))
    return found


@pytest.mark.skipif(not REGISTRY.is_file(),
                    reason="ofis/ (internal feature registry) is not part of the published repo")
def test_every_registry_id_is_referenced_in_a_test_docstring():
    """OZ-000: ofis/OZELLIKLER.md'deki her kimlik en az bir test docstring'inde geçer."""
    missing = sorted(_registry_ids() - _docstring_ids())
    assert not missing, f"docstring'de hiç geçmeyen kimlikler: {missing}"


def test_ci_and_action_yaml_are_valid_and_trust_repo_exists():
    """OZ-016: action.yml ve ci.yml geçerli YAML; action.yml trust-repo girdisini içerir."""
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    assert isinstance(action, dict) and isinstance(ci, dict)
    assert "trust-repo" in action["inputs"]
