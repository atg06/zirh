"""OZ-039: sürüm mühendisliği. Sürüm tutarlılığı, release.yml/Dockerfile yapısı ve self-scan."""
import pathlib
import re
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
PYPROJECT = ROOT / "pyproject.toml"
CHANGELOG = ROOT / "CHANGELOG.md"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"
DOCKERFILE = ROOT / "Dockerfile"


def _release_yaml():
    return yaml.safe_load(RELEASE.read_text(encoding="utf-8"))


def test_version_matches_pyproject_init_and_changelog():
    """OZ-039: pyproject sürümü (dynamic attr) == zirh.__version__ == CHANGELOG en üst sürüm."""
    import zirh

    pyproject = PYPROJECT.read_text(encoding="utf-8")
    assert re.search(r'dynamic\s*=\s*\["version"\]', pyproject)
    assert 'version = { attr = "zirh.__version__" }' in pyproject

    changelog_versions = re.findall(r"^## (\d+\.\d+\.\d+)\b", CHANGELOG.read_text(encoding="utf-8"), re.M)
    assert changelog_versions, "CHANGELOG.md sürüm başlığı içermiyor"
    assert zirh.__version__ == changelog_versions[0]


def test_release_workflow_and_dockerfile_are_valid():
    """OZ-039: release.yml ve Dockerfile mevcut, YAML geçerli, tag tetikleyicisi ve izinler doğru."""
    wf = _release_yaml()
    assert isinstance(wf, dict)
    # PyYAML 'on' anahtarını True olarak okur.
    triggers = wf.get("on", wf.get(True))
    assert triggers["push"]["tags"] == ["v*"]
    assert wf["permissions"] == {"contents": "read"}

    jobs = wf["jobs"]
    assert jobs["publish-pypi"]["permissions"]["id-token"] == "write"
    assert jobs["publish-pypi"]["environment"]["name"] == "pypi"
    for name, job in jobs.items():
        if name != "publish-pypi":
            assert "id-token" not in job.get("permissions", {}), name

    text = RELEASE.read_text(encoding="utf-8")
    assert "persist-credentials: false" in text
    assert "python-version: \"3.12\"" in text

    assert DOCKERFILE.exists()
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    assert re.search(r"^FROM python:3\.12-", dockerfile, re.M)
    assert re.search(r"^USER\s+\S+", dockerfile, re.M)
    assert re.search(r'^ENTRYPOINT \["zirh"\]', dockerfile, re.M)
    assert re.search(r"^WORKDIR /src$", dockerfile, re.M)


def test_self_scan_has_no_medium_or_higher_findings():
    """OZ-039: zirh scan . kendi reposunda medium+ bulgu üretmez (.zirh.yml uygulanır)."""
    proc = subprocess.run(
        [sys.executable, "-m", "zirh", "scan", str(ROOT), "--fail-on", "medium", "-q", "--no-color"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert proc.returncode == 0, proc.stdout[-4000:] + proc.stderr[-2000:]
