import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Tests assert English output; do not let the OS UI language (e.g. Turkish Windows) leak in.
os.environ.setdefault("ZIRH_LANG", "en")

from zirh.template import load_templates  # noqa: E402


@pytest.fixture(scope="session")
def templates():
    return load_templates()


@pytest.fixture
def write(tmp_path):
    def _write(rel, content, mode="w"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
        return p
    return _write


@pytest.fixture
def run_cli(capsys):
    from zirh.cli import main

    def _run(*args):
        code = main([str(a) for a in args])
        out = capsys.readouterr()
        return code, out.out, out.err
    return _run
