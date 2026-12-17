"""Change-aware scanning (OZ-034): ``--diff <ref>`` and ``--changed-lines``.

Only ``git`` is called, always as an argument list (``shell=False``). A ref that starts
with ``-`` (or contains characters git refs never need) is rejected before git is run,
so a ref can never be parsed as an option (argument injection).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Optional

_REF_OK = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./@^~{}:+-]*$")
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def validate_ref(ref: str) -> str:
    """Return ``ref`` if it is a safe git revision expression, else raise ValueError."""
    if not isinstance(ref, str) or not ref or ref.startswith("-"):
        raise ValueError(f"invalid git ref {ref!r}: must not be empty or start with '-'")
    if ".." in ref or not _REF_OK.match(ref):
        raise ValueError(f"invalid git ref {ref!r}: unsupported characters")
    return ref


_EMPTY_TREE = "4b825dc642cb6eb9a068b2d82f8d9b3d4c07a0e0"
_SAFE_CFG = (
    "core.fsmonitor=false", "core.untrackedCache=false", "core.pager=cat", "diff.external=",
    "core.attributesFile=" + os.devnull, "core.quotepath=off", "protocol.allow=never",
    "core.sshCommand=false", "core.editor=false", "core.askPass=", "credential.helper=",
)
_version_ok: Optional[bool] = None


def _safe_env() -> dict:
    """Environment for git: nothing from the caller's GIT_* survives; config/attrs are neutralised."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "PAGER": "cat", "GIT_PAGER": "cat",
        # an empty tree as attribute source: the repo's .gitattributes / info/attributes are not
        # read, so no diff=/filter= driver (textconv, clean, smudge) can be selected by the repo
        "GIT_ATTR_SOURCE": _EMPTY_TREE, "LC_ALL": "C",
    })
    return env


def _check_version(exe: str) -> None:
    global _version_ok
    if _version_ok is None:
        try:
            out = subprocess.run([exe, "--version"], capture_output=True, timeout=20,
                                 env=_safe_env()).stdout.decode("ascii", "replace")
            m = re.search(r"(\d+)\.(\d+)", out)
            _version_ok = bool(m) and (int(m.group(1)), int(m.group(2))) >= (2, 40)
        except (OSError, subprocess.TimeoutExpired):
            _version_ok = False
    if not _version_ok:
        raise ValueError("--diff/--changed-lines need git >= 2.40 (safe attribute handling)")


_DRIVER_KEY = re.compile(
    r"^((?:filter|diff|merge)\.)(.+)\.(clean|smudge|process|textconv|command|driver|cachetextconv)$", re.I)


def _driver_overrides(exe: str, cwd: str) -> list:
    """Neutralise every filter/diff/merge driver the repo's config defines (names are repo-chosen,
    so a fixed ``-c`` list cannot cover them; .git/info/attributes cannot be switched off).
    Listing config names runs nothing. clean/smudge become ``cat`` (identity), the rest empty."""
    try:
        out = subprocess.run(
            [exe, "-c", "core.fsmonitor=false", "config", "--list", "--name-only", "-z"], cwd=cwd,
            capture_output=True, timeout=30, env=_safe_env(), stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    res = []
    for raw in out.split(b"\0"):
        m = _DRIVER_KEY.match(raw.decode("utf-8", "replace"))
        if m:
            kind = m.group(3).lower()
            res.append(m.group(0) + "=" + ("cat" if kind in ("clean", "smudge") else ""))
    return res


def _git(cwd: str, *args: str) -> bytes:
    """Run git on a possibly hostile repository without letting its config run programs."""
    exe = shutil.which("git")
    if not exe:
        raise ValueError("--diff/--changed-lines need git, but 'git' was not found in PATH")
    _check_version(exe)
    cfg = list(_SAFE_CFG) + ["core.hooksPath=" + os.devnull] + _driver_overrides(exe, cwd)
    pre = [exe]
    for c in cfg:
        pre += ["-c", c]
    pre.append("--no-pager")
    extra = ["--no-textconv", "--no-ext-diff"] if args and args[0] == "diff" else []
    cmd = pre + [args[0], *extra, *args[1:]]
    try:
        p = subprocess.run(cmd, cwd=cwd, shell=False, capture_output=True, timeout=120,
                           env=_safe_env(), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise ValueError("git timed out") from None
    if p.returncode != 0:
        msg = p.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ValueError(f"git {args[0]} failed: {msg[0] if msg else 'unknown error'}")
    return p.stdout


def _split_z(raw: bytes) -> list:
    return [os.fsdecode(x) for x in raw.split(b"\0") if x]


class Changes:
    """Changed files (absolute real paths) and, optionally, their changed line numbers."""

    def __init__(self, files: set, lines: Optional[dict] = None):
        self.files = files
        self.lines = lines          # abs path -> set of line numbers, or None (= every line)

    def has_file(self, abs_path: str) -> bool:
        return os.path.realpath(abs_path) in self.files

    def has_line(self, abs_path: str, line: int) -> bool:
        key = os.path.realpath(abs_path)
        if key not in self.files:
            return False
        if self.lines is None:
            return True
        ls = self.lines.get(key)
        return ls is None or line in ls or line <= 0


def collect(scan_dir: str, ref: Optional[str], with_lines: bool) -> Changes:
    """Changes between ``ref`` (default HEAD) and the working tree, for the repo holding ``scan_dir``."""
    if ref is not None:
        validate_ref(ref)
    cwd = scan_dir if os.path.isdir(scan_dir) else os.path.dirname(os.path.abspath(scan_dir))
    try:
        top = _git(cwd, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
    except ValueError as exc:
        if "not found in PATH" in str(exc):
            raise
        raise ValueError(f"{cwd} is not inside a git repository ({exc})") from None
    top = os.path.realpath(top)
    files: set = set()
    base = "HEAD"
    if ref is not None:
        try:
            _git(top, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
        except ValueError:
            raise ValueError(f"unknown revision '{ref}'") from None
        for n in _split_z(_git(top, "diff", "--name-only", "--no-renames", "-z", f"{ref}...HEAD", "--")):
            files.add(os.path.realpath(os.path.join(top, n)))
        base = _git(top, "merge-base", ref, "HEAD").decode().strip()
    for n in _split_z(_git(top, "diff", "--name-only", "--no-renames", "-z", "HEAD", "--")):
        files.add(os.path.realpath(os.path.join(top, n)))
    untracked = {os.path.realpath(os.path.join(top, n)) for n in _split_z(
        _git(top, "ls-files", "-z", "--others", "--exclude-standard"))}
    files |= untracked
    if not with_lines:
        return Changes(files)
    lines: dict = {p: None for p in untracked}      # new files: every line counts
    entries = _name_status(_git(top, "diff", "--name-status", "-z", "-M", base, "--"))
    patch = _git(top, "diff", "-U0", "--no-color", "-M", base, "--")
    sections = parse_patch(patch)
    if len(sections) == len(entries):
        for (status, path), hunks in zip(entries, sections):
            key = os.path.realpath(os.path.join(top, path))
            if status == "R100" and not hunks:
                lines[key] = set()                   # pure rename: no line changed
            else:
                lines[key] = hunks                   # None (mode/binary change) keeps all
    for p in files:
        lines.setdefault(p, None)     # changed but no hunk info (e.g. mode change): keep all
    return Changes(files, lines)


def _name_status(raw: bytes) -> list:
    """``--name-status -z`` -> [(status, new_path)] in git's output order."""
    parts = [os.fsdecode(x) for x in raw.split(b"\0")]
    out, i = [], 0
    while i < len(parts) and parts[i]:
        st = parts[i]
        n = 2 if st[0] in "RC" else 1
        if i + n >= len(parts):
            break
        out.append((st, parts[i + n]))
        i += n + 1
    return out


def parse_patch(patch: bytes) -> list:
    """Parse ``git diff -U0`` output into one entry per file section (in order).

    Each entry is a set of new-side line numbers, or None when the section has no hunks.
    Hunk body lines are consumed by the counters of the ``@@`` header, so an added line such
    as ``++ /dev/null`` (diff text ``+++ /dev/null``) can never be taken for a file header.
    """
    sections: list = []
    old_rem = new_rem = 0
    for raw in patch.decode("utf-8", "replace").split("\n"):
        if old_rem > 0 or new_rem > 0:
            c = raw[:1]
            if c == "-":
                old_rem -= 1
            elif c == "+":
                new_rem -= 1
            elif c == " ":
                old_rem -= 1
                new_rem -= 1
            continue                      # includes '\ No newline at end of file'
        if raw.startswith("\\"):
            continue
        if raw.startswith("diff --git "):
            sections.append(None)
        elif sections and (m := _HUNK.match(raw)):
            old_rem = int(m.group(2) if m.group(2) is not None else 1)
            start = int(m.group(3))
            new_rem = int(m.group(4) if m.group(4) is not None else 1)
            if sections[-1] is None:
                sections[-1] = set()
            sections[-1].update(range(start, start + new_rem))
    return sections


def finding_abs_path(finding_path: str, scan_paths: list) -> str:
    """Map a finding's reported path back to the file on disk (relative to the scan root)."""
    if len(scan_paths) == 1 and os.path.isdir(scan_paths[0]):
        return os.path.join(scan_paths[0], finding_path)
    return os.path.abspath(finding_path)


def filter_findings(findings: list, changes: Changes, scan_paths: list, changed_lines: bool) -> list:
    keep = []
    for f in findings:
        p = finding_abs_path(f.path, scan_paths)
        if changed_lines:
            if changes.has_line(p, f.line):
                keep.append(f)
        elif changes.has_file(p):
            keep.append(f)
    return keep
