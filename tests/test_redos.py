"""OZ-028: ReDoS regression tests for every built-in template regex.

Every regex a built-in template can run (regex matchers, structure value-regex /
key-regex and every exclude-regex, also inside group matchers) is executed against
hostile 100 KB inputs and must finish in well under a second. End-to-end, the 50 KB
files from the independent security audit must scan in under 2 s each.
"""
import base64
import os
import random
import re
import signal
import time

import pytest

from zirh.engine import applies, run_template
from zirh.targets import make_target
from zirh.template import load_templates

SIZE = 100_000
LIMIT = 0.25          # seconds per pattern per payload (minimum of 3 runs)
HARD_CAP = 3          # seconds: abort a single run so a regression cannot hang the suite

# Rule package ids (OZ-0xx) per template area, used in the test names / docstrings.
PACKS = {
    "github-actions": "OZ-017 GitHub Actions", "docker": "OZ-019 Dockerfile",
    "terraform": "OZ-022 Terraform", "ai-agents": "OZ-023 AI/MCP", "secrets": "OZ-025 Sirlar",
    "compose": "OZ-019 Dockerfile/Compose", "kubernetes": "OZ-020 Kubernetes",
    "gitlab-ci": "OZ-018 GitLab CI", "supply-chain": "OZ-021 Supply chain",
    "azure-pipelines": "OZ-030 Azure Pipelines", "circleci": "OZ-030 CircleCI",
    "bitbucket": "OZ-030 Bitbucket", "jenkins": "OZ-030 Jenkins",
    "cloudformation": "OZ-031 CloudFormation", "ansible": "OZ-031 Ansible",
    "kustomize": "OZ-031 Kustomize",
}


def _rep(unit: str) -> str:
    return (unit * (SIZE // len(unit) + 1))[:SIZE]


def _payloads() -> dict:
    rnd = random.Random(1234)
    b64 = base64.b64encode(bytes(rnd.getrandbits(8) for _ in range(SIZE)))[:SIZE].decode()
    p = {
        "blank-lines": "\n" * SIZE,
        "spaces": " " * SIZE,
        "space-newline": _rep(" \n"),
        "tab-newline": _rep("\t\n"),
        "a": "a" * SIZE,
        "random-base64": b64,
        "word-dash-dot": _rep("a.-"),
        "colon-a": _rep("a:"),
    }
    for kw in ("secret", "${{", "iwr ", "python -c ", "curl ", "wget x ", "FROM ", "ingress {",
               "powershell ", "base64 -d ", "RUN install ", "ADD --x ", "chmod ", "aws",
               "<IMPORTANT>", "read ", "key=", "token: ", "sudo ", "ENV A", "\\\\"):
        p["rep:" + kw] = _rep(kw)
    # line-oriented repeats: every line start is a fresh anchor for the (?m)^ patterns
    for unit in ("FROM x\n", "RUN install\n", "ADD --x\n", "ingress {\n", "statement {\n", "ENV A=1\n",
                 "secret=\n", "git checkout\n", "curl \\\n", "curl x |\n", "gh pr checkout\n",
                 'resource "aws_security_group_rule" "a" {\n', "{\n", "FROM x USER\n", "acl = \n",
                 "abcdefghijklmnopqrstuvwxyzabcdefghijklmn-\n", "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeF1 \n"):
        p["lines:" + unit.strip()] = _rep(unit)
    for ch in ('"', "{", "=", "-", "$", "/", "|", ";", "\\"):
        p["char:" + ch] = ch * SIZE
    p["postgres-url"] = "postgres://" + _rep("a:")
    return p


PAYLOADS = _payloads()


def _walk(m):
    yield m
    for s in m.matchers:
        yield from _walk(s)


def _patterns(tpl):
    seen = set()
    for top in tpl.matchers:
        for m in _walk(top):
            for kind, pats in (("regex", m.patterns), ("key-regex", m.key_patterns),
                               ("value-regex", m.value_patterns), ("exclude-regex", m.exclude)):
                for p in pats:
                    if (kind, p.pattern, p.flags) not in seen:
                        seen.add((kind, p.pattern, p.flags))
                        yield kind, p


class _Timeout(Exception):
    pass


def _alarm(*_):
    raise _Timeout()


def _timed(fn) -> float:
    """Minimum wall time of 3 runs; a run over HARD_CAP seconds counts as HARD_CAP."""
    best = float("inf")
    use_alarm = hasattr(signal, "SIGALRM")
    if use_alarm:
        old = signal.signal(signal.SIGALRM, _alarm)
    try:
        for _ in range(3):
            if use_alarm:
                signal.alarm(HARD_CAP)
            t0 = time.perf_counter()
            try:
                fn()
                dt = time.perf_counter() - t0
            except _Timeout:
                dt = float(HARD_CAP)
            finally:
                if use_alarm:
                    signal.alarm(0)
            best = min(best, dt)
            if best < LIMIT / 4:
                break
        return best
    finally:
        if use_alarm:
            signal.signal(signal.SIGALRM, old)


def _area(tpl) -> str:
    return os.path.basename(os.path.dirname(tpl.source))


TEMPLATES = load_templates()


@pytest.mark.parametrize("tpl", TEMPLATES, ids=lambda t: t.id)
def test_template_regexes_linear_on_hostile_input(tpl):
    """OZ-028 (see PACKS: OZ-017 GitHub Actions, OZ-019 Dockerfile, OZ-022 Terraform,
    OZ-023 AI/MCP, OZ-025 Sirlar ...): no pattern of this template may take 0.25 s on 100 KB."""
    slow = []
    for kind, pat in _patterns(tpl):
        for name, text in PAYLOADS.items():
            dt = _timed(lambda: sum(1 for _ in pat.finditer(text)))
            if dt >= LIMIT:
                slow.append(f"{kind} {pat.pattern[:70]!r} on {name}: {dt:.2f}s")
    assert not slow, f"[{PACKS.get(_area(tpl), _area(tpl))}] " + "; ".join(slow)


# ---- ReDoS round 2 (SEC2 #3): 200 KB keyword floods, single-line and multi-line ----
# Every template keyword (the words its own regexes are built from, plus a fixed list of the
# keywords the audit used) repeated thousands of times, so every anchor/keyword candidate
# starts a fresh match attempt: this is what made `EXPOSE\s+(.*\s)?22` and
# `(echo|printf)\b[^\n|]*${{ secrets.` quadratic (11 s on 40 KB, 31 s on 200 KB).
BIG = 200_000
FIXED_KW = ("EXPOSE", "echo ${{ secrets.X }}", "printf ${{ secrets.X }}", "FROM", "RUN", "ENV", "ARG",
            "curl", "wget", "chmod", "ingress", "uses: Action", "image:", "password", "token",
            "export SECRET", "--api-key")


def _flood(word: str) -> dict:
    out = {}
    out[f"{word!r}x1line"] = _rep(word + " ")[:BIG]
    out[f"{word!r}+spaces"] = (word + " " * BIG)[:BIG]
    out[f"{word!r}x-lines"] = _rep(word + " \n")[:BIG]
    out[f"{word!r}+newlines"] = (word + "\n" * BIG)[:BIG]
    out[f"{word!r}x-wide"] = _rep(word + " " * 40 + "a\n")[:BIG]
    return out


_FIXED_FLOODS = {}
for _kw in FIXED_KW:
    _FIXED_FLOODS.update(_flood(_kw))


def _own_words(tpl) -> list:
    words = set()
    for _kind, pat in _patterns(tpl):
        words.update(w for w in re.findall(r"[A-Za-z_]{3,}", re.sub(r"\\.|\(\?[:=!<P]\w*", " ", pat.pattern))
                     if not w.islower() or len(w) > 3)
    return sorted(words)[:8]


@pytest.mark.parametrize("tpl", TEMPLATES, ids=lambda t: t.id)
def test_template_regexes_linear_on_keyword_floods(tpl):
    """SEC2 #3: no pattern takes 0.25 s on a 200 KB flood of any fixed or own keyword."""
    floods = dict(_FIXED_FLOODS)
    for w in _own_words(tpl):
        floods.update(_flood(w))
    slow = []
    for kind, pat in _patterns(tpl):
        for name, text in floods.items():
            dt = _timed(lambda: sum(1 for _ in pat.finditer(text)))
            if dt >= LIMIT:
                slow.append(f"{kind} {pat.pattern[:70]!r} on {name}: {dt:.2f}s")
    assert not slow, "; ".join(slow)


def _audit_e2e(path: str, content: str) -> float:
    target = make_target(path, content)
    best = float("inf")
    for _ in range(3):
        t0 = time.perf_counter()
        for tpl in TEMPLATES:
            if applies(tpl, target):
                run_template(tpl, target)
        best = min(best, time.perf_counter() - t0)
        if best < 0.5:
            break
    return best


AUDIT2 = {
    # SEC2 #3: 40 KB Dockerfile used to take 11 s (dockerfile-ssh-exposed)
    "Dockerfile:expose-spaces": ("Dockerfile", "FROM x\nEXPOSE" + " " * 40_000 + "\n"),
    "Dockerfile:expose-lines": ("Dockerfile", "FROM x\n" + "EXPOSE 80 \n" * 4_000),
    "Dockerfile:expose-wide": ("Dockerfile", "FROM x\nEXPOSE " + "80 " * 14_000 + "\n"),
    # SEC2 #3: 200 KB workflow used to take 31 s (gha-secret-echo)
    ".github/workflows/ci.yml:echo": (".github/workflows/ci.yml",
        "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: " + "echo " * 40_000 + "\n"),
    ".github/workflows/ci.yml:echo-secrets": (".github/workflows/ci.yml",
        "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: "
        + "echo ${{ secrets.X }} " * 9_000 + "|\n"),
    ".github/workflows/ci.yml:printf-open": (".github/workflows/ci.yml",
        "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: printf "
        + "${{ secrets.A " * 14_000 + "\n"),
}


@pytest.mark.parametrize("name", sorted(AUDIT2))
def test_audit2_cases_end_to_end_under_1s(name):
    """SEC2 #3: the auditor's 40 KB / 200 KB inputs scan in well under a second."""
    path, content = AUDIT2[name]
    use_alarm = hasattr(signal, "SIGALRM")
    if use_alarm:
        old = signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(30)
    try:
        best = _audit_e2e(path, content)
    finally:
        if use_alarm:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
    assert best < 1.0, f"{name}: {best:.2f}s"


# ---- end-to-end: the 50 KB files from the security audit (OZ-028, OZ-017/019/022/023/025) ----

N = 50_000
E2E = {
    "Dockerfile": "\n" * N,                                                  # OZ-019
    "main.tf": "\n" * N,                                                     # OZ-022
    ".env": "\n" * N,                                                        # OZ-025
    "policy.json": "\n" * N + "{}",                                          # OZ-022
    "README.txt": "secret" * 8000,                                           # OZ-025
    ".github/workflows/ci.yml": 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: "'
                                + "${{" * 16000 + '"\n',                      # OZ-017
    "CLAUDE.md": "iwr " * 12500,                                             # OZ-023
    ".mcp.json": '{"mcpServers":{"s":{"command":"' + "python -c " * 5000 + '"}}}',   # OZ-023
    ".claude/settings.json": '{"hooks":{"x":[{"command":"' + "iwr " * 12000 + '"}]}}',  # OZ-023
    "Dockerfile.curl": "RUN " + "curl " * 10000,                             # OZ-019
    "ci.sh": "curl " * 10000,
    "k.yaml": "apiVersion: v1\nkind: Pod\n" + "image: " + "a:" * 20000 + "\n",   # OZ-020
}


@pytest.mark.parametrize("fname", sorted(E2E))
def test_end_to_end_hostile_file_under_2s(fname):
    """OZ-028: every built-in template over one 50 KB hostile file (OZ-017 GitHub Actions,
    OZ-019 Dockerfile, OZ-022 Terraform, OZ-023 AI/MCP, OZ-025 Sirlar) totals under 2 s."""
    path = "Dockerfile" if fname == "Dockerfile.curl" else fname
    target = make_target(path, E2E[fname])
    use_alarm = hasattr(signal, "SIGALRM")
    if use_alarm:
        old = signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(30)
    try:
        best = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            for tpl in TEMPLATES:
                if applies(tpl, target):
                    run_template(tpl, target)
            best = min(best, time.perf_counter() - t0)
            if best < 1.0:
                break
    finally:
        if use_alarm:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
    assert best < 2.0, f"{fname}: {best:.2f}s"


SCRUB_HOSTILE = {
    "secret-words": "secret" * 20000,
    "token-dots": "token." * 20000,
    "api-key-sp": "api_key" + " " * 100000,
    "password-eq": "password" + "=" * 50000,
    "url-creds": "://" + "a" * 100000,
    "quote-open": "secret=\"" + "x" * 100000,
}


@pytest.mark.parametrize("name", sorted(SCRUB_HOSTILE))
def test_scrub_linear_on_hostile_input(name):
    """OZ-028 / VERIFY YENI-1: engine.scrub() (generic key=value patterns) is not quadratic
    on long lines made of repeated credential-like words."""
    from zirh.engine import scrub
    best = float("inf")
    for _ in range(3):
        t0 = time.perf_counter()
        scrub(SCRUB_HOSTILE[name])
        best = min(best, time.perf_counter() - t0)
    assert best < 1.0, f"{name}: {best:.2f}s"


def test_gitlab_ci_secret_word_line_under_1s():
    """OZ-028 / VERIFY YENI-1: the 48 KB `secret`x8000 gitlab-ci image line scans fast and
    the shown snippet stays capped."""
    from zirh.engine import scan_target
    content = "test:\n  image: " + "secret" * 8000 + "\n  script: [x]\n"
    target = make_target(".gitlab-ci.yml", content)
    t0 = time.perf_counter()
    out = scan_target(target, [t for t in TEMPLATES if t.id == "gitlab-ci-image-latest"])
    assert time.perf_counter() - t0 < 1.0
    assert out and all(len(f.snippet) <= 240 for f in out)
