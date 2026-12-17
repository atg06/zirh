"""``zirh templates new`` (OZ-036): scaffold a template that already passes validation."""

from __future__ import annotations

import os
import re

from zirh.targets import FILE_TYPES
from zirh.template import _ID_RE, build_template, SEVERITIES

import yaml

_MARK = "insecure_example_setting"

# type -> (test file name, content builder taking the setting line)
_YAML = ("config.yml", "{x}: true\n")
_SAMPLES = {
    "text": ("notes.txt", "{x}=true\n"),
    "source": ("app.py", "{x} = True\n"),
    "github-workflow": (".github/workflows/ci.yml",
                        "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n      {x}: 'true'\n"
                        "    steps:\n      - run: echo hi\n"),
    "github-action": ("action.yml", "name: demo\ndescription: demo\nruns:\n  using: composite\n"
                                    "  steps:\n    - run: echo {x}\n      shell: bash\n"),
    "dependabot": (".github/dependabot.yml", "version: 2\nupdates:\n  - package-ecosystem: npm\n"
                                             "    directory: /\n    schedule:\n      interval: weekly\n    {x}: true\n"),
    "gitlab-ci": (".gitlab-ci.yml", "build:\n  script:\n    - echo {x}\n"),
    "dockerfile": ("Dockerfile", "FROM alpine:3.20\nENV {x}=true\n"),
    "docker-compose": ("docker-compose.yml", "services:\n  web:\n    image: nginx:1.27\n    environment:\n"
                                             "      {x}: 'true'\n"),
    "kubernetes": ("deploy.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\ndata:\n"
                                  "  {x}: 'true'\n"),
    "terraform": ("main.tf", "variable \"demo\" {\n  default = \"{x}\"\n}\n"),
    "helm-values": ("chart/values.yaml", "{x}: true\n"),
    "azure-pipelines": ("azure-pipelines.yml", "steps:\n  - script: echo {x}\n"),
    "circleci": (".circleci/config.yml", "version: 2.1\njobs:\n  build:\n    docker:\n      - image: cimg/base:2024.01\n"
                                         "    steps:\n      - run: echo {x}\n"),
    "bitbucket-pipelines": ("bitbucket-pipelines.yml", "pipelines:\n  default:\n    - step:\n        script:\n"
                                                       "          - echo {x}\n"),
    "jenkinsfile": ("Jenkinsfile", "pipeline {\n  agent any\n  stages {\n    stage('b') {\n      steps { sh 'echo {x}' }\n"
                                   "    }\n  }\n}\n"),
    "cloudformation": ("template.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Demo:\n"
                                        "    Type: AWS::SNS::Topic\n    Properties:\n      DisplayName: {x}\n"),
    "ansible": ("playbook.yml", "- hosts: all\n  tasks:\n    - name: demo\n      debug:\n        msg: {x}\n"),
    "kustomize": ("kustomization.yaml", "resources:\n  - deploy.yaml\ncommonLabels:\n  {x}: 'true'\n"),
    "mcp-config": (".mcp.json", '{"mcpServers": {"demo": {"command": "demo", "env": {"{x}": "true"}}}}\n'),
    "claude-plugin": (".claude-plugin/plugin.json", '{"name": "demo", "{x}": true}\n'),
    "claude-settings": (".claude/settings.json", '{"{x}": true}\n'),
    "vscode-settings": (".vscode/settings.json", '{"{x}": true}\n'),
    "agent-instructions": ("CLAUDE.md", "# Project\n\nSet {x} when building.\n"),
    "npm-package": ("package.json", '{"name": "demo", "{x}": true}\n'),
    "npmrc": (".npmrc", "{x}=true\n"),
    "pypirc": (".pypirc", "[pypi]\n{x} = true\n"),
    "python-requirements": ("requirements.txt", "# {x}\nrequests==2.32.0\n"),
    "env-file": (".env", "{x}=true\n"),
    "shell": ("run.sh", "#!/bin/sh\n{x}=true\n"),
    "yaml": _YAML,
    "json": ("data.json", '{"{x}": true}\n'),
}


def _sample(ftype: str, setting: str) -> tuple:
    name, tpl = _SAMPLES.get(ftype, _YAML)
    return name, tpl.replace("{x}", setting)


def create_template(tid: str, ftype: str, directory: str = ".", severity: str = "medium") -> str:
    if not isinstance(tid, str) or not _ID_RE.match(tid):
        raise ValueError(f"invalid template id {tid!r}: use kebab-case, 3-80 chars (a-z, 0-9, '-')")
    if ftype not in FILE_TYPES:
        raise ValueError(f"unknown file type {ftype!r}; run `zirh types` for the list")
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    path = os.path.join(directory, f"{tid}.yml")
    if os.path.lexists(path):
        raise ValueError(f"refusing to overwrite existing file: {path}")
    bad_name, bad = _sample(ftype, _MARK)
    ok_name, ok = _sample(ftype, "safe_example_setting")
    data = {
        "id": tid,
        "info": {
            "name": f"TODO: short name of the problem ({tid})",
            "severity": severity,
            "description": "TODO: what is wrong and why it matters.",
            "remediation": "TODO: how to fix it.",
            "references": ["https://example.com/replace-me"],
            "tags": [ftype],
        },
        "target": {"types": [ftype]},
        "matchers": [{"type": "regex", "regex": _MARK}],
        "tests": [
            {"file": bad_name, "expect": "match", "content": bad},
            {"file": ok_name, "expect": "no-match", "content": ok},
        ],
    }
    # self-check before touching the disk: the scaffold must validate
    from zirh.scanner import validate_template
    fails = validate_template(build_template(data, "<scaffold>"))
    if fails:
        raise ValueError("internal error: scaffold for type %r does not validate: %s" % (ftype, "; ".join(fails)))
    os.makedirs(directory, exist_ok=True)
    body = ("# Scaffolded by `zirh templates new`. Replace the TODOs, the regex and the tests,\n"
            "# then run `zirh templates validate <this file>`.\n"
            + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)   # never overwrite
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(body)
    return path
