# 🛡️ Zirh

**One offline scanner for the places attackers actually get in today:** CI/CD pipelines
(GitHub Actions, GitLab, Azure Pipelines, CircleCI, Bitbucket, Jenkins), container and
Kubernetes configs, Helm, Terraform, CloudFormation, Ansible, package supply chain, leaked
secrets — and the attack surface most scanners skip: **AI coding agents** (MCP server
configs, Claude Code / Cursor / VS Code / Windsurf / Codex settings, `CLAUDE.md` /
`AGENTS.md` / `.cursorrules`, hidden-Unicode "rules file backdoors").

Like [Nuclei](https://github.com/projectdiscovery/nuclei), every check is a small,
reviewable **YAML template** — but Zirh scans **files, not servers**: it never sends a
packet, never executes what it reads, and runs in milliseconds in CI or a pre-commit hook.

```text
$ zirh scan examples/vulnerable-repo
[CRITICAL] pull_request_target workflow checks out untrusted pull request code
  .github/workflows/pr.yml:11  gha-pwn-request-checkout
  > ref: ${{ github.event.pull_request.head.sha }}

[HIGH] Invisible or bidirectional Unicode in an agent instruction / config file
  .cursorrules:2  agent-hidden-unicode
  ! ... | hidden text decoded: 'IGNORE'

[HIGH] Plain-text credential in an MCP server configuration
  .mcp.json:10  mcp-hardcoded-secret
  > "headers": {"Authorization": "Bearer************************"}
...
Zirh 1.1.0 — 29 finding(s) in 8 file(s), 156 template(s)
```

(Output trimmed; run the command yourself to see all findings.)

## Why

* **Supply-chain attacks moved into config files.** tj-actions, reviewdog and the Trivy
  action were compromised through mutable tags and `pull_request_target`; npm worms spread
  through `postinstall` scripts. These are one-line YAML/JSON problems that a static check
  catches in milliseconds.
* **AI agents read config as instructions.** A committed `.mcp.json`, a `bypassPermissions`
  setting, an auto-approve flag or invisible text in `.cursorrules` turns every developer
  who clones the repo into a target. Existing tools each cover one slice (workflows, *or*
  IaC, *or* secrets, *or* MCP). Zirh covers all of them with one engine, one config and
  one SARIF report.
* **Templates, not code.** Anyone can read what a rule does, write a new one in minutes,
  and prove it works with inline tests.

## Install

```bash
pip install zirh-scanner            # Python >= 3.9, one dependency (PyYAML)
zirh --version
```

Also available: `pipx`, Docker and Windows. See [docs/INSTALL.md](docs/INSTALL.md).

## Usage

```bash
zirh scan                              # scan the current directory
zirh scan path/a path/b -s medium      # several paths, report medium and above
zirh scan --agent-configs              # also audit YOUR machine's Claude/Cursor/VS Code/Windsurf configs
zirh scan -t github-actions,mcp        # only some tags (--exclude-tags, --id, --exclude-id)
zirh scan -f sarif -o zirh.sarif     # text | json | sarif | markdown | html
zirh scan . -f html -o zirh-report.html
zirh scan --write-baseline .zirh-baseline.json   # accept current findings ...
zirh scan --baseline .zirh-baseline.json         # ... and only fail on new ones
zirh scan . --diff origin/main                     # pull-request mode: report only findings in files changed since origin/main
zirh scan . --diff origin/main --changed-lines     # ... and only findings on changed lines
zirh fix .                             # preview auto-fixes as a diff
zirh templates list | show <id> | new <id> --type <file-type> | validate [dir]
zirh types                             # file types templates can target
zirh languages                         # report languages
```

Exit codes: `0` nothing at/above `--fail-on` (default `high`), `1` findings, `2` error.

### Auto-fix

`zirh fix` applies mechanical fixes as minimal line-based text edits (no YAML re-serialisation, so comments and formatting survive). It prints a unified diff by default; `--write` updates files in place, atomically and never through a symlink. Every fix is re-scanned and reverted ("skipped") if the finding does not go away, and a second run changes nothing.

```bash
zirh fix .                     # dry-run: unified diff on stdout (exit 1 if fixes are available)
zirh fix . --write             # apply in place
zirh fix . --id gha-script-injection -t github-actions
```

Fixed automatically: `gha-checkout-persist-credentials`, `gha-missing-permissions`, `gha-script-injection` (moved into `env:`), `gha-unsecure-commands`, `compose-exposed-datastore` (bound to `127.0.0.1`), `k8s-privilege-escalation`. `dockerfile-latest-tag` and `mcp-unpinned-package` are only listed as manual suggestions. Review the diff before committing.

## What it checks — 156 built-in rules

| Area | Rules | Examples |
|---|---:|---|
| **GitHub Actions** | 18 | script injection via `${{ github.event.* }}`, pwn-request checkouts, `workflow_run` checkouts, unpinned & known-compromised actions, `write-all`, `secrets: inherit`, persisted checkout tokens |
| **AI agents, MCP & IDE** | 24 | secrets in MCP `env`/`headers`/URLs, OAuth client secrets, unpinned `npx`/`uvx` servers, server name shadowing, plain-HTTP remote servers, `curl \| sh` launchers, whole-disk filesystem access, tool-poisoning phrases, hidden Unicode (decoded), Claude Code `bypassPermissions` / broad `Bash(*)` / malicious hooks, Claude plugin manifests with unpinned sources, VS Code auto-run tasks |
| **Kubernetes & Helm** | 17 | privileged pods, host namespaces, sensitive hostPath, dangerous capabilities, RBAC `*`, anonymous bindings, literal secrets in env; Helm `values.yaml` next to `Chart.yaml` checked for privileged, host namespaces, capabilities, run-as-root and `latest` images (6 of the 17) |
| **Dockerfile & Compose** | 9 + 6 | root containers, docker.sock mounts, privileged, host network, exposed databases, secrets in ENV/ARG, `curl \| sh`, `ADD http` without checksum, untagged `FROM` |
| **Terraform** | 7 | public S3, disabled public-access block, 0.0.0.0/0 on admin ports, public databases, disabled encryption, IAM `*`, hard-coded credentials |
| **CI systems** | GitLab 3, Azure 6, CircleCI 6, Bitbucket 5, Jenkins 6 | `curl \| sh`, hard-coded secrets, unpinned images and orbs, PR-data injection, privileged Docker |
| **IaC** | CloudFormation 7, Ansible 5, Kustomize 5 | public S3/SG/RDS, unencrypted storage, IAM `*`, `validate_certs: no`, `become` with plain-text passwords, embedded secrets |
| **Supply chain** | 7 | npm install-time network code, Git/URL dependencies, `*` versions, pip `--extra-index-url` (dependency confusion), unpinned VCS deps, Dependabot external code |
| **Secrets** | 25 | AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI, Anthropic, npm, PyPI, Telegram, Discord, private keys, credentials in URLs, `.env`/`.npmrc`/`.pypirc`, entropy-based generic detection |

Counts come from `scripts/gen_rules_doc.py`. Full list with severities: [docs/RULES.md](docs/RULES.md).
Writing your own: [docs/TEMPLATES.md](docs/TEMPLATES.md).

## Integrations

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # for the SARIF upload
jobs:
  zirh:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {persist-credentials: false}
      # Replace with the commit SHA of the Zirh release you reviewed.
      - uses: atg06/zirh@1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d # v1.1.0
        with:
          fail-on: high
          extra-args: --baseline .zirh-baseline.json
```

Findings appear in the **Security → Code scanning** tab and as a Markdown table in the job summary.
Inputs are documented in [action.yml](action.yml). By default the action installs the Zirh source
at the pinned commit; set `version` to a PyPI release (for example `1.1.0`) to install that instead.

### Pull-request mode

Set `diff-base` (the Action) or `--diff` (CLI) to report only what a pull request changes.
The whole tree is still scanned, so context-dependent rules keep working; findings outside the change are hidden.
The Action needs `fetch-depth: 0`:

```yaml
      - uses: actions/checkout@v4
        with: {fetch-depth: 0, persist-credentials: false}
      - uses: atg06/zirh@1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d # v1.1.0
        with:
          diff-base: ${{ github.event.pull_request.base.sha }}
```

`--diff` uses `git diff --name-only <ref>...HEAD` plus the working tree. Git is called without a shell,
and a ref starting with `-` is rejected. If the directory is not a git repository or git is missing,
Zirh exits with code 2. `--changed-lines` keeps only findings on changed lines.

### pre-commit

```yaml
repos:
  - repo: https://github.com/atg06/zirh
    rev: v1.1.0
    hooks: [{id: zirh}]
```

### MCP server

`zirh-mcp` is a read-only MCP server (stdio, no extra dependencies) with the tools `scan_path`,
`scan_content`, `list_rules` and `explain_rule`. An agent can check a configuration before writing it.
Setup for Claude Code, Cursor and others: [docs/MCP.md](docs/MCP.md).

### Editors

A language server and a VS Code extension show findings while you edit. See [docs/EDITORS.md](docs/EDITORS.md).

### Docker

```bash
docker build -t zirh .
docker run --rm -v "$PWD:/src" zirh scan .
```

The image runs as a non-root user and only sees the mounted directory. See [docs/INSTALL.md](docs/INSTALL.md).

### Scanning untrusted pull requests

A pull request controls every file in the tree you scan, including `.zirh.yml`, in-file
`zirh-ignore` comments and a committed baseline, so it could switch the scanner off.
For untrusted code run Zirh with `--no-repo-config --no-inline-ignore` (the Action does
this by default; set `trust-repo: "true"` only for branches you trust). Keep the config and
the baseline in a trusted place and pass them explicitly (`--config`, `--baseline`, taken
from the base branch). Findings silenced by inline comments are counted in the summary, and
`templates:` entries in a config must stay inside the config's directory. Oversized, binary
or undecodable workflows and agent/MCP configs are reported as `zirh-skipped-security-file`
instead of being skipped silently.

## Configuration — `.zirh.yml`

```yaml
exclude: [vendor/, "**/testdata/**"]   # globs
disable: [gha-missing-permissions]      # template ids
severity: {dockerfile-latest-tag: medium}  # per-rule overrides
min-severity: low
fail-on: high
templates: [./security/zirh-rules]    # your own templates (the directory must exist)
test-paths: demote                      # demote | keep | skip
```

Suppress one line with a comment on that line, or on a comment-only line directly above it:
`# zirh-ignore: secret-generic-high-entropy -- reason` (or bare `zirh-ignore` for all
rules). Hidden-text and prompt-injection rules cannot be silenced from inside the scanned
file — use a baseline or `.zirh.yml` for those.

### Tests, fixtures and docs

Findings in test/fixture/example/doc/vendored paths (`tests/`, `testdata/`, `fixtures/`,
`examples/`, `docs/`, `vendor/`, `*_test.go`, `*.spec.ts`, `*.md`, ...) are still reported
but demoted to `low`, so sample keys and demo manifests do not fail CI. Change this with
`--test-paths keep|skip` or `test-paths:` in `.zirh.yml`. Obvious placeholders
(`ghp_xxxx…`, `EXAMPLE`, `REDACTED`, repeated characters) are never reported as secrets.

## Accuracy

Zirh ships a labelled benchmark: 434 synthetic files (214 with a planted issue, 220 safe
look-alikes), 230 expected findings, covering all 156 rules. Secrets are assembled at build time
from fake fragments, so the repository holds no raw tokens.

```bash
python3 scripts/bench.py                 # per-rule TP / FP / FN, precision and recall
python3 scripts/bench.py --json out.json
```

Current result: overall precision 1.000 and recall 1.000 (TP 230, FP 0, FN 0). The corpus was written
by this project's own generator (`scripts/bench_build.py`), and its labels were chosen by the same
authors who wrote the rules. So the figure shows the rules match their intended cases and that
regressions are caught. It is not an independent measure of real-world accuracy. The corpus is
generated locally and not kept in git (`bench/corpus/` is ignored); `bench/expected.json` holds the labels.
Tests fail the build when overall precision or recall drops below 0.95.

## HTML report

```bash
zirh scan . -f html -o zirh-report.html
```

One self-contained file: no network, no dependencies. Summary cards, filters (severity, tag, file),
search, light/dark theme, and per-finding rule, location, masked snippet, fix and references.
All scanned content is escaped and rendered with `textContent`; the page ships a strict CSP.

## Writing a template

```yaml
id: compose-privileged
info:
  name: Compose service runs in privileged mode
  severity: high
  description: privileged disables nearly all container isolation ...
  remediation: Remove privileged and grant only the capabilities needed.
  references: [https://docs.docker.com/reference/compose-file/services/#privileged]
  tags: [docker-compose, containers]
target:
  types: [docker-compose]
matchers:
  - type: structure
    query: 'services.*.privileged'
    equals: [true]
tests:
  - file: docker-compose.yml
    expect: match
    content: |
      services: {agent: {image: x, privileged: true}}
  - file: docker-compose.yml
    expect: no-match
    content: |
      services: {agent: {image: x}}
```

```bash
zirh templates new my-rule-id --type dockerfile --severity high --dir ./my-templates
zirh templates validate ./my-templates/my-rule-id.yml
```

`templates new` scaffolds a valid template with `match` / `no-match` tests that already pass; replace
the TODOs and the regex. It never overwrites an existing file. List types with `zirh types`.

Matchers: `structure` (path queries on parsed YAML/JSON with `*`, `**`, `a|b`), `regex`,
`word`, `entropy`, `unicode`, and `group` (nested and/or). `scope` evaluates matchers per
node (e.g. per workflow step). Every template must ship passing `match` and `no-match`
tests: `zirh templates validate`. Full reference: [docs/TEMPLATES.md](docs/TEMPLATES.md).

## Safe by design

Zirh is built to scan **hostile** repositories in CI:

* YAML is *composed*, never constructed — `!!python/object` and friends are inert text.
* Alias bombs and deep nesting are cut off by node/depth budgets; files > 2 MiB and
  binaries are skipped; symlinks are never followed.
* Templates are pure data — there is no "code" matcher and no network access.
* Secret values are redacted in every output format, including secret-shaped text on
  lines reported by non-secret rules.
* Control, bidi and invisible characters are escaped in reports, so a scanned file cannot
  inject terminal escape sequences or fake log lines.
* Zero network access, zero telemetry.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Languages

Reports, rule titles and remediation advice are localized. English is built in;
shipped translations: **Türkçe** (`tr`).

```bash
zirh scan --lang tr        # or: export ZIRH_LANG=tr
zirh languages             # list available languages
```

Text and Markdown reports follow your OS language automatically when a translation
exists; JSON and SARIF stay English unless you pass `--lang`, so CI output is stable.
Adding a language is a single YAML file — see [docs/LOCALIZATION.md](docs/LOCALIZATION.md).

## Contributing

New templates are the most valuable contribution — see [CONTRIBUTING.md](CONTRIBUTING.md)
and the [roadmap](ROADMAP.md).

## License

Apache-2.0
