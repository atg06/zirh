# Roadmap

Zirh's goal: **the default security check every repository runs**, the way linters
are — one fast, offline, template-driven scanner for everything in a repo that is
configuration rather than application code, with first-class coverage of AI-agent
tooling.

## v1.0 — shipped

- Engine: safe YAML/JSON/JSONC parsing with line numbers, path queries (`*`, `**`, `a|b`),
  structure/regex/word/entropy/unicode/group matchers, scoped evaluation, inline tests.
- 104 templates across GitHub Actions, GitLab CI, Docker, Compose, Kubernetes, Terraform,
  AI agents/MCP/IDE, package supply chain and secrets.
- text / JSON / SARIF 2.1.0 / Markdown output, baselines, `.zirh.yml`, inline ignores,
  parallel scanning, `--agent-configs` machine audit.
- GitHub Action with code-scanning upload and job summary; pre-commit hook.

## v1.1 — shipped

- CI systems: Azure Pipelines, CircleCI, Bitbucket Pipelines, Jenkinsfile.
- IaC: CloudFormation / SAM, Kustomize, Ansible, and Helm (templates neutralised before
  scanning, `values.yaml` checked next to `Chart.yaml`).
- AI agents: Windsurf, Cline, Roo, Continue, Zed, Gemini CLI, Codex, Kiro, Amazon Q, Claude Code
  plugin and marketplace manifests, MCP server name shadowing, OAuth and URL credentials.
- `zirh fix` (mechanical, line-based, dry-run by default), `--diff` / `--changed-lines`,
  HTML report, `zirh templates new`.
- `zirh-mcp` server for coding agents, language server and VS Code extension (see `docs/EDITORS.md`).
- Benchmark corpus with a precision/recall gate, release workflow with PyPI trusted publishing,
  Dockerfile, 156 built-in templates.

Planned for v1.1 but not shipped, so carried to the next release: Buildkite, Bicep and Pulumi YAML rules.

## v1.2 — next

- Community rule packs: a `zirh-templates` repository with community packs and per-template
  precision stats measured on a public corpus of real repositories.
- Signed rule-pack updates: `zirh templates update` fetches signed packs (opt-in; the scanner
  itself stays offline).
- Additional language files, so reports and rule text reach more readers.
- SBOM and vulnerability-database integration (OSV) that works from an offline mirror.
- Buildkite, Bicep and Pulumi YAML rules (carried over from v1.1).

## Later

- JetBrains native plugin, alongside the VS Code extension and the language server.
- Optional single-binary distribution.

Have an idea or a rule request? Open an issue with a real-world example.
