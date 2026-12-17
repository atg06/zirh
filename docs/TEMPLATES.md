# Template reference

A template is one YAML file under `zirh/templates/<area>/<id>.yml` (built-in) or in any
directory passed with `-T` / listed under `templates:` in `.zirh.yml`.

```yaml
id: kebab-case-id            # unique, 3-80 chars, must equal the file name
info:
  name: One-line title
  severity: info|low|medium|high|critical
  description: What is wrong and why it matters (the attack, not just the smell).
  remediation: The concrete fix.
  references: [https://...]   # at least one primary source
  tags: [area, topic]
  cwe: CWE-78                 # optional
  secret: true                # optional: redact matched values in every output
target:
  types: [github-workflow]    # see `zirh types`
  paths: ['regex']            # optional extra filter on the relative path
scope: 'jobs.*.steps.*'       # optional: evaluate matchers once per matching node
matchers-condition: and       # and (default) | or
matchers: [...]
tests: [...]
```

## File types

`text`, `source`, `shell`, `yaml`, `json`, `github-workflow`, `github-action`,
`dependabot`, `gitlab-ci`, `dockerfile`, `docker-compose`, `kubernetes`, `terraform`,
`mcp-config`, `claude-settings`, `vscode-settings`, `agent-instructions`, `npm-package`,
`npmrc`, `pypirc`, `python-requirements`, `env-file`, `helm-values`, `azure-pipelines`,
`circleci`, `bitbucket-pipelines`, `jenkinsfile`, `cloudformation`, `ansible`, `kustomize`,
`claude-plugin`.
Run `zirh types` for the path rules.

New in v1.1:

* **Helm (OZ-029)** — a YAML file under a chart's `templates/` (a `Chart.yaml` in the parent)
  or with Go-template directives is parsed after the directives are neutralized *in place*:
  every `{{ ... }}` becomes a same-length `${___}` placeholder and lines that hold only
  directives become comments, so line numbers stay exact and `{{- if }}` blocks stay content.
  Templates that still do not parse count as "templated" (regex checks only). `values*.yaml`
  next to a `Chart.yaml` has the type `helm-values`; in inline tests give it a path with a
  `chart` directory (`mychart/values.yaml`).
* **CI (OZ-030)** — `azure-pipelines` (`azure-pipelines*.yml`, `.azure-pipelines/**.yml`),
  `circleci` (`.circleci/config.yml`), `bitbucket-pipelines`, `jenkinsfile` (`Jenkinsfile`,
  `*.jenkinsfile`; Groovy, so use `regex` matchers).
* **IaC (OZ-031)** — `cloudformation` (YAML or JSON with `AWSTemplateFormatVersion`, or
  `Resources` + `Type: AWS::...`; `!Ref`/`!Sub` tags parse as plain text), `ansible`
  (`tasks/`, `handlers/`, `roles/*/tasks`, `playbooks/`, `site.yml`, or any YAML list of
  plays with `hosts` + `tasks`/`roles`), `kustomize` (`kustomization.yaml`). Ansible module
  names with dots need backticks in queries: ``**.`ansible.builtin.uri`.url``.

* **AI agents (OZ-032)** — `mcp-config` also covers Windsurf (`mcp_config.json`), Cline
  (`cline_mcp_settings.json`), Roo (`.roo/mcp.json`), Continue (`.continue/config.yaml|json`,
  `.continue/mcpServers/*.yaml|json`; YAML lists of servers), Gemini CLI (`.gemini/settings.json`),
  Zed (`settings.json`, `context_servers`, with `command` as a string or as `{path, args, env}`),
  Kiro, Amazon Q and Codex `~/.codex/config.toml` (`[mcp_servers.<name>]`, parsed with `tomllib`;
  on Python < 3.11 without `tomli` the file's structural checks are skipped). MCP rules use the scope
  ``**.mcpServers|servers|context_servers|mcp_servers.*``. `claude-plugin` is
  `.claude-plugin/plugin.json` and `marketplace.json`.

YAML and JSON/JSONC types are parsed safely with line numbers. If parsing fails, structural
matchers are skipped for that file but regex/word/entropy/unicode matchers still run.

## Queries

Used by `structure` matchers, `part: value` regex/word matchers and `scope`.

| Syntax | Meaning |
|---|---|
| `a.b.c` | keys |
| `*` | any key or list item, one level |
| `**` | any depth (zero or more levels) |
| `a\|b` | alternative keys at one level |
| `0` | list index |
| `` `chat.tools.autoApprove` `` | a key containing dots |
| `''` / `.` | the current node |

A matcher's `query` may be a list; results are the union.

## Matchers

Common keys: `negative: true` (inverts), `context: true` (must match but is not reported
as the finding location), `case-insensitive: true`, `exclude-regex: [...]`.

### `structure`
```yaml
- type: structure
  query: 'services.*.cap_add.*'
  equals: [SYS_ADMIN, ALL]        # any of; booleans/numbers compare by type
  key-regex: '(?i)token|secret'    # on the last path key
  value-regex: '^[^$]{8,}$'        # on the scalar value
  condition: or                    # for multiple value-regex patterns
  duplicate-key: true              # only keys defined twice in their parent (or differing only
                                   # in case/spaces); reports the later definition (OZ-032)
```
With no checks it matches when the path exists. `exclude-regex` is tested against the
whole scalar value.

### `regex` / `word`
```yaml
- type: regex
  part: content|value|filename     # default content
  regex: ['pattern', 'pattern2']
  condition: or|and
  group: secret                    # named group used for evidence/redaction/exclusions
  line-group: true                 # report the line of the group, not of the match start
  exclude-defined-before: ['regex with ONE capture group']
```
Patterns are compiled with `re.MULTILINE`. Each match produces a finding on its line.

`line-group` (OZ-040) is for patterns that need context before the offending value
(`tf-open-admin-port`: the block header and ports come first, the finding belongs on the
`0.0.0.0/0` line; `dockerfile-secret-in-env`: `ENV` continuation lines).
`exclude-defined-before` skips a match whose `group` value was captured by one of these
regexes at an *earlier* offset (case-insensitive, linear time); `dockerfile-latest-tag` uses it
so `FROM builder` is not reported when an earlier `FROM x AS builder` defined that stage.

### `entropy`
Regex with a capture group whose value must reach `min-entropy` bits/char (default 3.5)
and `min-length` (default 12).

### `unicode`
`categories: [bidi, invisible, tag]`. Emoji ZWJ sequences, flag tag sequences, BOM and
ZWNJ in Persian/Indic text are not reported. Hidden tag-character text is decoded into the
finding detail.

### `group`
```yaml
- type: group
  condition: or
  matchers: [ ... ]
```

## Inline tests

```yaml
tests:
  - file: .github/workflows/ci.yml   # decides the file type
    expect: match                    # or no-match
    line: 7                          # optional: first finding's line
    content: |
      ...
```
At least one `match` and one `no-match` test are required. For secret fixtures use YAML
double-quoted strings with `\xNN` escapes so the template file itself does not contain a
literal token (keeps your repository and GitHub push protection happy).

`zirh templates validate [dir]` lints every template and runs its tests.

## Writing good rules

1. Describe the **attack**, not the smell, and link a primary source.
2. Prefer `structure` over `regex` for YAML/JSON — it survives formatting changes.
3. Add `no-match` tests for the look-alikes that are actually safe (placeholders,
   `${VAR}` references, pinned versions, localhost).
4. Choose severity by exploitability: `critical` = direct compromise, `high` = likely
   compromise, `medium` = needs another mistake, `low` = hardening, `info` = inventory.
