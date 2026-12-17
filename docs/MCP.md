# Zirh MCP server

`zirh-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server that lets an
AI coding agent check configuration with Zirh's rules **before** it writes the file. It speaks
JSON-RPC 2.0 over stdio (one JSON message per line), has no dependencies beyond Zirh itself, and
is read-only.

```text
agent writes a workflow  ->  scan_content (in memory)  ->  fix findings  ->  write the file
```

## Install

```bash
pipx install zirh-scanner      # provides the zirh-mcp command
zirh-mcp --version
```

The server can also be started with `python3 -m zirh.mcp_server`.

Options:

| Option | Meaning |
| --- | --- |
| `--root DIR` | Directory `scan_path` may read. Repeatable. Default: the working directory the server is started in. |
| `--version` | Print the version and exit. |

## Configure your client

Always pin the version if you launch Zirh through `uvx` (Zirh's own `mcp-unpinned-package`
rule flags unpinned launchers). Replace `1.0.0` with the release you reviewed.

### Claude Code

```bash
claude mcp add zirh -- zirh-mcp --root .
```

Or commit a project-scoped `.mcp.json`:

```json
{
  "mcpServers": {
    "zirh": {
      "command": "zirh-mcp",
      "args": ["--root", "."]
    }
  }
}
```

### Claude Desktop

Add this to `claude_desktop_config.json` (use the absolute path of the project as the root):

```json
{
  "mcpServers": {
    "zirh": {
      "command": "uvx",
      "args": ["--from", "zirh-scanner==1.0.0", "zirh-mcp", "--root", "/path/to/project"]
    }
  }
}
```

### Cursor

`.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` for all projects:

```json
{
  "mcpServers": {
    "zirh": {
      "command": "zirh-mcp",
      "args": ["--root", "${workspaceFolder}"]
    }
  }
}
```

### VS Code

`.vscode/mcp.json` (note the top-level key is `servers`):

```json
{
  "servers": {
    "zirh": {
      "type": "stdio",
      "command": "zirh-mcp",
      "args": ["--root", "${workspaceFolder}"]
    }
  }
}
```

No configuration above contains a secret. Zirh needs none, so never add an `env` block with keys.

## Tools

All tools return `content[0].text` (JSON) and the same object as `structuredContent`. Failures are
returned as `isError: true` with a short message, never a stack trace. Findings use the same
fields as `zirh scan --format json` (`template_id`, `severity`, `path`, `line`, `snippet`,
`description`, `remediation`, `references`, `cwe`, `fingerprint`, ...). At most 500 findings are
returned per call (`truncated: true` and `total_findings` tell you when more exist).

### `scan_path`

Scan a file or directory below the allowed root.

| Argument | Type | |
| --- | --- | --- |
| `path` | string, required | Relative to the root, or an absolute path inside it. |
| `min_severity` | `info` ... `critical` | Hide lower severities. |
| `tags` | string[] | Only run rules with at least one of these tags. |

Reported paths are relative to the root. Repository-local `.zirh.yml` files are **not** read.

### `scan_content`

Scan text in memory, without writing it to disk. Use it on the content you are about to write.

| Argument | Type | |
| --- | --- | --- |
| `filename` | string, required | The intended path (decides the file type), e.g. `.github/workflows/ci.yml`, `Dockerfile`, `k8s/deploy.yaml`. Never touched on disk. |
| `content` | string, required | The file content. Maximum 2 MiB. |
| `min_severity` | `info` ... `critical` | Hide lower severities. |

### `list_rules`

List loaded rules (`id`, `name`, `severity`, `tags`, `file_types`, `cwe`).
Optional filters: `tags` (string[]), `file_type` (for example `github-workflow`, `dockerfile`, `mcp-config`).

### `explain_rule`

Explain one rule by `id`: description, remediation, references, CWE, and an example `vulnerable` and
`safe` snippet taken from the rule's own inline tests (secret-shaped values are masked).
An unknown id returns close matches.

## Security model

The server is meant to run next to an agent that you do not fully trust, so it is deliberately small:

- **Read-only.** It never writes, creates, moves or deletes a file. `scan_content` works purely in memory.
- **Offline.** It opens no network connection and does not look for updates.
- **No command execution.** It never starts a subprocess or evaluates scanned content; rules are pure data.
- **Confined to the root.** `scan_path` resolves every path with `realpath` before reading, so
  `../`, absolute paths and symlinks pointing outside the `--root` directories are refused. While
  scanning a directory, symlinks are not followed. Prefer a narrow `--root` (the project, not your
  home directory).
- **Secrets are masked.** Matched credentials are redacted in snippets and details, and
  fingerprints never contain secret material. Only masked values reach the model.
- **Bounded.** Messages are limited to 16 MiB, `scan_content` to 2 MiB, results to 500 findings, and
  each file to a time budget, so a hostile file cannot hang or flood the agent.
- **Quiet stdout.** Only protocol messages are written to stdout; diagnostics go to stderr.
- **No leakage on error.** Unexpected failures are reported as `internal error (<type>)` without a traceback or file contents.

Protocol notes: version `2025-06-18` is offered; a client asking for `2025-03-26` or `2024-11-05`
gets that version back. Unknown methods return `-32601`, malformed JSON `-32700`, JSON-RPC batches
(removed from the 2025-06-18 spec) `-32600`.

## Try it by hand

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}' \
  | python3 -m zirh.mcp_server
```
