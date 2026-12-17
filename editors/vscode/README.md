# Zirh for VS Code

Offline security diagnostics for the files you edit, powered by the
[Zirh](https://github.com/atg06/zirh) scanner. Nothing leaves your machine: the language
server is read-only, uses no network and never writes files.

## Features

- **Diagnostics** while you type for GitHub Actions workflows, Dockerfiles, Kubernetes, Docker
  Compose, Terraform, MCP / AI-agent configuration, shell scripts, secrets and more.
  Severity mapping: critical/high = Error, medium = Warning, low = Information, info = Hint.
- **Quick fixes** for rules Zirh can repair mechanically (for example
  `persist-credentials: false` on `actions/checkout`), plus "fix all".
- **Ignore this line** (`zirh-ignore` comment). It is deliberately not offered for hidden-text
  and prompt-injection rules.
- **Hover** with the rule description, how to fix it and references.

## Requirements

Zirh 1.1 or newer must be installed and on your `PATH`:

```bash
pipx install zirh-scanner
zirh lsp --version
```

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `zirh.path` | `zirh` | Command used to start the server (`<path> lsp`). |
| `zirh.lang` | `en` | Message language (`zirh languages`, e.g. `tr`). |
| `zirh.trustRepoConfig` | `false` | Read `.zirh.yml` from the workspace. Only for repositories you trust. |

The extension does not start in an untrusted workspace (Restricted Mode).

## Commands

- `Zirh: Restart Language Server`
- `Zirh: Show Output`

## Development

```bash
cd editors/vscode
npm install
npm run compile      # then press F5 in VS Code to launch an Extension Development Host
```

## License

Apache-2.0
