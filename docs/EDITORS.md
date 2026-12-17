# Editor integration (language server)

`zirh lsp` (also installed as `zirh-lsp`) is a Language Server Protocol 3.17 server. Any
editor with LSP support can show Zirh findings as you type. It speaks JSON-RPC over stdio with
`Content-Length` framing, has no dependencies beyond Zirh itself, and is **read-only**: it never
writes a file (fixes are returned as edits that your editor applies), never uses the network and
never runs a command.

```bash
pipx install zirh-scanner
zirh lsp --version
```

## What you get

| Feature | Details |
| --- | --- |
| Diagnostics | On open, save and (debounced, 300 ms) on change. Severity: critical/high = Error, medium = Warning, low = Information, info = Hint. `code` is the template id, `codeDescription.href` the first reference, `source` is `zirh`. Secrets are masked; no source snippet is sent. |
| Code actions | Quick-fix for rules Zirh can repair (the same fixers as `zirh fix`, each verified by a re-scan), "ignore this line" (`zirh-ignore` comment, never offered for hidden-text / prompt-injection rules and not for JSON), and a `source.fixAll.zirh` action. |
| Hover | Rule description, how to fix it, CWE and references for the finding under the cursor. |

Files are classified from their path (`.github/workflows/*.yml`, `Dockerfile`, `*.tf`, `.mcp.json`
...), so make sure your editor attaches the server to those file types.

## Initialization options

Passed by the client in `initializationOptions`:

| Option | Default | Meaning |
| --- | --- | --- |
| `lang` | `en` (or `ZIRH_LANG`) | Message language, e.g. `tr`. See `zirh languages`. |
| `trustRepoConfig` | `false` | Read `.zirh.yml` from the workspace root (disable rules, severity overrides, `exclude`, `min-severity`, `test-paths`, extra templates). A repository config can load extra templates, so enable it only for repositories you trust. |

## VS Code

The extension source is in [`editors/vscode`](../editors/vscode) (TypeScript, uses
`vscode-languageclient`). Settings: `zirh.path`, `zirh.lang`, `zirh.trustRepoConfig`
(default off). The extension does not start in Restricted Mode (untrusted workspace).

```bash
cd editors/vscode
npm install
npm run compile      # F5 in VS Code starts an Extension Development Host
```

## Neovim (0.8+, nvim-lspconfig)

```lua
local lspconfig = require("lspconfig")
local configs = require("lspconfig.configs")

if not configs.zirh then
  configs.zirh = {
    default_config = {
      cmd = { "zirh", "lsp" },
      filetypes = { "yaml", "json", "jsonc", "dockerfile", "terraform", "hcl", "markdown", "sh", "toml" },
      root_dir = lspconfig.util.root_pattern(".zirh.yml", ".git"),
      single_file_support = true,
      init_options = { lang = "en", trustRepoConfig = false },
    },
  }
end
lspconfig.zirh.setup({})
```

On Neovim 0.11+ without lspconfig:

```lua
vim.lsp.config("zirh", {
  cmd = { "zirh", "lsp" },
  filetypes = { "yaml", "json", "dockerfile", "terraform", "markdown", "sh" },
  root_markers = { ".zirh.yml", ".git" },
  init_options = { lang = "en", trustRepoConfig = false },
})
vim.lsp.enable("zirh")
```

Use `vim.lsp.buf.code_action()` for quick-fixes and `vim.lsp.buf.hover()` (`K`) for details.

## Helix

`~/.config/helix/languages.toml`:

```toml
[language-server.zirh]
command = "zirh"
args = ["lsp"]
config = { lang = "en", trustRepoConfig = false }

[[language]]
name = "yaml"
language-servers = ["zirh"]

[[language]]
name = "dockerfile"
language-servers = ["zirh"]

[[language]]
name = "hcl"
language-servers = ["zirh"]
```

Keep the language's existing servers in the list if you use them (for example
`language-servers = ["yaml-language-server", "zirh"]`). Helix passes the `config` table as
`initializationOptions`.

## Zed

`settings.json` (Zed 0.150+; the server must be attached to languages through a Zed extension or
the `lsp` setting for an existing language):

```json
{
  "lsp": {
    "zirh": {
      "binary": { "path": "zirh", "arguments": ["lsp"] },
      "initialization_options": { "lang": "en", "trustRepoConfig": false }
    }
  },
  "languages": {
    "YAML": { "language_servers": ["zirh", "..."] },
    "Dockerfile": { "language_servers": ["zirh", "..."] }
  }
}
```

Zed can only start language servers that a Zed extension (or a built-in language) registers by
name, so you may need a small extension that declares the `zirh` server. The `"..."` entry keeps
the default servers.

## JetBrains IDEs (LSP4IJ)

1. Install the **LSP4IJ** plugin (Red Hat) from the JetBrains Marketplace.
2. Open **Settings > Languages & Frameworks > Language Servers > New Language Server**.
3. Command: `zirh lsp` (use the absolute path if the IDE does not inherit your `PATH`).
4. Mappings > File name patterns: `*.yml`, `*.yaml`, `Dockerfile*`, `*.tf`, `*.json`, `*.md`, `*.sh`.
5. Configuration > Initialization Options (JSON): `{"lang": "en", "trustRepoConfig": false}`.

## Other editors

Emacs `eglot`:

```elisp
(add-to-list 'eglot-server-programs
             '((yaml-mode yaml-ts-mode dockerfile-mode terraform-mode) . ("zirh" "lsp")))
```

Anything that can run a stdio language server works: point it at `zirh lsp`.

## Troubleshooting

- Run `zirh lsp --version`; the server must be on the editor's `PATH` (GUI editors often have a
  shorter `PATH` than your shell).
- Server logs go to stderr (shown in the editor's LSP log).
- No diagnostics for a file: check that the file type is attached to the server and that it is not
  excluded by a trusted `.zirh.yml`. Documents above 2 MiB are not scanned.
- Findings in test, fixture and documentation paths are shown at most as Information (the same
  `test-paths: demote` default as the CLI).
