// OZ-041: VS Code client for the Zirh language server (`zirh lsp`).
import * as vscode from "vscode";
import {
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
  TransportKind,
} from "vscode-languageclient/node";

let client: LanguageClient | undefined;
let output: vscode.OutputChannel | undefined;

const LANGUAGES = [
  "yaml", "json", "jsonc", "dockerfile", "terraform", "markdown", "shellscript",
  "toml", "properties", "ini", "makefile", "plaintext",
];

function settings() {
  const cfg = vscode.workspace.getConfiguration("zirh");
  return {
    path: (cfg.get<string>("path") || "zirh").trim() || "zirh",
    lang: cfg.get<string>("lang") || "en",
    trustRepoConfig: cfg.get<boolean>("trustRepoConfig") === true,
  };
}

async function start(context: vscode.ExtensionContext): Promise<void> {
  if (client) {
    return;
  }
  // Restricted Mode: never launch a process chosen by workspace settings.
  if (!vscode.workspace.isTrusted) {
    output?.appendLine("Workspace is not trusted: Zirh language server not started.");
    return;
  }
  const s = settings();
  const run = { command: s.path, args: ["lsp"], transport: TransportKind.stdio };
  const serverOptions: ServerOptions = { run, debug: run };
  const clientOptions: LanguageClientOptions = {
    documentSelector: [
      ...LANGUAGES.flatMap((language) => [
        { scheme: "file", language },
        { scheme: "untitled", language },
      ]),
      { scheme: "file", pattern: "**/{Dockerfile*,Containerfile*,*.Dockerfile,.cursorrules,.mcp.json}" },
    ],
    initializationOptions: { lang: s.lang, trustRepoConfig: s.trustRepoConfig },
    outputChannel: output,
    synchronize: { fileEvents: vscode.workspace.createFileSystemWatcher("**/.zirh.{yml,yaml}") },
  };
  const c = new LanguageClient("zirh", "Zirh", serverOptions, clientOptions);
  try {
    await c.start();
    client = c;
    context.subscriptions.push({ dispose: () => void stop() });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    output?.appendLine(`Failed to start '${s.path} lsp': ${msg}`);
    void vscode.window.showWarningMessage(
      `Zirh could not start ('${s.path} lsp'). Install it with 'pipx install zirh-scanner' ` +
        "or set 'zirh.path'.",
    );
  }
}

async function stop(): Promise<void> {
  const c = client;
  client = undefined;
  if (c) {
    try {
      await c.stop();
    } catch {
      /* already stopped */
    }
  }
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  output = vscode.window.createOutputChannel("Zirh");
  context.subscriptions.push(
    output,
    vscode.commands.registerCommand("zirh.restart", async () => {
      await stop();
      await start(context);
    }),
    vscode.commands.registerCommand("zirh.showOutput", () => output?.show()),
    vscode.workspace.onDidChangeConfiguration(async (e) => {
      if (e.affectsConfiguration("zirh.path") || e.affectsConfiguration("zirh.lang") ||
          e.affectsConfiguration("zirh.trustRepoConfig")) {
        await stop();
        await start(context);
      }
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => void start(context)),
  );
  await start(context);
}

export async function deactivate(): Promise<void> {
  await stop();
}
