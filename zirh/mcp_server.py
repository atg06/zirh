"""Zirh MCP server (OZ-037): lets AI agents check configuration before they write it.

A dependency-free Model Context Protocol server speaking JSON-RPC 2.0 over stdio
(one JSON message per line, as in the MCP stdio transport).

Tools: ``scan_path``, ``scan_content``, ``list_rules``, ``explain_rule``.

Security model (see docs/MCP.md): the server is strictly read-only. It never writes a
file, never opens a network connection and never runs a command. ``scan_path`` only
reads below the root directories given at start-up (real-path check, so ``..`` and
symlink escapes are refused). Secrets in results are masked by the engine.
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import json
import os
import sys
from typing import Any, Optional

from zirh import __version__
from zirh import engine
from zirh.engine import scan_target, scrub, sort_findings
from zirh.report import render_json
from zirh.scanner import filter_templates, scan_paths
from zirh.targets import FILE_TYPES, make_target
from zirh.template import SEV_RANK, SEVERITIES, load_templates

LATEST_PROTOCOL = "2025-06-18"
SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")

MAX_CONTENT_BYTES = 2 * 1024 * 1024          # scan_content size limit
MAX_LINE_BYTES = 16 * 1024 * 1024            # one JSON-RPC message (JSON escaping inflates content)
MAX_FINDINGS = 500                           # findings returned per call
MAX_PATH_CHARS = 4096
MAX_FILENAME_CHARS = 512
MAX_EXAMPLE_CHARS = 4000

# JSON-RPC error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

INSTRUCTIONS = (
    "Zirh is an offline security scanner. Use scan_content to check a configuration "
    "(GitHub workflow, Dockerfile, Kubernetes manifest, Terraform, MCP/agent config ...) "
    "BEFORE writing it to disk, and scan_path to check files under the allowed root. "
    "Use explain_rule to see why a rule fired and how to fix it. The server is read-only."
)

_ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
                "openWorldHint": False}

TOOLS = [
    {
        "name": "scan_path",
        "title": "Scan a file or directory",
        "description": ("Scan a file or directory below the server's allowed root directory "
                        "with Zirh's rules. Relative paths are resolved against the root. "
                        "Paths outside the root (including via .. or symlinks) are refused."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1, "maxLength": MAX_PATH_CHARS,
                         "description": "File or directory, relative to the root or absolute inside it."},
                "min_severity": {"type": "string", "enum": SEVERITIES,
                                 "description": "Hide findings below this severity (default: info)."},
                "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 32,
                         "description": "Only run rules carrying at least one of these tags."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_ANNOTATIONS, title="Scan a file or directory"),
    },
    {
        "name": "scan_content",
        "title": "Scan content in memory",
        "description": ("Scan text without writing it to disk. Give the intended file name "
                        "(it decides the file type, e.g. .github/workflows/ci.yml or Dockerfile) "
                        "and the content. Maximum content size: 2 MiB."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "minLength": 1, "maxLength": MAX_FILENAME_CHARS,
                             "description": "Intended path, e.g. .github/workflows/ci.yml. Never touched on disk."},
                "content": {"type": "string", "description": "File content (max 2 MiB)."},
                "min_severity": {"type": "string", "enum": SEVERITIES,
                                 "description": "Hide findings below this severity (default: info)."},
            },
            "required": ["filename", "content"],
            "additionalProperties": False,
        },
        "annotations": dict(_ANNOTATIONS, title="Scan content in memory"),
    },
    {
        "name": "list_rules",
        "title": "List rules",
        "description": "List the loaded Zirh rules, optionally filtered by tag or file type.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 32,
                         "description": "Rules carrying at least one of these tags."},
                "file_type": {"type": "string", "enum": sorted(FILE_TYPES),
                              "description": "Rules that apply to this file type."},
            },
            "additionalProperties": False,
        },
        "annotations": dict(_ANNOTATIONS, title="List rules"),
    },
    {
        "name": "explain_rule",
        "title": "Explain a rule",
        "description": ("Explain one rule: what it detects, how to fix it, references, and an "
                        "example vulnerable and safe snippet taken from the rule's own tests."),
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string", "minLength": 1, "maxLength": 120,
                                  "description": "Rule id, e.g. gha-unpinned-action."}},
            "required": ["id"],
            "additionalProperties": False,
        },
        "annotations": dict(_ANNOTATIONS, title="Explain a rule"),
    },
]


class ToolError(Exception):
    """A tool failed in an expected way; the message is safe to show to the model."""


# --------------------------------------------------------------------------- #
# Argument validation
# --------------------------------------------------------------------------- #
def _check_args(args: Any, schema: dict) -> dict:
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ToolError("arguments must be an object")
    props = schema["properties"]
    for k in args:
        if k not in props:
            raise ToolError(f"unknown argument {k!r}")
    for k in schema.get("required", []):
        if k not in args:
            raise ToolError(f"missing required argument {k!r}")
    for k, v in args.items():
        spec = props[k]
        if spec["type"] == "string":
            if not isinstance(v, str):
                raise ToolError(f"{k} must be a string")
            if "\x00" in v:
                raise ToolError(f"{k} must not contain NUL characters")
            if spec.get("minLength") and len(v) < spec["minLength"]:
                raise ToolError(f"{k} must not be empty")
            if spec.get("maxLength") and len(v) > spec["maxLength"]:
                raise ToolError(f"{k} is too long (max {spec['maxLength']} characters)")
            if "enum" in spec and v not in spec["enum"]:
                raise ToolError(f"{k} must be one of {', '.join(spec['enum'])}")
        elif spec["type"] == "array":
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ToolError(f"{k} must be an array of strings")
            if len(v) > spec.get("maxItems", 1 << 30):
                raise ToolError(f"{k} has too many items (max {spec['maxItems']})")
    return args


# --------------------------------------------------------------------------- #
# Server
# --------------------------------------------------------------------------- #
class Server:
    def __init__(self, roots: list, templates: Optional[list] = None) -> None:
        self.roots = [os.path.realpath(r) for r in roots]
        self.templates = templates if templates is not None else load_templates()
        self.by_id = {t.id: t for t in self.templates}

    # ----- path confinement ------------------------------------------------ #
    def _inside(self, real: str) -> Optional[str]:
        for root in self.roots:
            if real == root or real.startswith(root.rstrip(os.sep) + os.sep):
                return root
        return None

    def resolve(self, path: str) -> tuple:
        """Return (real_path, root) for a path that is inside an allowed root."""
        candidates = [path] if os.path.isabs(path) else [os.path.join(r, path) for r in self.roots]
        refused = False
        for cand in candidates:
            real = os.path.realpath(cand)       # resolves .. and every symlink
            root = self._inside(real)
            if root is None:
                refused = True
                continue
            if os.path.exists(real):
                return real, root
        if refused:
            raise ToolError("path is outside the allowed root directory")
        raise ToolError("path does not exist")

    # ----- tools ------------------------------------------------------------ #
    def _result(self, data: dict, truncated_from: int = 0) -> dict:
        findings = data["findings"]
        if len(findings) > MAX_FINDINGS:
            truncated_from = len(findings)
            data["findings"] = findings[:MAX_FINDINGS]
        data["truncated"] = bool(truncated_from)
        if truncated_from:
            data["total_findings"] = truncated_from
        for f in data["findings"]:
            # defense in depth: the engine already masks; never let a raw secret through
            for key in ("snippet", "detail"):
                if isinstance(f.get(key), str):
                    f[key] = scrub(f[key])
        return data

    def tool_scan_path(self, args: dict) -> dict:
        real, root = self.resolve(args["path"])
        tpls = filter_templates(self.templates, tags=args.get("tags") or None)
        result = scan_paths([real], tpls, jobs=1, min_severity=args.get("min_severity", "info"))
        data = json.loads(render_json(result))
        is_dir = os.path.isdir(real)
        sub = os.path.relpath(real, root).replace(os.sep, "/")

        def shown(p: str) -> str:
            if not is_dir:
                return sub
            return p if sub == "." else f"{sub}/{p}"

        for f in data["findings"]:
            f["path"] = shown(f["path"])
        for e in data["parse_errors"]:
            e["path"] = shown(e["path"])
        data["scanned"] = "." if sub == "." else sub
        return self._result(data)

    def tool_scan_content(self, args: dict) -> dict:
        content, name = args["content"], args["filename"]
        if len(content.encode("utf-8", "surrogatepass")) > MAX_CONTENT_BYTES:
            raise ToolError(f"content is larger than {MAX_CONTENT_BYTES // (1024 * 1024)} MiB")
        rel = name.replace("\\", "/")
        parts = [p for p in rel.split("/") if p not in ("", ".")]
        if not parts:
            raise ToolError("filename must name a file")
        rel = "/".join(p for p in parts if p != "..") or parts[-1]
        target = make_target(rel, content)           # abs_path=None: nothing is read or written
        findings = scan_target(target, self.templates)
        for f in findings:
            if f.context == "test" and SEV_RANK[f.severity] > SEV_RANK["low"]:
                f.detail = (f.detail + " | " if f.detail else "") + f"demoted from {f.severity} (test/fixture path)"
                f.severity = "low"
        floor = SEV_RANK.get(args.get("min_severity", "info"), 0)
        findings = sort_findings([f for f in findings if SEV_RANK[f.severity] >= floor])
        errors = [{"path": rel, "error": m} for m in target.scan_errors]
        if target.parse_error:
            errors.append({"path": rel, "error": target.parse_error})
        counts = {s: 0 for s in SEVERITIES}
        for f in findings:
            counts[f.severity] += 1
        data = {
            "tool": "zirh", "version": __version__,
            "summary": {"findings": len(findings), "by_severity": counts,
                        "files_scanned": 1, "templates": len(self.templates),
                        "suppressed_by_inline_ignore": target.inline_suppressed},
            "findings": [f.to_dict() for f in findings],
            "parse_errors": errors,
            "scanned": rel,
        }
        return self._result(data)

    def tool_list_rules(self, args: dict) -> dict:
        ftype = args.get("file_type")
        rules = filter_templates(self.templates, tags=args.get("tags") or None)
        out = []
        for t in sorted(rules, key=lambda t: (-SEV_RANK[t.severity], t.id)):
            if ftype and ftype not in t.types:
                continue
            out.append({"id": t.id, "name": t.name, "severity": t.severity, "tags": list(t.tags),
                        "file_types": sorted(t.types), "cwe": t.cwe})
        return {"count": len(out), "rules": out}

    def tool_explain_rule(self, args: dict) -> dict:
        rid = args["id"].strip()
        tpl = self.by_id.get(rid)
        if tpl is None:
            near = difflib.get_close_matches(rid, list(self.by_id), n=3, cutoff=0.6)
            hint = f" Did you mean: {', '.join(near)}?" if near else " Use list_rules to see all ids."
            raise ToolError(f"unknown rule id.{hint}")

        def example(expect: str) -> Optional[dict]:
            for t in tpl.tests:
                if t.get("expect", "match") == expect:
                    text = scrub(t["content"])
                    if len(text) > MAX_EXAMPLE_CHARS:
                        text = text[:MAX_EXAMPLE_CHARS] + "\n... (truncated)"
                    return {"file": t["file"], "content": text}
            return None

        return {
            "id": tpl.id, "name": tpl.name, "severity": tpl.severity, "cwe": tpl.cwe,
            "tags": list(tpl.tags), "file_types": sorted(tpl.types),
            "description": tpl.description, "remediation": tpl.remediation,
            "references": list(tpl.references),
            "examples": {"vulnerable": example("match"), "safe": example("no-match")},
        }

    # ----- JSON-RPC --------------------------------------------------------- #
    def call_tool(self, name: str, arguments: Any) -> dict:
        schema = next((t["inputSchema"] for t in TOOLS if t["name"] == name), None)
        handler = getattr(self, f"tool_{name}", None) if schema else None
        if handler is None:
            raise _RpcError(INVALID_PARAMS, f"unknown tool: {name}")
        try:
            args = _check_args(arguments, schema)
            with contextlib.redirect_stdout(sys.stderr):   # stdout carries protocol only
                data = handler(args)
        except ToolError as exc:
            return _tool_error(str(exc))
        except RecursionError:
            return _tool_error("input is too deeply nested to scan")
        except MemoryError:
            return _tool_error("out of memory while scanning")
        except Exception as exc:  # noqa: BLE001 - never leak a traceback to the client
            return _tool_error(f"internal error ({type(exc).__name__})")
        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                "structuredContent": data, "isError": False}

    def handle(self, msg: Any) -> Optional[dict]:
        """Handle one decoded message; returns the response or None (notification)."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            if isinstance(msg, dict) and "method" not in msg and ("result" in msg or "error" in msg):
                return None                              # a response from the client: ignore
            return _error(None, INVALID_REQUEST, "invalid request")
        method, mid = msg["method"], msg.get("id")
        is_request = "id" in msg
        if is_request and (isinstance(mid, bool) or not isinstance(mid, (str, int, float))):
            return _error(None, INVALID_REQUEST, "invalid request id")
        params = msg.get("params")
        try:
            if method == "initialize":
                if not isinstance(params, dict):
                    raise _RpcError(INVALID_PARAMS, "initialize needs params")
                asked = params.get("protocolVersion")
                version = asked if asked in SUPPORTED_PROTOCOLS else LATEST_PROTOCOL
                result: Any = {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "zirh", "title": "Zirh security scanner",
                                   "version": __version__},
                    "instructions": INSTRUCTIONS,
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                    raise _RpcError(INVALID_PARAMS, "tools/call needs a tool name")
                result = self.call_tool(params["name"], params.get("arguments"))
            elif method.startswith("notifications/") or not is_request:
                return None                               # notifications never get a reply
            else:
                raise _RpcError(METHOD_NOT_FOUND, f"method not found: {method}")
        except _RpcError as exc:
            return _error(mid, exc.code, exc.message) if is_request else None
        except Exception:  # noqa: BLE001
            return _error(mid, INTERNAL_ERROR, "internal error") if is_request else None
        if not is_request:
            return None
        return {"jsonrpc": "2.0", "id": mid, "result": result}


class _RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


def _error(mid: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _tool_error(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}


# --------------------------------------------------------------------------- #
# stdio loop
# --------------------------------------------------------------------------- #
def serve(server: Server, stdin=None, stdout=None) -> int:
    rin = stdin or sys.stdin.buffer
    out = stdout or sys.stdout.buffer

    def send(obj: dict) -> None:
        # ASCII-only JSON never contains a raw newline, U+2028 or U+2029: one message per line
        out.write(json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
        out.flush()

    while True:
        line = rin.readline(MAX_LINE_BYTES + 1)
        if not line:
            return 0
        if len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
            while True:                                   # drain the oversized message
                chunk = rin.readline(MAX_LINE_BYTES)
                if not chunk or chunk.endswith(b"\n"):
                    break
            send(_error(None, INVALID_REQUEST, "message too large"))
            continue
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            send(_error(None, PARSE_ERROR, "parse error"))
            continue
        if isinstance(msg, list):
            send(_error(None, INVALID_REQUEST, "batch requests are not supported"))
            continue
        resp = server.handle(msg)
        if resp is not None:
            send(resp)


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="zirh-mcp",
        description="Zirh MCP server (stdio). Read-only: scans files below --root and in-memory content.")
    ap.add_argument("--root", action="append", metavar="DIR",
                    help="directory scan_path may read (repeatable; default: current directory)")
    ap.add_argument("--version", action="version", version=f"zirh-mcp {__version__}")
    ns = ap.parse_args(argv)
    roots = ns.root or [os.getcwd()]
    for r in roots:
        if not os.path.isdir(r):
            print(f"zirh-mcp: --root is not a directory: {r}", file=sys.stderr)
            return 2
    engine.configure(inline_ignore=True)
    try:
        server = Server(roots)
    except Exception as exc:  # noqa: BLE001
        print(f"zirh-mcp: cannot load rules ({type(exc).__name__})", file=sys.stderr)
        return 2
    try:
        return serve(server)
    except (KeyboardInterrupt, BrokenPipeError):
        return 0


if __name__ == "__main__":
    sys.exit(main())
