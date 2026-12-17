"""Zirh language server (OZ-041): findings as editor diagnostics, quick-fixes and hovers.

A dependency-free Language Server Protocol 3.17 server speaking JSON-RPC 2.0 over stdio
with ``Content-Length`` framing (``zirh lsp`` / ``zirh-lsp``).

Capabilities: full text document sync, ``textDocument/publishDiagnostics``,
``textDocument/codeAction`` (quick-fixes built from :mod:`zirh.fix`, "ignore this line"
comments, fix-all) and ``textDocument/hover``.

Security model (see docs/EDITORS.md): like the MCP server, the language server is read-only.
It never writes a file (fixes are returned to the editor as ``WorkspaceEdit`` values the
editor applies itself), never opens a network connection and never runs a command. The
workspace's ``.zirh.yml`` is read only when the client passes
``initializationOptions.trustRepoConfig = true`` (default false), because a config can load
extra templates from the repository. Secrets are masked by the engine and no source
snippet is ever put into a diagnostic or hover.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from collections import Counter
from typing import Any, Optional
from urllib.parse import unquote, urlparse

from zirh import __version__
from zirh import engine, i18n
from zirh.engine import scan_target, sort_findings
from zirh.fix import FIXERS, Doc, FileFix, fix_file
from zirh.scanner import load_config
from zirh.targets import _excluded, make_target
from zirh.template import SEV_RANK, load_templates

# JSON-RPC / LSP error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
SERVER_NOT_INITIALIZED = -32002

MAX_MESSAGE_BYTES = 32 * 1024 * 1024     # one framed message
MAX_HEADER_BYTES = 8192                  # one header line
MAX_DOC_CHARS = 2 * 1024 * 1024          # larger documents are not scanned
DEBOUNCE_SECONDS = 0.3                   # didChange -> scan delay
SCAN_TIME_BUDGET = 5.0                   # seconds of template work per document
MAX_DIAGNOSTICS = 500

SEVERITY_MAP = {"critical": 1, "high": 1, "medium": 2, "low": 3, "info": 4}
FIX_ALL_KIND = "source.fixAll.zirh"

_TEXT = {
    "tr": {
        "fix": "Zirh: otomatik düzelt ({id})",
        "fixall": "Zirh: tüm otomatik düzeltmeleri uygula",
        "ignore": "Zirh: bu satırı yok say ({id})",
        "refs": "Kaynaklar",
    },
    "en": {
        "fix": "Zirh: apply automatic fix ({id})",
        "fixall": "Zirh: apply all automatic fixes",
        "ignore": "Zirh: ignore this line ({id})",
        "refs": "References",
    },
}

# Inline ignore comments are never honoured for these tags (see zirh.engine), so the
# server never offers them either.
_NO_IGNORE_TAGS = set(getattr(engine, "_NO_INLINE_IGNORE_TAGS", ()))

_HASH_EXT = {".yml", ".yaml", ".toml", ".tf", ".tfvars", ".hcl", ".sh", ".bash", ".zsh", ".env",
             ".ini", ".cfg", ".conf", ".properties", ".py", ".rb", ".pl", ".ps1", ".mk", ".gitignore"}
_SLASH_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go", ".c", ".h", ".cpp",
              ".cs", ".rs", ".php", ".kt", ".swift", ".scala", ".groovy", ".jsonc", ".json5"}
_HTML_EXT = {".md", ".markdown", ".html", ".htm", ".xml"}
_HASH_NAMES = ("dockerfile", "containerfile", "makefile", "jenkinsfile")
_LANG_EXT = {"yaml": ".yaml", "json": ".json", "jsonc": ".jsonc", "terraform": ".tf",
             "shellscript": ".sh", "markdown": ".md", "toml": ".toml", "dockerfile": "",
             "javascript": ".js", "typescript": ".ts", "python": ".py"}


def _log(msg: str) -> None:
    try:
        sys.stderr.write(f"zirh-lsp: {msg}\n")
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass


def u16(s: str) -> int:
    """Length of ``s`` in UTF-16 code units (LSP's default position encoding)."""
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def uri_to_path(uri: str) -> Optional[str]:
    """Local path of a ``file:`` URI, or None for any other scheme."""
    p = urlparse(uri)
    if p.scheme != "file":
        return None
    path = unquote(p.path)
    if p.netloc and p.netloc.lower() != "localhost":
        return "//" + p.netloc + path
    if re.match(r"^/[A-Za-z]:", path):
        path = path[1:]
    return path


def _offset(text: str, line: int, col: int) -> int:
    """Character offset of an LSP (line, UTF-16 column) position, clamped to the text."""
    pos = 0
    for _ in range(max(0, line)):
        nl = text.find("\n", pos)
        if nl < 0:
            return len(text)
        pos = nl + 1
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    units = 0
    i = pos
    while i < end and units < col:
        units += 2 if ord(text[i]) > 0xFFFF else 1
        i += 1
    return i


def apply_change(text: str, change: dict) -> str:
    """One ``contentChanges`` entry (full replacement, or ranged for lenient clients)."""
    new = change.get("text")
    if not isinstance(new, str):
        return text
    rng = change.get("range")
    if not isinstance(rng, dict):
        return new
    try:
        a = _offset(text, int(rng["start"]["line"]), int(rng["start"]["character"]))
        b = _offset(text, int(rng["end"]["line"]), int(rng["end"]["character"]))
    except (KeyError, TypeError, ValueError):
        return text
    return text[:a] + new + text[max(a, b):]


class Document:
    def __init__(self, uri: str, text: str, version: int, language_id: str = ""):
        self.uri, self.text, self.version, self.language_id = uri, text, version, language_id
        self.cache: Optional[tuple] = None   # (version, findings)

    @property
    def eol(self) -> str:
        return "\r\n" if "\r\n" in self.text else "\n"


class ProtocolError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code, self.message = code, message


class Server:
    def __init__(self, inp=None, out=None, debounce: float = DEBOUNCE_SECONDS):
        self.inp = inp if inp is not None else sys.stdin.buffer
        self.out = out if out is not None else sys.stdout.buffer
        self.debounce = debounce
        self._wlock = threading.Lock()
        self._lock = threading.RLock()
        self._cv = threading.Condition(self._lock)
        self.docs: dict = {}
        self._pending: dict = {}        # uri -> due time (monotonic); newer entries replace older
        self.initialized = False
        self.shutdown = False
        self.stop = False
        self.roots: list = []
        self.trust_config = False
        self.lang = "en"
        self.templates: list = []
        self._cfg_cache: dict = {}
        self._notes: list = []
        self._worker: Optional[threading.Thread] = None

    # ---------------------------------------------------------------- transport
    def send(self, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        with self._wlock:
            try:
                self.out.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
                self.out.flush()
            except (BrokenPipeError, ValueError, OSError):
                self.stop = True

    def respond(self, rid: Any, result: Any) -> None:
        self.send({"jsonrpc": "2.0", "id": rid, "result": result})

    def respond_error(self, rid: Any, code: int, message: str) -> None:
        self.send({"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}})

    def notify(self, method: str, params: Any) -> None:
        self.send({"jsonrpc": "2.0", "method": method, "params": params})

    def _discard(self, n: int) -> None:
        while n > 0:
            chunk = self.inp.read(min(n, 1 << 20))
            if not chunk:
                return
            n -= len(chunk)

    _EOF = object()

    def read_message(self) -> Any:
        """Next message: a decoded JSON value, ``_EOF`` or a ``ProtocolError``.

        Garbage between messages is skipped (the reader re-synchronises on the next
        well-formed header block), so one broken frame never ends the session.
        """
        length: Optional[int] = None
        bad = False
        while True:
            line = self.inp.readline(MAX_HEADER_BYTES)
            if not line:
                return self._EOF
            if not line.endswith(b"\n"):          # over-long header line: drop the rest of it
                while line and not line.endswith(b"\n"):
                    line = self.inp.readline(MAX_HEADER_BYTES)
                bad = True
                continue
            if line in (b"\r\n", b"\n"):
                if length is None and not bad:
                    continue                      # stray blank line
                break
            name, sep, val = line.partition(b":")
            if sep and name.strip().lower() == b"content-length":
                v = val.strip()
                if v.isdigit() and len(v) < 12:
                    length = int(v)
                else:
                    bad = True
        if length is None or bad:
            return ProtocolError(PARSE_ERROR, "invalid or missing Content-Length header")
        if length > MAX_MESSAGE_BYTES:
            self._discard(length)
            return ProtocolError(INVALID_REQUEST, "message too large")
        body = self.inp.read(length) if length else b""
        if len(body) < length:
            return self._EOF
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return ProtocolError(PARSE_ERROR, "invalid JSON")

    # ---------------------------------------------------------------- main loop
    def serve(self) -> int:
        while not self.stop:
            msg = self.read_message()
            if msg is self._EOF:
                break
            if isinstance(msg, ProtocolError):
                self.respond_error(None, msg.code, msg.message)
                continue
            try:
                self.dispatch(msg)
            except ProtocolError as exc:
                is_note = (isinstance(msg, dict) and "id" not in msg
                           and isinstance(msg.get("method"), str))
                if not is_note:               # notifications never get an error response
                    rid = msg.get("id") if isinstance(msg, dict) else None
                    if isinstance(rid, bool) or not isinstance(rid, (int, str)):
                        rid = None
                    self.respond_error(rid, exc.code, exc.message)
            except Exception as exc:  # noqa: BLE001 - a handler bug must not end the session
                _log(f"internal error: {type(exc).__name__}: {exc}")
                if isinstance(msg, dict) and "id" in msg and msg.get("method"):
                    self.respond_error(msg["id"], INTERNAL_ERROR, "internal error")
        with self._cv:
            self.stop = True
            self._cv.notify_all()
        if self._worker is not None:
            self._worker.join(timeout=SCAN_TIME_BUDGET + 2)
        return 0 if self.shutdown else 1

    def dispatch(self, msg: Any) -> None:
        if isinstance(msg, list):
            raise ProtocolError(INVALID_REQUEST, "batch requests are not supported by LSP")
        if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
            if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
                return                            # a response to a server request: ignore
            raise ProtocolError(INVALID_REQUEST, "invalid request")
        method = msg["method"]
        params = msg.get("params")
        if not isinstance(params, dict):
            params = {}
        is_request = "id" in msg
        rid = msg.get("id")
        if is_request and (isinstance(rid, bool) or not isinstance(rid, (int, str))):
            raise ProtocolError(INVALID_REQUEST, "invalid id")

        if method == "exit":
            self.stop = True
            return
        if self.shutdown:
            if is_request:
                raise ProtocolError(INVALID_REQUEST, "server is shut down")
            return
        if method == "initialize":
            if not is_request:
                return
            if self.initialized:
                raise ProtocolError(INVALID_REQUEST, "already initialized")
            self.respond(rid, self.on_initialize(params))
            return
        if not self.initialized:
            if is_request:
                raise ProtocolError(SERVER_NOT_INITIALIZED, "server not initialized")
            return
        handler = {
            "shutdown": self.on_shutdown,
            "textDocument/codeAction": self.on_code_action,
            "textDocument/hover": self.on_hover,
        }.get(method) if is_request else {
            "initialized": self.on_initialized,
            "textDocument/didOpen": self.on_did_open,
            "textDocument/didChange": self.on_did_change,
            "textDocument/didSave": self.on_did_save,
            "textDocument/didClose": self.on_did_close,
        }.get(method)
        if handler is None:
            if is_request:
                if method.startswith("$/"):
                    self.respond(rid, None)
                    return
                raise ProtocolError(METHOD_NOT_FOUND, f"method not found: {method}")
            return                                # unknown notifications are ignored (spec)
        result = handler(params)
        if is_request:
            self.respond(rid, result)

    # ---------------------------------------------------------------- lifecycle
    def on_initialize(self, p: dict) -> dict:
        opts = p.get("initializationOptions")
        opts = opts if isinstance(opts, dict) else {}
        self.trust_config = opts.get("trustRepoConfig") is True
        roots = []
        for wf in p.get("workspaceFolders") or []:
            if isinstance(wf, dict) and isinstance(wf.get("uri"), str):
                roots.append(uri_to_path(wf["uri"]))
        if not roots and isinstance(p.get("rootUri"), str):
            roots.append(uri_to_path(p["rootUri"]))
        if not roots and isinstance(p.get("rootPath"), str):
            roots.append(p["rootPath"])
        self.roots = [os.path.abspath(r) for r in roots if r]
        want = opts.get("lang") if isinstance(opts.get("lang"), str) and opts.get("lang") else \
            (os.environ.get("ZIRH_LANG") or "en")
        try:
            code, _ = i18n.resolve(want)
            i18n.set_language(code)
        except (ValueError, OSError) as exc:
            self._notes.append(f"language {want!r} not available, using English ({exc})")
            code = "en"
            i18n.set_language("en")
        self.lang = code
        self.templates = i18n.localize_templates(load_templates())
        engine.configure(inline_ignore=True, time_budget=SCAN_TIME_BUDGET)
        self.initialized = True
        self._worker = threading.Thread(target=self._worker_loop, name="zirh-scan", daemon=True)
        self._worker.start()
        return {
            "capabilities": {
                "positionEncoding": "utf-16",
                "textDocumentSync": {"openClose": True, "change": 1, "save": {"includeText": True}},
                "codeActionProvider": {"codeActionKinds": ["quickfix", FIX_ALL_KIND]},
                "hoverProvider": True,
            },
            "serverInfo": {"name": "zirh", "version": __version__},
        }

    def on_initialized(self, _p: dict) -> None:
        for n in self._notes:
            self.notify("window/logMessage", {"type": 2, "message": "zirh: " + n})
        self._notes = []

    def on_shutdown(self, _p: dict) -> None:
        self.shutdown = True
        with self._cv:
            self._pending.clear()
            self._cv.notify_all()
        return None

    # ---------------------------------------------------------------- documents
    def _td(self, p: dict) -> dict:
        td = p.get("textDocument")
        if not isinstance(td, dict) or not isinstance(td.get("uri"), str):
            raise ProtocolError(INVALID_PARAMS, "textDocument.uri required")
        return td

    def on_did_open(self, p: dict) -> None:
        td = self._td(p)
        text = td.get("text")
        if not isinstance(text, str):
            return
        ver = td.get("version") if isinstance(td.get("version"), int) else 0
        with self._cv:
            self.docs[td["uri"]] = Document(td["uri"], text, ver, str(td.get("languageId") or ""))
        self._schedule(td["uri"], 0.0)

    def on_did_change(self, p: dict) -> None:
        td = self._td(p)
        changes = p.get("contentChanges")
        with self._cv:
            doc = self.docs.get(td["uri"])
            if doc is None or not isinstance(changes, list):
                return
            text = doc.text
            for ch in changes:
                if isinstance(ch, dict):
                    text = apply_change(text, ch)
            doc.text = text
            doc.version = td.get("version") if isinstance(td.get("version"), int) else doc.version + 1
        self._schedule(td["uri"], self.debounce)

    def on_did_save(self, p: dict) -> None:
        td = self._td(p)
        with self._cv:
            doc = self.docs.get(td["uri"])
            if doc is None:
                return
            if isinstance(p.get("text"), str) and p["text"] != doc.text:
                doc.text = p["text"]
                doc.version += 1
        self._schedule(td["uri"], 0.0)

    def on_did_close(self, p: dict) -> None:
        td = self._td(p)
        with self._cv:
            self.docs.pop(td["uri"], None)
            self._pending.pop(td["uri"], None)     # cancels a scheduled scan
        self.notify("textDocument/publishDiagnostics", {"uri": td["uri"], "diagnostics": []})

    # ---------------------------------------------------------------- scheduling
    def _schedule(self, uri: str, delay: float) -> None:
        with self._cv:
            self._pending[uri] = time.monotonic() + delay   # replaces (cancels) an older timer
            self._cv.notify_all()

    def _worker_loop(self) -> None:
        while True:
            with self._cv:
                while True:
                    if self.stop or self.shutdown:
                        return
                    if not self._pending:
                        self._cv.wait()
                        continue
                    uri, due = min(self._pending.items(), key=lambda kv: kv[1])
                    wait = due - time.monotonic()
                    if wait > 0:
                        self._cv.wait(wait)
                        continue
                    del self._pending[uri]
                    doc = self.docs.get(uri)
                    snap = (doc.text, doc.version) if doc else None
                    break
            if snap is None:
                continue
            try:
                diags = self.diagnostics(uri, snap[0], snap[1])
            except Exception as exc:  # noqa: BLE001
                _log(f"scan failed: {type(exc).__name__}: {exc}")
                diags = []
            with self._cv:
                cur = self.docs.get(uri)
                if cur is None or cur.version != snap[1]:
                    continue                       # stale: the document changed or was closed
            self.notify("textDocument/publishDiagnostics",
                        {"uri": uri, "version": snap[1], "diagnostics": diags})

    # ---------------------------------------------------------------- scanning
    def _rel(self, doc_uri: str, language_id: str = "") -> tuple:
        """(rel path for classification, absolute path or None, workspace root or None)."""
        path = uri_to_path(doc_uri)
        if path is None:
            name = unquote(urlparse(doc_uri).path).replace("\\", "/") or "untitled"
            base = name.rsplit("/", 1)[-1]
            if "." not in base:
                ext = _LANG_EXT.get(language_id)
                if ext:
                    name += ext
                elif ext == "":
                    name = "Dockerfile"
            return name.lstrip("/"), None, None
        ap = os.path.abspath(path)
        best = None
        for r in self.roots:
            try:
                if os.path.commonpath([os.path.normcase(r), os.path.normcase(ap)]) == os.path.normcase(r):
                    if best is None or len(r) > len(best):
                        best = r
            except ValueError:
                continue
        if best:
            return os.path.relpath(ap, best).replace(os.sep, "/"), ap, best
        return ap.replace(os.sep, "/"), ap, None

    def _context(self, root: Optional[str]) -> tuple:
        """(templates, config) for a workspace root. Config only when the workspace is trusted."""
        if not (self.trust_config and root):
            return self.templates, None
        stamp = []
        for n in (".zirh.yml", ".zirh.yaml"):
            try:
                stamp.append(os.stat(os.path.join(root, n)).st_mtime_ns)
            except OSError:
                stamp.append(None)
        hit = self._cfg_cache.get(root)
        if hit and hit[0] == stamp:
            return hit[1], hit[2]
        templates, cfg = self.templates, None
        try:
            cfg = load_config(None, [root], repo_config=True)
            if cfg.source is None:
                cfg = None
            else:
                from dataclasses import replace
                templates = self.templates
                if cfg.templates:
                    extra = i18n.localize_templates(load_templates(cfg.templates, builtin=False))
                    templates = templates + extra
                if cfg.disable:
                    templates = [t for t in templates if t.id not in set(cfg.disable)]
                if cfg.severity_overrides:
                    templates = [replace(t, severity=cfg.severity_overrides.get(t.id, t.severity))
                                 for t in templates]
        except Exception as exc:  # noqa: BLE001 - a broken config must not break the editor
            _log(f"ignoring .zirh.yml in {root}: {exc}")
            templates, cfg = self.templates, None
        self._cfg_cache[root] = (stamp, templates, cfg)
        return templates, cfg

    def scan(self, doc: Document, text: str, version: int) -> list:
        """Findings for one document snapshot, after config / test-path handling."""
        rel, ap, root = self._rel(doc.uri, doc.language_id)
        if len(text) > MAX_DOC_CHARS:
            return []
        templates, cfg = self._context(root)
        if cfg is not None and cfg.exclude and _excluded(rel, cfg.exclude):
            return []
        target = make_target(rel, text, ap, rel)
        found = scan_target(target, templates)
        for msg in target.scan_errors:
            _log(f"{rel}: {msg}")
        floor = SEV_RANK.get((cfg.min_severity if cfg else None) or "info", 0)
        tp = (cfg.test_paths if cfg else None) or "demote"
        out = []
        for f in found:
            if f.context == "test" and tp != "keep":
                if tp == "skip":
                    continue
                if SEV_RANK[f.severity] > SEV_RANK["low"]:
                    f.severity = "low"
            if SEV_RANK[f.severity] >= floor:
                out.append(f)
        return sort_findings(out)

    def findings(self, doc: Document) -> list:
        with self._lock:
            text, ver = doc.text, doc.version
            if doc.cache and doc.cache[0] == ver:
                return doc.cache[1]
        res = self.scan(doc, text, ver)
        with self._lock:
            if doc.version == ver:
                doc.cache = (ver, res)
        return res

    def diagnostics(self, uri: str, text: str, version: int) -> list:
        known = self.docs.get(uri)
        doc = Document(uri, text, version, known.language_id if known else "")
        found = self.scan(doc, text, version)
        with self._lock:
            cur = self.docs.get(uri)
            if cur is not None and cur.version == version:
                cur.cache = (version, found)
        lines = _split_lines(text)
        return [_diagnostic(f, lines) for f in found[:MAX_DIAGNOSTICS]]

    # ---------------------------------------------------------------- code actions
    def _doc_for(self, p: dict) -> Document:
        td = self._td(p)
        with self._lock:
            doc = self.docs.get(td["uri"])
        if doc is None:
            raise ProtocolError(INVALID_PARAMS, "document is not open")
        return doc

    def _single_fix(self, doc: Document, f, templates: list) -> Optional[tuple]:
        """Verified fix for one finding: (new_text) or None. Same acceptance rule as ``zirh fix``."""
        fixer = FIXERS.get(f.template_id)
        if fixer is None:
            return None
        text = doc.text
        rel, ap, _root = self._rel(doc.uri, doc.language_id)
        d = Doc(text)
        try:
            ok = fixer(d, f.line - 1, f)
        except Exception:  # noqa: BLE001
            return None
        if not ok:
            return None
        new = d.text()
        if new == text:
            return None
        before = Counter(x.template_id for x in scan_target(make_target(rel, text, ap, rel), templates))
        after = Counter(x.template_id for x in scan_target(make_target(rel, new, ap, rel), templates))
        if after[f.template_id] < before[f.template_id] and all(after[k] <= before[k] for k in after):
            return (new,)
        return None

    def on_code_action(self, p: dict) -> list:
        doc = self._doc_for(p)
        ctx = p.get("context") if isinstance(p.get("context"), dict) else {}
        only = ctx.get("only") if isinstance(ctx.get("only"), list) else None
        rng = p.get("range") if isinstance(p.get("range"), dict) else {}
        try:
            l0 = int(rng["start"]["line"])
            l1 = int(rng["end"]["line"])
        except (KeyError, TypeError, ValueError):
            l0 = l1 = 0
        if l1 < l0:
            l0, l1 = l1, l0
        wanted = {d.get("code") for d in (ctx.get("diagnostics") or [])
                  if isinstance(d, dict) and d.get("source") == "zirh"}

        def allowed(kind: str) -> bool:
            return only is None or any(isinstance(o, str) and (kind == o or kind.startswith(o + "."))
                                       for o in only)

        T = _TEXT.get(self.lang, _TEXT["en"])
        rel, ap, root = self._rel(doc.uri, doc.language_id)
        templates, _cfg = self._context(root)
        lines = _split_lines(doc.text)
        actions: list = []
        found = self.findings(doc)
        hits = [f for f in found if l0 <= f.line - 1 <= l1 and (not wanted or f.template_id in wanted)]
        for f in hits:
            diag = _diagnostic(f, lines)
            if allowed("quickfix"):
                res = self._single_fix(doc, f, templates)
                if res:
                    actions.append({
                        "title": T["fix"].format(id=f.template_id), "kind": "quickfix",
                        "diagnostics": [diag], "isPreferred": True,
                        "edit": {"changes": {doc.uri: _text_edits(doc.text, res[0])}},
                    })
                ign = self._ignore_edit(doc, f, lines)
                if ign:
                    actions.append({
                        "title": T["ignore"].format(id=f.template_id), "kind": "quickfix",
                        "diagnostics": [diag], "edit": {"changes": {doc.uri: [ign]}},
                    })
        if allowed(FIX_ALL_KIND):
            fixable = [f for f in found if f.template_id in FIXERS]
            if len(fixable) >= 2 or (only is not None and fixable):
                ff = FileFix(rel, ap or "", doc.text, False)
                try:
                    fix_file(ff, rel, templates)
                except Exception as exc:  # noqa: BLE001
                    _log(f"fix-all failed: {type(exc).__name__}: {exc}")
                if ff.applied and ff.text != doc.text:
                    actions.append({"title": T["fixall"], "kind": FIX_ALL_KIND,
                                    "edit": {"changes": {doc.uri: _text_edits(doc.text, ff.text)}}})
        return actions

    def _ignore_edit(self, doc: Document, f, lines: list) -> Optional[dict]:
        if _NO_IGNORE_TAGS & set(f.tags):
            return None
        rel, _ap, _root = self._rel(doc.uri, doc.language_id)
        style = _comment_style(rel)
        if style is None or not (1 <= f.line <= len(lines)):
            return None
        src = lines[f.line - 1]
        indent = src[:len(src) - len(src.lstrip())]
        body = f"zirh-ignore: {f.template_id}"
        text = {"#": f"# {body}", "//": f"// {body}", "--": f"-- {body}",
                "html": f"<!-- {body} -->"}[style]
        pos = {"line": f.line - 1, "character": 0}
        return {"range": {"start": pos, "end": pos}, "newText": f"{indent}{text}{doc.eol}"}

    # ---------------------------------------------------------------- hover
    def on_hover(self, p: dict) -> Optional[dict]:
        doc = self._doc_for(p)
        pos = p.get("position") if isinstance(p.get("position"), dict) else {}
        try:
            line, col = int(pos["line"]), int(pos["character"])
        except (KeyError, TypeError, ValueError):
            return None
        lines = _split_lines(doc.text)
        parts, rng = [], None
        T = _TEXT.get(self.lang, _TEXT["en"])
        for f in self.findings(doc):
            if f.line - 1 != line:
                continue
            r = _range(f.line - 1, lines)
            if not (r["start"]["character"] <= col <= r["end"]["character"]):
                continue
            rng = rng or r
            md = [f"**{_md(f.name)}** (`{f.template_id}`, {f.severity})", ""]
            if f.description:
                md += [_md(_flat(f.description)), ""]
            if f.remediation:
                md += [f"**{i18n.tr('html.fix')}:** {_md(_flat(f.remediation))}", ""]
            refs = [x for x in f.references if isinstance(x, str) and x.startswith(("http://", "https://"))]
            if f.cwe:
                md.append(f"{f.cwe}")
            if refs:
                md.append(f"{T['refs']}: " + ", ".join(f"<{u}>" for u in refs[:5]))
            parts.append("\n".join(md).strip())
        if not parts:
            return None
        return {"contents": {"kind": "markdown", "value": "\n\n---\n\n".join(parts)}, "range": rng}


# -------------------------------------------------------------------- helpers
def _split_lines(text: str) -> list:
    return [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]


def _range(line0: int, lines: list) -> dict:
    line0 = max(0, min(line0, len(lines) - 1))
    s = lines[line0]
    stripped = s.lstrip()
    start = u16(s[:len(s) - len(stripped)])
    end = u16(s.rstrip())
    if end < start:
        end = start
    return {"start": {"line": line0, "character": start}, "end": {"line": line0, "character": end}}


def _flat(s: str) -> str:
    return " ".join(str(s).split())


_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>#|])")


def _md(s: str) -> str:
    return _MD_SPECIAL.sub(r"\\\1", s)


def _diagnostic(f, lines: list) -> dict:
    msg = _flat(f.name)
    if f.remediation:
        msg += f"\n{i18n.tr('fix')} {_flat(f.remediation)}"
    d: dict = {
        "range": _range(f.line - 1, lines),
        "severity": SEVERITY_MAP.get(f.severity, 3),
        "code": f.template_id,
        "source": "zirh",
        "message": msg[:2000],
        "data": {"fingerprint": f.fingerprint, "severity": f.severity},
    }
    href = next((r for r in f.references if isinstance(r, str) and r.startswith(("http://", "https://"))), None)
    if href:
        d["codeDescription"] = {"href": href}
    return d


def _comment_style(rel: str) -> Optional[str]:
    name = rel.rsplit("/", 1)[-1].lower()
    ext = os.path.splitext(name)[1]
    if name.startswith(_HASH_NAMES) or ext in _HASH_EXT:
        return "#"
    if ext in _SLASH_EXT:
        return "//"
    if ext in _HTML_EXT:
        return "html"
    if ext == ".sql":
        return "--"
    return None


def _text_edits(old: str, new: str) -> list:
    """Minimal line-range TextEdit list turning ``old`` into ``new``."""
    a, b = old.split("\n"), new.split("\n")
    p = 0
    while p < len(a) and p < len(b) and a[p] == b[p]:
        p += 1
    s = 0
    while s < len(a) - p and s < len(b) - p and a[len(a) - 1 - s] == b[len(b) - 1 - s]:
        s += 1
    if p == len(a) == len(b):
        return []
    if s >= 1:
        end = {"line": len(a) - s, "character": 0}
        text = "".join(ln + "\n" for ln in b[p:len(b) - s])
    else:                                          # change reaches the last line
        end = {"line": len(a) - 1, "character": u16(a[-1])}
        text = "\n".join(b[p:])
    return [{"range": {"start": {"line": p, "character": 0}, "end": end}, "newText": text}]


# -------------------------------------------------------------------- entry
def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="zirh lsp",
        description="Zirh language server (LSP 3.17 over stdio). Read-only: publishes "
                    "diagnostics, quick-fixes and hovers; never writes files or uses the network.")
    ap.add_argument("--stdio", action="store_true", help="accepted for editor compatibility (default)")
    ap.add_argument("--version", action="version", version=f"zirh-lsp {__version__}")
    ap.parse_args(argv)
    # Protocol bytes go to the real stdout; anything else that prints must not corrupt it.
    out = sys.stdout.buffer
    inp = sys.stdin.buffer
    sys.stdout = sys.stderr
    try:
        return Server(inp, out).serve()
    except (KeyboardInterrupt, BrokenPipeError):
        return 0


if __name__ == "__main__":
    sys.exit(main())
