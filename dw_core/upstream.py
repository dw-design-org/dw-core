"""Upstream MCP client (stdio child process and Streamable HTTP), standard library only.

Security properties:
- `resolve_ref()` enforces permissions `0600` (no group/other bits) on `file:` secret files;
- `UpstreamStdio` isolates environment to `ENV_ALLOWLIST` plus explicit policy `env` entries; bounded restart
  recovery on unexpected mid-session crash (max 2 restarts within 60s);
- `UpstreamHttp` talks `http.client` directly (no environment proxy, redirects never followed), enforces TLS 1.2+
  with full hostname verification (supporting `tls_server_name`), isolates `ca_file` errors as `UpstreamError`,
  locks `Mcp-Session-Id`, and handles HTTP 404 session expiration recovery once. Connections are kept alive in a
  small pool (V0.1.2): an idle connection the server has closed is discarded before use, and a `tools/call` is
  never sent twice.
"""

from __future__ import annotations

import http.client
import itertools
import json
import os
import queue
import select
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
from collections import deque
from pathlib import Path
from typing import Any

from dw_core import __version__
from dw_core.policy import ServerPolicy

REQUESTED_PROTOCOL = "2025-06-18"
MAX_LINE = 8 * 1024 * 1024
MAX_HTTP_RESPONSE = 16 * 1024 * 1024
MAX_TOOL_PAGES = 50
MAX_TOOLS = 1000
MAX_RESTARTS_PER_WINDOW = 2
RESTART_WINDOW_S = 60.0
ENV_ALLOWLIST = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR", "SYSTEMROOT")


class UpstreamError(RuntimeError):
    """Upstream failure (startup, protocol, timeout, TLS, JSON-RPC error)."""


def resolve_ref(ref: str) -> str:
    """Resolve `env:NAME` or `file:/path` (file permissions must have mode & 0o077 == 0)."""
    if ref.startswith("env:"):
        name = ref[4:]
        value = os.environ.get(name)
        if not value:
            raise UpstreamError(f"environment variable {name} is missing or empty")
        return value
    if ref.startswith("file:"):
        path = Path(ref[5:]).expanduser()
        try:
            st = path.stat()
        except OSError as exc:
            raise UpstreamError(f"cannot stat secret file {path}: {exc.strerror}") from None
        if st.st_mode & 0o077:
            raise UpstreamError(f"secret file {path} is too permissive (chmod 600 required)")
        try:
            return path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise UpstreamError(f"cannot read secret file {path}: {exc.strerror}") from None
    raise UpstreamError("invalid credential reference")


class _Upstream:
    def __init__(self, name: str, timeout_s: float) -> None:
        self.name = name
        self.timeout_s = timeout_s
        self.protocol: str | None = None
        self.server_info: dict[str, Any] = {}
        self.generation: int = 0
        self.tools_dirty: bool = False
        self._ids = itertools.count(1)

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        raise NotImplementedError

    def start(self) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass

    def _initialize(self) -> None:
        res = self._request("initialize", {
            "protocolVersion": REQUESTED_PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": "dw-core", "version": __version__},
        })
        proto = res.get("protocolVersion")
        if not isinstance(proto, str) or not proto:
            raise UpstreamError(f"[{self.name}] `initialize` response missing protocolVersion")
        self.protocol = proto
        self.server_info = res.get("serverInfo") if isinstance(res.get("serverInfo"), dict) else {}
        if not isinstance((res.get("capabilities") or {}).get("tools"), dict):
            raise UpstreamError(f"[{self.name}] server does not advertise tools capability")
        self._notify("notifications/initialized", {})

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_TOOL_PAGES):
            res = self._request("tools/list", {"cursor": cursor} if cursor else {})
            page = res.get("tools")
            if not isinstance(page, list):
                raise UpstreamError(f"[{self.name}] `tools/list` response missing tools list")
            tools.extend(t for t in page if isinstance(t, dict) and isinstance(t.get("name"), str))
            if len(tools) > MAX_TOOLS:
                raise UpstreamError(f"[{self.name}] server exceeds {MAX_TOOLS} tools")
            cursor = res.get("nextCursor")
            if not cursor:
                return tools
        raise UpstreamError(f"[{self.name}] `tools/list` pagination exceeded {MAX_TOOL_PAGES} pages")

    def call_tool(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._request("tools/call", {"name": tool, "arguments": arguments})

    def _unwrap_result(self, message: dict[str, Any], method: str) -> dict[str, Any]:
        if "error" in message:
            err = message.get("error") if isinstance(message.get("error"), dict) else {}
            raise UpstreamError(f"[{self.name}] {method}: error {err.get('code')} {str(err.get('message'))[:200]}")
        res = message.get("result")
        if not isinstance(res, dict):
            raise UpstreamError(f"[{self.name}] {method}: response missing result")
        return res


def _client_reply(message: dict[str, Any]) -> dict[str, Any]:
    if message.get("method") == "ping":
        return {"jsonrpc": "2.0", "id": message["id"], "result": {}}
    return {"jsonrpc": "2.0", "id": message["id"],
            "error": {"code": -32601, "message": "not supported by DW Core"}}


class UpstreamStdio(_Upstream):
    """Child MCP server over stdio, line-delimited JSON-RPC, with bounded restart recovery."""

    def __init__(self, name: str, command: list[str] | tuple[str, ...], env: dict[str, str],
                 timeout_s: float = 60.0) -> None:
        super().__init__(name, timeout_s)
        self.command = list(command)
        self.env = env
        self.proc: subprocess.Popen[bytes] | None = None
        self._pending: dict[int, queue.Queue] = {}
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._restart_times: deque[float] = deque(maxlen=MAX_RESTARTS_PER_WINDOW + 1)
        self.stderr_tail: deque[str] = deque(maxlen=40)

    def start(self) -> None:
        with self._lifecycle_lock:
            self._spawn_locked()

    def _spawn_locked(self) -> None:
        try:
            self.proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=self.env, bufsize=0,
            )
        except OSError as exc:
            raise UpstreamError(f"[{self.name}] cannot launch '{self.command[0]}': {exc.strerror}") from None
        proc = self.proc
        threading.Thread(target=self._read_loop, args=(proc,), name=f"upstream-{self.name}", daemon=True).start()
        threading.Thread(target=self._read_stderr, args=(proc,), name=f"upstream-{self.name}-err", daemon=True).start()
        try:
            self._initialize()
            self.generation += 1
            self.tools_dirty = False
        except UpstreamError as exc:
            self._close_proc_locked()
            tail = " | ".join(line for line in list(self.stderr_tail)[-3:] if line.strip())[:400]
            raise UpstreamError(f"{exc}{f' — stderr: {tail}' if tail else ''}") from None
        except Exception:
            self._close_proc_locked()
            raise

    def _ensure_alive(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            return
        with self._lifecycle_lock:
            if self.proc is not None and self.proc.poll() is None:
                return
            now = time.monotonic()
            recent = [t for t in self._restart_times if now - t < RESTART_WINDOW_S]
            if len(recent) >= MAX_RESTARTS_PER_WINDOW:
                raise UpstreamError(f"[{self.name}] upstream process crashed repeatedly (restart limit reached)")
            self._restart_times.clear()
            self._restart_times.extend(recent)
            self._restart_times.append(now)
            self._close_proc_locked()
            self._spawn_locked()

    def _read_loop(self, proc: subprocess.Popen[bytes]) -> None:
        assert proc.stdout is not None
        stream = proc.stdout
        while True:
            line = stream.readline(MAX_LINE + 1)
            if not line:
                break
            if len(line) > MAX_LINE:
                self.stderr_tail.append("dw-core: upstream message exceeded max size, killing process")
                proc.kill()
                break
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            if "method" in msg and "id" in msg:
                try:
                    self._send(_client_reply(msg), proc=proc)
                except UpstreamError:
                    break
            elif "id" in msg and "method" not in msg:
                with self._lock:
                    q = self._pending.pop(msg["id"], None) if isinstance(msg["id"], int) else None
                if q is not None:
                    q.put(msg)
            elif msg.get("method") == "notifications/tools/list_changed" and "id" not in msg:
                self.tools_dirty = True
        with self._lock:
            for q in self._pending.values():
                q.put(None)
            self._pending.clear()

    def _read_stderr(self, proc: subprocess.Popen[bytes]) -> None:
        assert proc.stderr is not None
        stream = proc.stderr
        for line in iter(lambda: stream.readline(4096), b""):
            self.stderr_tail.append(line.decode("utf-8", "replace").rstrip())

    def _send(self, message: dict[str, Any], *, proc: subprocess.Popen[bytes] | None = None) -> None:
        target = proc or self.proc
        if target is None or target.stdin is None or target.poll() is not None:
            raise UpstreamError(f"[{self.name}] upstream process stopped")
        data = (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")
        with self._write_lock:
            try:
                target.stdin.write(data)
                target.stdin.flush()
            except OSError:
                raise UpstreamError(f"[{self.name}] upstream process stopped") from None

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method != "initialize":
            self._ensure_alive()
        rid = next(self._ids)
        q: queue.Queue = queue.Queue(maxsize=1)
        with self._lock:
            self._pending[rid] = q
        try:
            self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
            try:
                msg = q.get(timeout=self.timeout_s)
            except queue.Empty:
                raise UpstreamError(f"[{self.name}] {method}: timed out after {self.timeout_s:g}s") from None
        finally:
            with self._lock:
                self._pending.pop(rid, None)
        if msg is None:
            code = self.proc.poll() if self.proc else None
            raise UpstreamError(f"[{self.name}] upstream process exited (code {code})")
        return self._unwrap_result(msg, method)

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def _close_proc_locked(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
            proc.wait(timeout=3)

    def close(self) -> None:
        with self._lifecycle_lock:
            self._close_proc_locked()


POOL_MAX_IDLE = 32  # idle keep-alive connections kept per upstream (>= expected concurrency)
POOL_IDLE_S = 30.0  # an idle connection older than this is closed instead of reused
_RETRYABLE_ON_REUSE = (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError,
                       ConnectionAbortedError, ssl.SSLEOFError)


class _NamedTlsConnection(http.client.HTTPSConnection):
    tls_name = ""

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.tls_name)


def _dropped(conn: http.client.HTTPConnection) -> bool:
    """True if the peer closed (or wrote unsolicited bytes on) an idle keep-alive connection."""
    sock = conn.sock
    if sock is None:
        return True
    try:
        if isinstance(sock, ssl.SSLSocket) and sock.pending():
            return True
        readable, _, _ = select.select([sock], [], [], 0)
    except (OSError, ValueError):
        return True
    return bool(readable)


class _PooledResponse:
    """An `HTTPResponse` that gives its connection back to the pool once the body was read to the end."""

    def __init__(self, owner: UpstreamHttp, conn: http.client.HTTPConnection,
                 resp: http.client.HTTPResponse) -> None:
        self._owner = owner
        self._conn = conn
        self._resp = resp
        self.status = resp.status
        self.headers = resp.headers

    def read(self, amt: int | None = None) -> bytes:
        return self._resp.read(amt)

    def readline(self, limit: int = -1) -> bytes:
        return self._resp.readline(limit)

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is None:
            return
        # Reusable only if the body was read to the end (or is empty) and keep-alive was agreed.
        reusable = (self._resp.isclosed() or self._resp.length == 0) and not self._resp.will_close
        self._resp.close()
        if reusable:
            self._owner._release(conn)
        else:
            conn.close()

    def __enter__(self) -> _PooledResponse:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class UpstreamHttp(_Upstream):
    """Streamable HTTP MCP client (JSON or SSE), no proxy/redirects, TLS 1.2+, session recovery on 404."""

    def __init__(
        self,
        name: str,
        url: str,
        token: str | None = None,
        ca_file: str | None = None,
        timeout_s: float = 60.0,
        tls_server_name: str | None = None,
    ) -> None:
        super().__init__(name, timeout_s)
        self.url = url
        self._token = token
        self.session: str | None = None
        self._session_lock = threading.Lock()
        parts = urllib.parse.urlsplit(url)
        try:
            port = parts.port
        except ValueError:
            raise UpstreamError(f"[{name}] invalid upstream URL port") from None
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise UpstreamError(f"[{name}] invalid upstream URL")
        context: ssl.SSLContext | None = None
        if parts.scheme == "https":
            try:
                context = ssl.create_default_context(cafile=ca_file)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.options |= ssl.OP_NO_COMPRESSION
            except (OSError, ssl.SSLError) as exc:
                raise UpstreamError(f"[{name}] invalid TLS / ca_file configuration: {exc}") from None
        self._scheme = parts.scheme
        self._host = parts.hostname
        self._port = port
        self._target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        self._context = context
        self._tls_name = tls_server_name
        self._idle: deque[tuple[http.client.HTTPConnection, float]] = deque()
        self._pool_lock = threading.Lock()

    # ------------------------------------------------------------------ connection pool
    def _new_conn(self) -> http.client.HTTPConnection:
        if self._scheme == "http":
            return http.client.HTTPConnection(self._host, self._port, timeout=self.timeout_s)
        if self._tls_name:
            conn = _NamedTlsConnection(self._host, self._port, timeout=self.timeout_s, context=self._context)
            conn.tls_name = self._tls_name
            return conn
        return http.client.HTTPSConnection(self._host, self._port, timeout=self.timeout_s, context=self._context)

    @staticmethod
    def _quick_ack(conn: http.client.HTTPConnection) -> None:
        """Acknowledge the response's first segment at once (Linux `TCP_QUICKACK`).

        Many MCP servers (Python `http.server` among them) write headers and body separately without
        `TCP_NODELAY`: on a kept-alive connection, Nagle then holds the body until our delayed ACK, ~40 ms per
        call (measured on DW Core, 2026-12-11). `TCP_NODELAY` on our side covers our own writes.
        """
        sock = conn.sock
        if sock is None:
            return
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if hasattr(socket, "TCP_QUICKACK"):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        except OSError:
            pass

    def _acquire(self) -> tuple[http.client.HTTPConnection, bool]:
        now = time.monotonic()
        while True:
            with self._pool_lock:
                if not self._idle:
                    break
                conn, since = self._idle.pop()  # most recently used first
            if now - since <= POOL_IDLE_S and not _dropped(conn):  # checked outside the lock
                return conn, True
            conn.close()
        return self._new_conn(), False

    def _release(self, conn: http.client.HTTPConnection) -> None:
        with self._pool_lock:
            if len(self._idle) < POOL_MAX_IDLE:
                self._idle.append((conn, time.monotonic()))
                return
        conn.close()

    def close(self) -> None:
        with self._pool_lock:
            idle, self._idle = list(self._idle), deque()
        for conn, _ in idle:
            conn.close()

    def start(self) -> None:
        self._initialize()
        self.generation += 1
        self.tools_dirty = False

    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self._token:
            h["Authorization"] = f"Bearer {self._token}"
        if self.protocol:
            h["MCP-Protocol-Version"] = self.protocol
        with self._session_lock:
            if self.session:
                h["Mcp-Session-Id"] = self.session
        return h

    def _send(self, body: bytes, headers: dict[str, str], *, replayable: bool) -> tuple[Any, Any]:
        """POST once; on a reused connection the peer dropped meanwhile, retry on a new one only if `replayable`."""
        while True:
            conn, reused = self._acquire()
            try:
                conn.request("POST", self._target, body=body, headers=headers)
                self._quick_ack(conn)  # re-armed per request: the kernel leaves quick-ACK mode on its own
                return conn, conn.getresponse()
            except _RETRYABLE_ON_REUSE:
                conn.close()
                if reused and replayable:
                    continue
                raise
            except BaseException:
                conn.close()
                raise

    def _post(self, message: dict[str, Any]) -> tuple[int, str, Any]:
        body = json.dumps(message, ensure_ascii=False).encode("utf-8")
        headers = self._headers()
        headers["User-Agent"] = f"dw-core/{__version__}"
        # Never replay a tool call: the upstream may have executed it before dropping the connection.
        replayable = message.get("method") != "tools/call"
        try:
            conn, raw = self._send(body, headers, replayable=replayable)
        except (OSError, http.client.HTTPException) as exc:
            raise UpstreamError(f"[{self.name}] unreachable: {str(exc)[:200]}") from None
        resp = _PooledResponse(self, conn, raw)
        if not 200 <= raw.status < 300:
            resp.close()  # the body is not read: reused only if it was empty
            if raw.status == 404 and message.get("method") != "initialize":
                raise _SessionExpiredError(f"[{self.name}] HTTP 404 session expired")
            hint = " (missing, invalid, or insufficient token)" if raw.status in (401, 403) else ""
            raise UpstreamError(f"[{self.name}] HTTP {raw.status}{hint}")
        session = raw.headers.get("Mcp-Session-Id")
        if session and message.get("method") == "initialize":
            with self._session_lock:
                self.session = session[:256]
        ctype = (raw.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        return raw.status, ctype, resp

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        try:
            return self._do_request(method, params)
        except _SessionExpiredError:
            if method == "initialize":
                raise UpstreamError(f"[{self.name}] HTTP 404 on initialize") from None
            with self._session_lock:
                self.session = None
            self._initialize()
            self.generation += 1
            self.tools_dirty = True
            return self._do_request(method, params)

    def _do_request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        rid = next(self._ids)
        status, ctype, resp = self._post({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        with resp:
            if ctype == "text/event-stream":
                msg = self._read_sse(resp, rid)
            elif ctype == "application/json":
                raw = resp.read(MAX_HTTP_RESPONSE + 1)
                if len(raw) > MAX_HTTP_RESPONSE:
                    raise UpstreamError(f"[{self.name}] response too large")
                try:
                    msg = json.loads(raw)
                except ValueError:
                    raise UpstreamError(f"[{self.name}] invalid JSON response") from None
            else:
                raise UpstreamError(f"[{self.name}] {method}: unexpected Content-Type '{ctype or '?'}' (HTTP {status})")
        if not isinstance(msg, dict) or msg.get("id") != rid:
            raise UpstreamError(f"[{self.name}] {method}: response id mismatch")
        return self._unwrap_result(msg, method)

    def _read_sse(self, resp: Any, rid: int) -> dict[str, Any] | None:
        read_bytes = 0
        data_lines: list[str] = []
        for raw in iter(lambda: resp.readline(MAX_LINE + 1), b""):
            read_bytes += len(raw)
            if read_bytes > MAX_HTTP_RESPONSE or len(raw) > MAX_LINE:
                raise UpstreamError(f"[{self.name}] SSE stream too large")
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
                continue
            if line or not data_lines:
                continue
            try:
                msg = json.loads("\n".join(data_lines))
            except ValueError:
                msg = None
            data_lines = []
            if not isinstance(msg, dict):
                continue
            if msg.get("id") == rid and "method" not in msg:
                return msg
            if msg.get("method") == "notifications/tools/list_changed" and "id" not in msg:
                self.tools_dirty = True
                continue
            if "method" in msg and "id" in msg:
                self._post(_client_reply(msg))[2].close()
        raise UpstreamError(f"[{self.name}] SSE stream closed without response")

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        status, _, resp = self._post({"jsonrpc": "2.0", "method": method, "params": params})
        resp.close()
        if status not in (200, 202, 204):
            raise UpstreamError(f"[{self.name}] notification {method}: HTTP {status}")


class _SessionExpiredError(UpstreamError):
    pass


def create_upstream(server: ServerPolicy) -> _Upstream:
    if server.transport == "stdio":
        env = {k: os.environ[k] for k in ENV_ALLOWLIST if k in os.environ}
        for name, ref in server.env:
            env[name] = resolve_ref(ref)
        return UpstreamStdio(server.name, server.command, env, server.timeout_s)
    token = resolve_ref(server.credentials) if server.credentials else None
    return UpstreamHttp(
        server.name, server.url or "", token, server.ca_file, server.timeout_s, server.tls_server_name,
    )
