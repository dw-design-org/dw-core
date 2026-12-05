"""DW Approve local web/mobile approval UI (A2, ADR-30).

Security properties:
- Built on `dw_mcp_guard.BoundedThreadingHTTPServer` & `build_tls_context` (non-blocking TLS handshake,
  connection caps, socket timeouts);
- Local accounts hashed with scrypt + constant-time comparison + dummy hash anti-enumeration;
- Session stores password-hash digest so rotating a password immediately revokes active sessions;
- `--trusted-proxies` aware rate limiting per `(real_ip, account)` and per `real_ip`;
- Strict CSP (`default-src 'none'`, no JS), CSRF token per session, `HttpOnly; SameSite=Strict; Secure`;
- Displays DW Core-synthesized CaMeL-lite provenance and explicit WYSIWYS warning if arguments were truncated.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from dw_core.guard import load_guard
from dw_core.ledger import APPROVED, DENIED, PENDING, Ledger, RequestError

_g = load_guard()
BoundedThreadingHTTPServer = _g.BoundedThreadingHTTPServer
build_tls_context = _g.build_tls_context
extract_client_ip = _g.extract_client_ip
parse_trusted_proxies = _g.parse_trusted_proxies

SESSION_TTL_S = 12 * 3600
MAX_FAILURES = 5
FAILURE_WINDOW_S = 300
MAX_BODY = 16 * 1024
_ACCOUNT_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
_ROLE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_SCRYPT = {"n": 2**15, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024}
_MAX_CONCURRENT_SCRYPT = threading.BoundedSemaphore(4)

CONSEQUENCES = {
    "write": "modifies data (create or update)",
    "destructive": "deletes or overwrites data, often irreversibly",
    "egress": "sends data outside the organization",
    "unknown": "unclassified tool: unknown effect — verify carefully before approving",
    "read": "read-only",
}


@dataclass(frozen=True)
class Account:
    name: str
    roles: frozenset[str]
    hash: str

    @property
    def hash_digest(self) -> str:
        return hashlib.sha256(self.hash.encode("utf-8")).hexdigest()[:16]

    def can_decide(self, required_role: str | None) -> bool:
        return required_role is None or required_role in self.roles or "*" in self.roles


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode("utf-8"), salt=salt, dklen=32, **_SCRYPT)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        kind, salt_b64, expected_b64 = stored.split("$")
        if kind != "scrypt":
            return False
        h = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt_b64), dklen=32, **_SCRYPT)
        return hmac.compare_digest(h, base64.b64decode(expected_b64))
    except (ValueError, TypeError):
        return False


_DUMMY_HASH = hash_password(secrets.token_hex(16))


def read_accounts(path: str | Path) -> dict[str, Account]:
    p = Path(path)
    if p.stat().st_mode & 0o077:
        raise PermissionError(f"{p} is readable by others: chmod 600 {p}")
    accounts: dict[str, Account] = {}
    for lineno, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) != 3 or not _ACCOUNT_NAME.fullmatch(parts[0]):
            raise ValueError(f"{p}:{lineno}: invalid line (expected name:roles:scrypt$...)")
        roles = frozenset(r for r in parts[1].split(",") if r)
        if any(r != "*" and not _ROLE.fullmatch(r) for r in roles):
            raise ValueError(f"{p}:{lineno}: invalid role")
        accounts[parts[0]] = Account(parts[0], roles, parts[2])
    return accounts


def write_account(path: str | Path, name: str, roles: list[str], password: str) -> None:
    if not _ACCOUNT_NAME.fullmatch(name):
        raise ValueError("account name: 1..64 chars from A-Z a-z 0-9 . _ -")
    if any(r != "*" and not _ROLE.fullmatch(r) for r in roles):
        raise ValueError("role: 1..64 chars from A-Z a-z 0-9 . _ -")
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lines = []
    if p.exists():
        lines = [l for l in p.read_text(encoding="utf-8").splitlines() if l.split(":", 1)[0] != name]
    lines.append(f"{name}:{','.join(roles)}:{hash_password(password)}")
    tmp = p.parent / f".{p.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(tmp, p)


@dataclass
class Session:
    account: str
    hash_digest: str
    csrf: str
    expires_at: float


@dataclass
class UIState:
    ledger: Ledger
    accounts_path: str
    https: bool
    trusted_proxies: frozenset[str] = frozenset()
    allow_self_approval: bool = False
    verbose: bool = True
    sessions: dict[str, Session] = field(default_factory=dict)
    ip_failures: dict[str, list[float]] = field(default_factory=dict)
    acct_failures: dict[tuple[str, str], list[float]] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def accounts(self) -> dict[str, Account]:
        return read_accounts(self.accounts_path)

    def _prune(self, bucket: dict[Any, list[float]], now: float) -> None:
        for k in list(bucket):
            bucket[k] = [t for t in bucket[k] if now - t < FAILURE_WINDOW_S]
            if not bucket[k]:
                del bucket[k]

    def too_many_failures(self, ip: str, account: str) -> bool:
        now = time.time()
        with self.lock:
            self._prune(self.ip_failures, now)
            self._prune(self.acct_failures, now)
            if len(self.acct_failures.get((ip, account), [])) >= MAX_FAILURES:
                return True
            return len(self.ip_failures.get(ip, [])) >= 3 * MAX_FAILURES

    def record_failure(self, ip: str, account: str) -> None:
        now = time.time()
        with self.lock:
            self.ip_failures.setdefault(ip, []).append(now)
            self.acct_failures.setdefault((ip, account), []).append(now)

    def open_session(self, account: Account) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self.lock:
            for k in [k for k, s in self.sessions.items() if s.expires_at <= now]:
                del self.sessions[k]
            self.sessions[token] = Session(account.name, account.hash_digest, secrets.token_urlsafe(32), now + SESSION_TTL_S)
        return token

    def get_session(self, token: str | None) -> Session | None:
        if not token:
            return None
        with self.lock:
            s = self.sessions.get(token)
            if s is None or s.expires_at <= time.time():
                self.sessions.pop(token, None)
                return None
            return s

    def close_session(self, token: str | None) -> None:
        with self.lock:
            self.sessions.pop(token or "", None)


_CSS = """
body{font:16px/1.45 system-ui,-apple-system,sans-serif;margin:0;background:#f4f5f7;color:#1c1e21}
header{background:#0A0B0D;color:#fff;padding:.8em 1em;display:flex;justify-content:space-between;align-items:center}
header a,header button{color:#C6FF3D}main{max-width:44em;margin:auto;padding:1em}
.card{background:#fff;border-radius:10px;padding:1em;margin:0 0 1em;box-shadow:0 1px 3px #0002}
.card a{color:inherit;text-decoration:none;display:block}h1{font-size:1.25em;margin:.2em 0 .6em}
.status{display:inline-block;padding:.1em .55em;border-radius:1em;font-size:.85em;background:#e4e6eb}
.pending{background:#ffe8a3}.approved,.executed{background:#c8f0d0}.denied,.expired{background:#f6c9c9}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.3em .8em;margin:0}dt{color:#606770}dd{margin:0}
pre{background:#f0f2f5;padding:.7em;border-radius:8px;white-space:pre-wrap;word-break:break-word;font-size:.9em}
.alert{background:#fff4e5;border-left:4px solid #f5a623;padding:.6em .8em;margin:.8em 0}
.danger{background:#fdecea;border-left:4px solid #cf222e;padding:.6em .8em;margin:.8em 0}
.buttons{display:flex;gap:.6em;margin-top:.8em}button{font:inherit;border:0;border-radius:8px;padding:.8em 1em;
cursor:pointer}.approve{background:#1a7f37;color:#fff;flex:1}.deny{background:#cf222e;color:#fff;flex:1}
.link{background:none;padding:0;text-decoration:underline}input[type=text],input[type=password],input:not([type]){
font:inherit;padding:.6em;width:100%;box-sizing:border-box;margin:.2em 0 .8em;border:1px solid #ccd0d5;border-radius:8px}
.muted{color:#606770;font-size:.9em}
"""
_CSP = "default-src 'none'; style-src 'sha256-{h}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
_CSP = _CSP.format(h=base64.b64encode(hashlib.sha256(_CSS.encode()).digest()).decode())

e = html.escape


def _when(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "-"


def _status(d: dict[str, Any]) -> str:
    if d["status"] in (PENDING, APPROVED) and d["expires_at"] <= time.time():
        return "expired"
    return str(d["status"])


def _layout(title: str, body: str, session: Session | None = None, refresh: bool = False) -> str:
    hdr = ""
    if session is not None:
        hdr = (
            f'<form method="post" action="/logout"><input type="hidden" name="csrf" '
            f'value="{e(session.csrf)}"><span>{e(session.account)}</span> · '
            '<button class="link">log out</button></form>'
        )
    meta = '<meta http-equiv="refresh" content="30">' if refresh else ""
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
        f'content="width=device-width,initial-scale=1">{meta}<title>{e(title)} · DW Approve</title>'
        f'<style>{_CSS}</style></head><body><header><a href="/"><b>DW Approve</b></a>{hdr}</header>'
        f'<main>{body}</main></body></html>'
    )


def _login_page(message: str = "") -> str:
    alert = f'<div class="alert">{e(message)}</div>' if message else ""
    return _layout(
        "Sign in",
        f'<div class="card"><h1>Approver sign in</h1>{alert}'
        '<form method="post" action="/login"><label>Account<input name="account" '
        'autocomplete="username" required></label><label>Password<input name="password" '
        'type="password" autocomplete="current-password" required></label>'
        '<button class="approve">Sign in</button></form></div>',
    )


def _list_page(ledger: Ledger, session: Session) -> str:
    pending = ledger.pending_requests()
    recent = [d for d in ledger.recent_requests(15) if d["status"] != PENDING or _status(d) == "expired"]
    body = [f"<h1>{len(pending)} pending request(s)</h1>"]
    for d in pending:
        body.append(
            f'<div class="card"><a href="/requests/{e(d["id"])}"><b>{e(d["server"])} · {e(d["tool"])}</b>'
            f'<br><span class="muted">class {e(d["tool_class"])} · requested {_when(d["created_at"])} · '
            f'expires {_when(d["expires_at"])}</span></a></div>'
        )
    if not pending:
        body.append('<p class="muted">Nothing pending. This page refreshes automatically.</p>')
    if recent:
        body.append("<h1>Recent decisions</h1>")
        for d in recent[:10]:
            st = _status(d)
            who = f" by {e(d['decided_by'])}" if d.get("decided_by") else ""
            body.append(
                f'<div class="card"><a href="/requests/{e(d["id"])}"><span class="status {e(st)}">'
                f'{e(st)}</span> {e(d["server"])} · {e(d["tool"])}'
                f'<span class="muted">{who}</span></a></div>'
            )
    return _layout("Requests", "".join(body), session, refresh=True)


def _provenance_block(raw_prov: str | None) -> str:
    if not raw_prov:
        return ""
    try:
        prov = json.loads(raw_prov)
    except ValueError:
        return ""
    if not isinstance(prov, dict):
        return ""
    level = str(prov.get("level") or "untrusted")
    sources = prov.get("sources") or []
    items = []
    for s in sources[:5]:
        if isinstance(s, dict):
            lbl = f"{s.get('tool', '?')} {s.get('target', '')}".strip()
            ts = _when(s.get("read_at")) if s.get("read_at") else ""
            items.append(f"<li><code>{e(lbl)}</code> ({e(str(s.get('reason', '')))}{f', {e(ts)}' if ts else ''})</li>")
    cls = "danger" if level == "suspicious" else "alert"
    src_html = f"<ul>{''.join(items)}</ul>" if items else ""
    return (
        f'<div class="{cls}"><b>Provenance ({e(level)}):</b> the agent recently read untrusted external data '
        f'before proposing this call.{src_html}</div>'
    )


def _request_page(d: dict[str, Any], session: Session, account: Account | None, message: str = "") -> str:
    st = _status(d)
    try:
        args_pretty = json.dumps(json.loads(d["arguments_json"]), ensure_ascii=False, indent=2)
    except ValueError:
        args_pretty = d["arguments_json"]
    rows = [
        ("Action", f'{e(d["server"])} · <b>{e(d["tool"])}</b>'),
        ("Effect", e(CONSEQUENCES.get(d["tool_class"], d["tool_class"]))),
        ("Requested by", f'{e(d["client"])} at {_when(d["created_at"])}'),
        ("Rule", e(d["reason"])),
        ("Required role", e(d["required_role"] or "any approver")),
        ("Expires", _when(d["expires_at"])),
    ]
    if d.get("decided_by"):
        note = f' — {e(d["decision_reason"])}' if d["decision_reason"] else ""
        rows.append(("Decision", f'{e(d["status"])} by {e(d["decided_by"])} at {_when(d["decided_at"])}{note}'))
    if d.get("executed_at"):
        rows.append(("Executed", _when(d["executed_at"])))

    body = [
        f'<div class="card"><h1><span class="status {e(st)}">{e(st)}</span> '
        f'{e(d["server"])} · {e(d["tool"])}</h1>'
    ]
    if message:
        body.append(f'<div class="alert">{e(message)}</div>')
    body.append(_provenance_block(d.get("provenance_json")))
    truncated = bool(d.get("arguments_truncated"))
    if truncated:
        body.append(
            '<div class="danger"><b>TRUNCATED PAYLOAD (WYSIWYS warning):</b> arguments exceeded the 32 KiB display '
            'limit. The full payload will execute if approved; explicit confirmation is required below.</div>'
        )
    body.append("<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>")
    body.append('<p class="muted">Exact parameters proposed by the agent (secrets masked):</p>')
    body.append(f"<pre>{e(args_pretty)}</pre>")
    if st == PENDING:
        if account is not None and account.can_decide(d["required_role"]):
            trunc_box = (
                '<label><input type="checkbox" name="confirm_truncated" value="yes"> '
                'I acknowledge the payload is truncated and want to approve anyway</label><br>'
                if truncated
                else ""
            )
            body.append(
                f'<form method="post" action="/requests/{e(d["id"])}/decision">'
                f'<input type="hidden" name="csrf" value="{e(session.csrf)}">'
                f'{trunc_box}'
                '<label class="muted">Reason (optional)<input name="reason" maxlength="300"></label>'
                '<div class="buttons"><button class="approve" name="choice" value="approve">Approve</button>'
                '<button class="deny" name="choice" value="deny">Deny</button></div></form>'
            )
        else:
            body.append(
                f'<div class="alert">Your account lacks the required role "{e(d["required_role"] or "")}".</div>'
            )
    elif st == APPROVED:
        body.append('<p class="muted">The agent must now retry the exact same call; it will execute once.</p>')
    body.append('<p><a href="/">← all requests</a></p></div>')
    return _layout(d["id"], "".join(body), session)


class _UIHandler(BaseHTTPRequestHandler):
    state: UIState
    protocol_version = "HTTP/1.1"
    timeout = 5.0
    server_version = "DW-Approve"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        if self.state.verbose:
            print(f"approve-ui {self._client_ip()} {fmt % args}", file=sys.stderr)

    def _client_ip(self) -> str:
        raw_ip = str(self.client_address[0]) if isinstance(self.client_address, tuple) and self.client_address else "?"
        return extract_client_ip(raw_ip, self.headers.get("X-Forwarded-For"), self.state.trusted_proxies)

    def _send(self, code: int, body: str, cookies: list[str] | None = None) -> None:
        self.close_connection = True
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Content-Security-Policy", _CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if self.state.https:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for c in cookies or []:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, target: str, cookies: list[str] | None = None) -> None:
        self.close_connection = True
        self.send_response(303)
        self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.send_header("Content-Security-Policy", _CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if self.state.https:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for c in cookies or []:
            self.send_header("Set-Cookie", c)
        self.end_headers()

    def _cookie(self, value: str, max_age: int) -> str:
        secure = "; Secure" if self.state.https else ""
        return f"dw_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"

    def _session_token(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        try:
            c = SimpleCookie(raw)
        except Exception:  # noqa: BLE001
            return None
        return c["dw_session"].value if "dw_session" in c else None

    def _form(self) -> dict[str, str] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length < 0 or length > MAX_BODY:
            return None
        try:
            self.connection.settimeout(5.0)
            raw = self.rfile.read(length)
        except OSError:
            return None
        fields = parse_qs(raw.decode("utf-8", "replace"), max_num_fields=12)
        return {k: v[0] for k, v in fields.items()}

    def _require_session(self) -> tuple[Session, Account] | None:
        token = self._session_token()
        s = self.state.get_session(token)
        if s is None:
            self._redirect("/login")
            return None
        try:
            acct = self.state.accounts().get(s.account)
        except (OSError, ValueError, PermissionError):
            acct = None
        if acct is None or acct.hash_digest != s.hash_digest:
            self.state.close_session(token)
            self._redirect("/login")
            return None
        return s, acct

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/login":
            return self._send(200, _login_page())
        res = self._require_session()
        if res is None:
            return None
        s, acct = res
        if path == "/":
            return self._send(200, _list_page(self.state.ledger, s))
        m = re.fullmatch(r"/requests/(R-[0-9a-f]{32})", path)
        if m:
            d = self.state.ledger.get_request(m.group(1))
            if d is not None:
                return self._send(200, _request_page(d, s, acct))
        return self._send(404, _layout("Not found", "<p>Page or request not found.</p>", s))

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        fields = self._form()
        if fields is None:
            return self._send(400, _layout("Bad Request", "<p>Invalid request body.</p>"))
        if path == "/login":
            return self._login(fields)
        res = self._require_session()
        if res is None:
            return None
        s, acct = res
        if not hmac.compare_digest(fields.get("csrf", ""), s.csrf):
            return self._send(403, _layout("Forbidden", "<p>Invalid CSRF token: reload the page.</p>", s))
        if path == "/logout":
            self.state.close_session(self._session_token())
            return self._redirect("/login", [self._cookie("", 0)])
        m = re.fullmatch(r"/requests/(R-[0-9a-f]{32})/decision", path)
        if m and fields.get("choice") in ("approve", "deny"):
            return self._decide(m.group(1), fields, s, acct)
        return self._send(404, _layout("Not found", "<p>Unknown action.</p>", s))

    def _login(self, fields: dict[str, str]) -> None:
        ip = self._client_ip()
        name = fields.get("account", "")
        if self.state.too_many_failures(ip, name):
            self.state.ledger.record_auth_event(account=name, status="rate_limited", client_ip=ip)
            return self._send(429, _login_page("Too many attempts. Try again in a few minutes."))
        try:
            accounts = self.state.accounts()
        except (OSError, ValueError, PermissionError) as exc:
            print(f"approve-ui: accounts unreadable: {exc}", file=sys.stderr)
            return self._send(503, _login_page("Approver accounts file unavailable; check server logs."))
        acct = accounts.get(name)
        if not _MAX_CONCURRENT_SCRYPT.acquire(timeout=2.0):
            return self._send(503, _login_page("Authentication busy, please retry."))
        try:
            valid = verify_password(fields.get("password", ""), acct.hash if acct else _DUMMY_HASH)
        finally:
            _MAX_CONCURRENT_SCRYPT.release()
        if acct is None or not valid:
            self.state.record_failure(ip, name)
            self.state.ledger.record_auth_event(account=name, status="login_fail", client_ip=ip)
            return self._send(401, _login_page("Invalid account or password."))
        self.state.ledger.record_auth_event(account=acct.name, status="login_ok", client_ip=ip)
        token = self.state.open_session(acct)
        return self._redirect("/", [self._cookie(token, SESSION_TTL_S)])

    def _decide(self, rid: str, fields: dict[str, str], s: Session, acct: Account) -> None:
        ip = self._client_ip()
        d = self.state.ledger.get_request(rid)
        if d is None:
            return self._send(404, _layout("Not found", "<p>Request not found.</p>", s))
        if not acct.can_decide(d["required_role"]):
            self.state.ledger.record_auth_event(
                account=acct.name, status="role_denied", client_ip=ip, detail=f"{rid} requires {d['required_role']}",
            )
            return self._send(403, _request_page(d, s, acct, "Your account lacks the required role."))
        approve = fields["choice"] == "approve"
        if approve and d.get("arguments_truncated") and fields.get("confirm_truncated") != "yes":
            return self._send(
                400,
                _request_page(d, s, acct, "Payload is truncated: check the acknowledgment box before approving."),
            )
        try:
            self.state.ledger.decide(
                rid,
                approved=approve,
                by=acct.name,
                reason=fields.get("reason", "")[:300],
                allow_self_approval=self.state.allow_self_approval,
            )
        except RequestError as exc:
            return self._send(409, _request_page(self.state.ledger.get_request(rid) or d, s, acct, str(exc)))
        if self.state.verbose:
            print(f"approve-ui: {rid} {'approved' if approve else 'denied'} by {acct.name}", file=sys.stderr)
        return self._redirect(f"/requests/{rid}")


def create_server(
    ledger: Ledger,
    accounts_path: str,
    *,
    host: str = "127.0.0.1",
    port: int = 8770,
    behind_https: bool = False,
    certfile: str | None = None,
    keyfile: str | None = None,
    trusted_proxies: frozenset[str] = frozenset(),
    allow_self_approval: bool = False,
    max_concurrency: int = 16,
    verbose: bool = True,
) -> BoundedThreadingHTTPServer:
    trusted_nets = parse_trusted_proxies(trusted_proxies)
    read_accounts(accounts_path)
    state = UIState(
        ledger=ledger,
        accounts_path=accounts_path,
        https=behind_https or certfile is not None,
        trusted_proxies=frozenset(trusted_proxies),
        allow_self_approval=allow_self_approval,
        verbose=verbose,
    )
    handler = type("DWApproveHandler", (_UIHandler,), {"state": state})
    ssl_ctx = build_tls_context(certfile, keyfile) if certfile and keyfile else None
    return BoundedThreadingHTTPServer(
        (host, port),
        handler,
        max_concurrency=max_concurrency,
        ssl_context=ssl_ctx,
        max_connections_per_ip=32,
        trusted_proxies=trusted_nets,
    )
