"""Generic ADR-27 out-of-band webhook notifier for DW Approve.

Notifications carry NO business data (no arguments, no targets, no tool names by default) and link back
to the local approval UI (where authentication is required). ProxyHandler({}) and no-redirect are enforced.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from dw_core.ledger import Ledger

INTERVAL_S = 10.0
MAX_PER_TICK = 5
_LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})


class NotificationError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def validate_https_url(url: str, *, what: str, allow_insecure_loopback: bool = False) -> str:
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        raise ValueError(f"{what}: invalid URL")
    if parts.username or parts.password:
        raise ValueError(f"{what}: credentials in URL are forbidden")
    if parts.scheme == "https":
        return url
    if allow_insecure_loopback and parts.scheme == "http" and parts.hostname in _LOOPBACK:
        return url
    raise ValueError(f"{what}: HTTPS required")


class WebhookNotifier:
    """Minimal ADR-27 HTTPS webhook notifier with optional HMAC-SHA256 signature."""

    def __init__(
        self,
        webhook_url: str,
        *,
        hmac_secret: str | None = None,
        timeout_s: float = 10.0,
        allow_insecure_loopback: bool = False,
    ) -> None:
        self.webhook_url = validate_https_url(
            webhook_url, what="webhook_url", allow_insecure_loopback=allow_insecure_loopback,
        )
        self._secret = hmac_secret.encode("utf-8") if hmac_secret else None
        if self._secret is not None and len(self._secret) < 16:
            raise ValueError("hmac_secret must be at least 16 bytes")
        self.timeout_s = timeout_s
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def send(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._secret is not None:
            ts = str(int(time.time()))
            parsed = urllib.parse.urlsplit(self.webhook_url)
            path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            sig = hmac.new(self._secret, f"{ts}.POST.{path}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
            headers["X-DW-Timestamp"] = ts
            headers["X-DW-Signature"] = f"sha256={sig}"
        req = urllib.request.Request(self.webhook_url, data=body, headers=headers, method="POST")
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                if resp.status < 200 or resp.status >= 300:
                    raise NotificationError(f"webhook returned HTTP {resp.status}")
        except urllib.error.HTTPError as exc:
            raise NotificationError(f"webhook returned HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise NotificationError(f"webhook unreachable: {type(exc).__name__}") from None


def build_payload(request: dict[str, Any], public_url: str, *, include_tool: bool = False) -> dict[str, Any]:
    link = f"{public_url.rstrip('/')}/requests/{request['id']}"
    payload: dict[str, Any] = {
        "event": "approval_pending",
        "request_id": request["id"],
        "tool_class": request["tool_class"],
        "expires_at": request["expires_at"],
        "url": link,
        "text": f"DW Approve: pending approval request ({request['tool_class']}). {link}",
    }
    if include_tool:
        payload["server"] = request["server"]
        payload["tool"] = request["tool"]
    return payload


def notify_once(
    ledger: Ledger,
    sender: Callable[[dict[str, Any]], None],
    public_url: str,
    *,
    include_tool: bool = False,
) -> int:
    pending = ledger.pending_to_notify()
    if not pending:
        return 0
    if len(pending) > MAX_PER_TICK:
        sender({
            "event": "approval_summary",
            "count": len(pending),
            "url": f"{public_url.rstrip('/')}/",
            "text": f"DW Approve: {len(pending)} requests awaiting decision. {public_url.rstrip('/')}/",
        })
        for d in pending:
            ledger.mark_notified(d["id"])
        return len(pending)
    for d in pending:
        sender(build_payload(d, public_url, include_tool=include_tool))
        ledger.mark_notified(d["id"])
    return len(pending)


class NotifyLoop:
    def __init__(
        self,
        ledger: Ledger,
        sender: Callable[[dict[str, Any]], None],
        public_url: str,
        *,
        include_tool: bool = False,
        interval_s: float = INTERVAL_S,
    ) -> None:
        self.ledger = ledger
        self.sender = sender
        self.public_url = public_url
        self.include_tool = include_tool
        self.interval_s = interval_s
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="dw-notify", daemon=True)
        self._last_err = ""

    def start(self) -> "NotifyLoop":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                n = notify_once(self.ledger, self.sender, self.public_url, include_tool=self.include_tool)
                if n:
                    print(f"notify: dispatched {n} request(s)", file=sys.stderr)
                if self._last_err:
                    print("notify: recovered", file=sys.stderr)
                    self._last_err = ""
            except Exception as exc:  # noqa: BLE001
                msg = str(exc) if isinstance(exc, NotificationError) else type(exc).__name__
                if msg != self._last_err:
                    print(f"notify: failure ({msg}), retrying every {self.interval_s:.0f}s", file=sys.stderr)
                    self._last_err = msg
            self._stop.wait(self.interval_s)
