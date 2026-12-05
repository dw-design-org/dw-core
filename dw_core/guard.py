"""Access to DW Guard (`dw-mcp-guard`), fail-closed on missing or outdated library."""

from __future__ import annotations

from types import ModuleType

MIN_GUARD_VERSION = (1, 3, 2)


class GuardUnavailableError(RuntimeError):
    pass


def _parse_version(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in text.split(".")[:3] if p.isdigit())


def load_guard() -> ModuleType:
    """Import `dw_mcp_guard` and check its minimum version. Fails closed if unavailable."""
    try:
        import dw_mcp_guard
    except ImportError as exc:
        raise GuardUnavailableError(
            "dw-mcp-guard is not installed or not on PYTHONPATH (minimum >= 1.3.2 required)"
        ) from exc
    version = getattr(dw_mcp_guard, "__version__", "0")
    if _parse_version(version) < MIN_GUARD_VERSION:
        expected = ".".join(map(str, MIN_GUARD_VERSION))
        raise GuardUnavailableError(f"dw-mcp-guard {version} is too old (>= {expected} required)")
    return dw_mcp_guard


def guard_version() -> str | None:
    try:
        return load_guard().__version__
    except GuardUnavailableError:
        return None
