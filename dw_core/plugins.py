"""Minimal v0 plugin hook contract (C3) via standard-library entry_points."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import metadata
from typing import Any, Protocol, runtime_checkable

HOOK_GROUP = "dw_core.hooks"


@runtime_checkable
class BeforeCallHook(Protocol):
    def before_call(self, ctx: dict[str, Any]) -> dict[str, Any] | None: ...


@runtime_checkable
class AfterCallHook(Protocol):
    def after_call(self, ctx: dict[str, Any], result: dict[str, Any]) -> dict[str, Any] | None: ...


@runtime_checkable
class EventSink(Protocol):
    def on_event(self, event: dict[str, Any]) -> None: ...


@dataclass
class HookRegistry:
    before_hooks: list[BeforeCallHook] = field(default_factory=list)
    after_hooks: list[AfterCallHook] = field(default_factory=list)
    event_sinks: list[EventSink] = field(default_factory=list)

    def register(self, plugin: Any) -> None:
        if isinstance(plugin, BeforeCallHook):
            self.before_hooks.append(plugin)
        if isinstance(plugin, AfterCallHook):
            self.after_hooks.append(plugin)
        if isinstance(plugin, EventSink):
            self.event_sinks.append(plugin)

    def emit_event(self, event: dict[str, Any]) -> None:
        for sink in self.event_sinks:
            try:
                sink.on_event(event)
            except Exception:  # noqa: BLE001 — external sinks must not break fail-closed gateway
                pass


def load_hooks(group: str = HOOK_GROUP) -> HookRegistry:
    registry = HookRegistry()
    try:
        eps = metadata.entry_points(group=group)
    except Exception:  # noqa: BLE001
        return registry
    for ep in eps:
        obj = ep.load()
        plugin = obj() if callable(obj) else obj
        registry.register(plugin)
    return registry
