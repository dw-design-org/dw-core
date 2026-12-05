"""Tests for dw_core.guard."""

from __future__ import annotations

import sys
import unittest
from types import ModuleType
from unittest.mock import patch

from dw_core.guard import GuardUnavailableError, guard_version, load_guard


class TestGuard(unittest.TestCase):
    def test_loads_installed_guard_v13_plus(self) -> None:
        mod = load_guard()
        self.assertTrue(hasattr(mod, "GuardedMcpApp"))
        self.assertIsNotNone(guard_version())

    def test_missing_guard_fails_closed(self) -> None:
        with patch.dict(sys.modules, {"dw_mcp_guard": None}):
            with self.assertRaises(GuardUnavailableError):
                load_guard()
            self.assertIsNone(guard_version())

    def test_outdated_guard_fails_closed(self) -> None:
        fake = ModuleType("dw_mcp_guard")
        fake.__version__ = "1.2.6"
        with patch.dict(sys.modules, {"dw_mcp_guard": fake}):
            with self.assertRaises(GuardUnavailableError):
                load_guard()
            self.assertIsNone(guard_version())


if __name__ == "__main__":
    unittest.main()
