"""ADR-02 invariant test: dw_core core runs cleanly in isolated python3 -I using only stdlib + dw-mcp-guard."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

import dw_mcp_guard

ROOT = Path(__file__).resolve().parent.parent
GUARD_SRC = str(Path(dw_mcp_guard.__file__).resolve().parent.parent)


class TestAdr02Stdlib(unittest.TestCase):
    def test_isolated_stdlib_plus_guard_only(self) -> None:
        script = (
            "import sys\n"
            "sys.path = [p for p in sys.path if 'site-packages' not in p and 'dist-packages' not in p]\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            f"sys.path.insert(0, {GUARD_SRC!r})\n"
            "import dw_core, dw_core.cli, dw_core.proxy, dw_core.ledger, dw_core.policy, dw_core.approve_ui, dw_core.notify\n"
            "third_party = [\n"
            "    m for m in sys.modules\n"
            "    if ('site-packages' in (getattr(sys.modules[m], '__file__', '') or '')\n"
            "        and 'dw_mcp_guard' not in (getattr(sys.modules[m], '__file__', '') or '')\n"
            "        and 'dw_core' not in (getattr(sys.modules[m], '__file__', '') or ''))\n"
            "]\n"
            "assert not third_party, f'unexpected third-party imports: {third_party}'\n"
            "print('ADR02_OK')\n"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("ADR02_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
