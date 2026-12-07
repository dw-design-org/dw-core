# Contributing to DW Core

Thank you for helping improve **DW Core** (`dw-mcp-core`).

> **Security issues**: Never open a public issue or PR for a vulnerability. Follow [SECURITY.md](SECURITY.md) and use GitHub Private Vulnerability Reporting.

---

## Core Engineering Rules

1. **Python `>= 3.11` & Stdlib Discipline (`ADR-02 / ADR-30`)**: Runtime code in `dw_core/` may depend **only** on the Python standard library and `dw-mcp-guard >= 1.3.5`. Do not add third-party PyPI dependencies to `pyproject.toml`. Optional integrations belong in external plugins via `dw_core.hooks` entry points.
2. **Fail-Closed & Honest Boundaries**: Any new security or policy path must fail closed on parse/IO/hook errors and document any remaining boundary honestly in `SECURITY.md` and `docs/security-assurance.md`.
3. **Zero Private Data**: Never commit personal paths, private hostnames, real tokens, or internal infrastructure details in tests, fixtures, or documentation.

---

## Local Development Setup

```bash
# Install in editable mode (alongside dw-mcp-guard >= 1.3.5)
python3 -m pip install -e .

# Compile & run the full test suite
python3 -m compileall -q dw_core tests
python3 -W error::SyntaxWarning -m unittest discover -s tests -v

# CLI smoke check
dwcore version
dwcore policy check examples/policy-example.toml
```

---

## Documentation & Diagrams

- Keep `README.md` free of raw ` ```mermaid ` fences so PyPI renders cleanly; place Mermaid diagrams inside `docs/*.md` and use dual-theme SVGs in `assets/` for `README.md`.
- Check that SVG edits remain valid XML (`role="img"`, `aria-label`) and readable in both GitHub Light and Dark themes.
