## Summary

<!-- Describe what this PR changes and why. -->

## Related Issue

<!-- Fixes #... -->

## Engineering & Security Checklist

- [ ] Changes respect `ADR-02 / ADR-30` (runtime depends only on Python `>= 3.11` stdlib + `dw-mcp-guard`).
- [ ] All unit & integration tests pass locally (`python3 -W error::SyntaxWarning -m unittest discover -s tests -v`).
- [ ] New or changed security behavior fails closed and is covered by tests.
- [ ] Documentation (`README.md`, `docs/`, `SECURITY.md`) reflects exact behavior and honest limits (no Mermaid fences in `README.md`).
- [ ] No secrets, tokens, or private infrastructure details appear in diffs, tests, or assets.
