# Repository Agent Instructions

This repository contains only the Aleph APC Developer Kit. Keep changes inside the local Python SDK, MCP wrapper, local examples, tests, and developer documentation.

## Hard boundaries
- Do not add the enterprise runtime, PostgreSQL persistence, distributed finality, customer console, KMS/HSM custody, cloud deployment manifests, or enterprise reconciliation workers.
- Do not add private keys, signing seeds, API tokens, customer data, .env files, build artifacts, or caches.
- Keep the AWS IAM example simulation-only. It must never call a live AWS API.
- Authorization must fail closed. Never call an effect handler before validating the signed action, resource, parameters, expiry, and nonce.
- Do not claim certification, independent audit, or production readiness without verified evidence.

## Development
- Target Python 3.11+ and keep runtime dependencies minimal.
- Keep canonical JSON behavior aligned with RFC 8785 and add conformance tests for changes.
- Keep MCP protocol output on stdout only; send diagnostics to stderr.
- Run ruff, bandit, and pytest before submitting. Build with python -m build. Do not commit dist/ or caches.

Claude Code, Cursor, Codex, and OpenCode should use SKILL.md for installation and guarded-tool integration guidance.