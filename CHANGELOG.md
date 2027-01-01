# Changelog

## Unreleased

### Security and execution integrity
- Detach caller parameters and permit envelopes into canonical JSON snapshots before verification; pass only the verified snapshot to the protected handler.
- Add adversarial tests for caller-side mutation after verification and handler mutation isolation.
- Separate authorization denials from protected-handler execution failures.

### MCP interoperability
- Validate modern `2026-07-28` per-request protocol metadata and negotiate the supported legacy `2025-11-25` initialize flow.
- Report the installed package version in MCP server metadata.
- Expand tool input descriptions, output schema, and behavior annotations.

All notable changes to the Aleph APC Developer Kit and its MCP Registry metadata are documented here.

## 0.4.2 — 2027-01-01

### Package
- Published the `aleph-apc-mcp` Python distribution to PyPI as version `0.4.2`.
- Published the matching GitHub source release `v0.4.2`.
- Pinned the GitHub composite action and developer installation instructions to package version `0.4.2`.

### Documentation
- Clarified the local Developer Kit scope and the security limitations of process-local nonce storage and local file-based signing keys.
- Added developer-facing installation, permit issuance, MCP configuration, and FastMCP wrapper guidance.

## MCP Registry metadata 0.4.3 — 2027-01-01

- Published `io.github.Aleph-Lab-s/apc-mcp-guard@0.4.3` to the official MCP Registry.
- Registry metadata points to the existing PyPI distribution `aleph-apc-mcp==0.4.2`.
- Registry metadata versioning is independent of the PyPI package version; this Registry publication did not create a PyPI package release.
