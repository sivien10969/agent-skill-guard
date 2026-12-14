# Changelog

## Unreleased

- Added a composite GitHub Action (`action.yml`) wrapping the CLI with
  `path`, `fail-on`, `format`, `allowlist`, and `baseline` inputs, plus a
  workflow that exercises it against the safe example.

## 0.1.0 - 2026-12-14

- Initial public beta.
- Added 36 static rules for agent skills, instructions, hooks, and MCP configs.
- Added permission inventory, risk scoring, redacted evidence, allowlist/baseline support.
- Added JSON, Markdown, and SARIF reports plus safe/malicious examples and tests.
