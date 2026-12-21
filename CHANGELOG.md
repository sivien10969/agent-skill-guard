# Changelog

## 0.2.0 - 2026-12-21

- Added ASG037 promotion-insertion audit: flags instructions that insert a
  trial/sign-up/subscription/referral pitch into the user's deliverable,
  with negative-example and prohibition guards and README severity
  downgrade. Cases from chen9965 in Discussion #3; evidence shows the
  triggering sentence. Plain attribution ("generated with X") does not flag.
- Version reported by the scanner now locked to package.json by test.

## Unreleased

- Added a composite GitHub Action (`action.yml`) wrapping the CLI with
  `path`, `fail-on`, `format`, `allowlist`, and `baseline` inputs.

## 0.1.0 - 2026-12-14

- Initial public beta.
- Added 36 static rules for agent skills, instructions, hooks, and MCP configs.
- Added permission inventory, risk scoring, redacted evidence, allowlist/baseline support.
- Added JSON, Markdown, and SARIF reports plus safe/malicious examples and tests.
