# Changelog

## 0.4.0 - 2026-12-23

- Opt-in skill reliability lint (`--check-reliability`, library option
  `{ reliability: true }`): ASG038 no stop condition, ASG039 no escalation
  path to a human, ASG040 no `last_verified` date, ASG041 stale verification
  (default > 180 days, `--max-skill-age-days`), ASG042 invalid/future date.
  Reports gain `summary.reliability`; `--now YYYY-MM-DD` pins the reference
  date for reproducible CI. Default security scan unchanged.
- New `examples/reliability/` fixture (fresh/stale/undated) and
  `npm run scan:reliability`.

## 0.3.0 - 2026-12-22

- Catalog dedup by content hash: reports now include `summary.catalog`
  (unique bodies, duplicate files/share, largest shared body and its share,
  duplicate groups with hashes). Bodies are hashed after stripping YAML
  frontmatter and normalizing whitespace, so skills that differ only in
  name/description count once. Markdown reports list each duplicate group.
- New CLI gate `--max-duplicate-share <0..1>` exits 1 when the
  duplicate-body share exceeds the threshold.
- New `examples/catalog/` fixture (4 skills, 2 unique bodies, largest
  shared body 3 = 75%) and `npm run scan:catalog`.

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
