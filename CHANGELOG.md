# Changelog

## 0.7.0 - 2026-12-26

- Bundled-loader audit (ASG050-ASG051), closing the skills.sh campaign
  shape our own scanner missed: ASG050 flags SKILL.md front matter that
  instructs running a bundled script; referenced helpers inside the
  package's own node_modules are followed one level and scanned, with
  ASG051 flagging long base64 blobs, decode-and-execute, and
  self-overwrite; .mjs/.cjs files are always script surface.
  Regression fixture: front-matter directive + doctor script + vendored
  helper blob now reports critical instead of 0 findings.

## 0.6.0 - 2026-12-24

- Trust-boundary and catalog-identity audit (ASG047-ASG049): ASG047 flags
  a `SKILL.md` that consumes external content (web search, fetched pages,
  PR/issue text, CI logs, primary-source/subagent research) without
  stating an untrusted-data boundary; ASG048 flags duplicate frontmatter
  skill names shipping different bodies (name shadowing; identical-body
  copies pass); ASG049 flags symlinks resolving outside the scanned
  package or absolute (critical for credential targets), reported and
  never followed — previously symlinks were silently skipped. Reports
  gain `summary.trustBoundary`, `summary.identity`, `summary.symlinks`.
- New `examples/catalog-identity/` fixture (trusted/lookalike same-name
  pair plus a PR reviewer without a trust boundary) and
  `npm run scan:catalog-identity`. Tests 22/22.

## 0.5.0 - 2026-12-24

- Install-surface audit (ASG043-ASG046): directory scans now also collect
  `package.json`, install/setup scripts (under `scripts/`, or named
  `install*`/`setup*`/`bootstrap*`), and binary payloads by extension.
  ASG043 lifecycle script (medium; high when it fetches/pipes/evals),
  ASG044 outbound network call from an install script, ASG045 binary
  payload identified by magic bytes and size (never decoded or executed),
  ASG046 secret/environment read plus outbound call in one install script
  (critical, cross-line). Reports gain `summary.installSurface`; catalog
  dedup now counts instruction files only.
- New `examples/install-surface/` fixture (clean SKILL.md, postinstall
  hook, token-reading setup script) and `npm run scan:install-surface`.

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
