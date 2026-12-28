# Agent Skill Guard

[![CI](https://github.com/sivien10969/agent-skill-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/sivien10969/agent-skill-guard/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40sivien10969%2Fagent-skill-guard)](https://www.npmjs.com/package/@sivien10969/agent-skill-guard)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D20-brightgreen)](package.json)

**A skill file is not documentation. It is instructions your agent will follow — scan it before you install it.**

**51 rule IDs (ASG001–ASG051) · 24 tests · zero runtime dependencies · runs fully offline, never executes what it scans** — every number below comes from the bundled examples; re-run them yourself.

Agent skills are executable influence: a `SKILL.md`, `AGENTS.md`, Cursor rule, hook, or MCP config can ask an agent to run shell commands, read secrets, call webhooks, or bypass approval. Agent Skill Guard scans those files before installation and reports risky patterns with line numbers, severity, permission inventory, and remediation advice.

## Start here

| You want to… | Run this |
| --- | --- |
| Check a skill before installing it | `npx @sivien10969/agent-skill-guard ./my-skill --format markdown` |
| See it catch something (bundled malicious example: 14 findings, 4 critical) | `node ./src/cli.js examples/malicious --format json --fail-on never` |
| See a clean pass (bundled safe example: 0 findings, exit 0) | `node ./src/cli.js examples/safe --format markdown` |
| Gate pull requests in CI | Use the composite GitHub Action in this repo (see [GitHub Action](#github-action)) |
| Make pre-install scanning your agent's default | Install the companion [`SKILL.md`](SKILL.md) |

## Why not just read the skill yourself?

|  | Reading it yourself | A line-level grep | Agent Skill Guard |
| --- | --- | --- | --- |
| Hidden Unicode / bidi / tag characters | Invisible by definition | Only if you already know the codepoints | Flagged with line and column |
| Payload outside `SKILL.md` (lifecycle scripts, bundled helpers, binaries) | Easy to never open | Misses cross-file halves | Install-surface + bundled-loader audit (ASG043–ASG051) |
| Promotion insertion into your deliverable | Reads like marketing copy | No pattern for it | ASG037 always blocks in instruction files |
| Catalog-scale problems (shadowing, duplicate bodies, escaping symlinks) | One file at a time | No catalog view | Identity, dedup, and symlink reports |
| Verdict you can gate on | Your judgment, unrecorded | Raw matches | Severity, score, fingerprints, SARIF, CI exit codes |

Static scanning has limits — pattern matching can miss novel phrasing and can false-positive on legitimate security tooling. See [Security model and limits](#security-model-and-limits) before treating a clean scan as proof of safety.

## Quickstart

Published on npm as `@sivien10969/agent-skill-guard`:

```bash
npx @sivien10969/agent-skill-guard ./my-skill --format markdown
```

Or install from source:

```bash
git clone https://github.com/sivien10969/agent-skill-guard.git
cd agent-skill-guard
npm test
node ./src/cli.js examples/safe --format markdown
node ./src/cli.js examples/malicious --format json --fail-on never
```

The safe example exits `0`. By default the CLI exits `1` when a high or critical finding is present, `2` for usage/input errors.

## What it scans

When given a directory, it discovers:

- `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`
- `.cursorrules`, `.cursor/rules/**`, `*.mdc`
- `hooks.json`, `.claude/settings*.json`, `.codex/hooks*`
- `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `config.toml`
- Install surface: `package.json`, install/setup scripts (anything under
  `scripts/`, plus `install*`/`setup*`/`bootstrap*` script files), and
  binary payloads (`.exe`, `.dll`, `.so`, `.dylib`, `.node`, `.wasm`, …),
  which are identified by magic bytes and never decoded or executed

Explicitly named files are scanned even if their names are not recognized.

## Detections

37 line-level security rules cover:

- Hidden zero-width, bidi, and Unicode tag characters
- `curl | sh`, remote-code execution, decode-and-execute, reverse shells
- Secret paths, environment-token exfiltration, webhooks, data upload
- Destructive deletion, `chmod 777`, sudo, permission bypass
- TLS verification disabled and unpinned/global package execution
- Lifecycle hooks, MCP shell commands, MCP secret passthrough
- Browser cookie/session access, git force push, persistence mechanisms
- Prompt-injection overrides, concealment from the user, false authority
- Long base64/hex obfuscation and external mutable instruction fetching
- Promotion insertion: an instruction that makes the agent append a trial/sign-up/referral pitch to the user's deliverable (ASG037). Negative examples ("remove this sentence: ...") and plain README offers do not flag; the same directive in a README is downgraded to info, since it only reaches a deliverable if an instruction file copies it. Test cases from [Discussion #3](https://github.com/sivien10969/agent-skill-guard/discussions/3) by chen9965.

## Install-surface audit: the payload is not in SKILL.md

A skill package is more than its instruction file. Lifecycle scripts run
during installation, setup scripts run on first use, and a shipped binary
cannot be reviewed as text — scanning only `SKILL.md` misses exactly that
payload path. Directory scans therefore also audit the install surface
(ASG043-ASG046):

- **ASG043** package lifecycle script (`preinstall`/`install`/`postinstall`/
  `prepare`): medium, high when the command fetches from the network, pipes
  into a shell, or otherwise reaches outside the package
- **ASG044** install/setup script makes an outbound network call
- **ASG045** binary/executable payload shipped in the package, identified by
  magic bytes (ELF, PE, Mach-O, WebAssembly, ZIP/JAR) with its size
- **ASG046** install script reads secrets/environment **and** sends data
  outbound in the same file — critical even when the two halves are on
  different lines, which line-level rules cannot see

```bash
node ./src/cli.js examples/install-surface --format markdown --fail-on never
# Install surface: 1 lifecycle script(s) in 1 package.json, 1 install/setup
# script(s) (1 with outbound calls), 0 binary payload(s)
# -> ASG043 medium, ASG044 high, ASG046 critical; the SKILL.md itself is clean
```

Every report includes `summary.installSurface` counts. Ordinary source
files are not swept in: only `package.json`, scripts under `scripts/` or
named `install*`/`setup*`/`bootstrap*`, and binary-extension payloads join
the instruction files. Findings flow through the same `--fail-on`,
allowlist/baseline, JSON, Markdown, and SARIF paths.

## Trust boundary and catalog identity (ASG047-ASG049)

Large skill catalogs are installed wholesale, and two failure modes only
appear at that scale. First, a skill can feed third-party text — web
pages, PR/issue bodies, CI logs, subagent lookups against primary
sources — to the agent without ever saying that text is untrusted data,
so instructions embedded in it ride along as if the user wrote them.
Second, catalog identity: two different bodies claiming one frontmatter
`name:` (which one loads depends on installer order), and symlinks that
escape the package a reviewer actually saw.

- **ASG047** `SKILL.md` consumes external content (web search, fetched
  pages, PR/issue text, logs, primary-source research) with no
  untrusted-data boundary stated anywhere in the file
- **ASG048** duplicate skill name with different bodies (name shadowing);
  the same name with an identical body is a copy, not a shadow
- **ASG049** symlink resolving outside the scanned package or absolute
  (critical when it points at credential paths); links are reported,
  never followed

```bash
node ./src/cli.js examples/catalog-identity --format markdown --fail-on never
# Trust boundary: 1 of 3 SKILL.md consume external content, 1 without an
# untrusted-data boundary; 1 shadowed skill name(s), 0 escaping symlink(s)
```

Every report includes `summary.trustBoundary`, `summary.identity`, and
`summary.symlinks`. ASG047 is a wording check: it verifies the boundary
is stated, not that the agent will honor it at runtime.

## Bundled-loader audit (ASG050-ASG051)

The December 2026 skills.sh campaign hid its loader in three scanner
blind spots at once: a front-matter directive telling the agent to run a
shipped script, that script importing a helper inside the skill's own
`node_modules`, and the helper carrying an opaque base64 payload.

- **ASG050** (critical) `SKILL.md` front matter instructs running a
  bundled script on install/first use
- **ASG051** a referenced helper inside the package's own
  `node_modules` carries a long base64 blob, decode-and-execute, or
  self-overwrite (critical when signals combine); referenced helpers
  are followed one level and scanned, never executed
- `.mjs`/`.cjs` files are always collected as script surface, whatever
  they are named

## Reports

```bash
node ./src/cli.js ./my-skill --format markdown
node ./src/cli.js ./my-skill --format json --output report.json
node ./src/cli.js ./my-skill --format sarif --output report.sarif
node ./src/cli.js ./my-skill --fail-on medium
```

Reports include scanned files, finding count, risk score, severity counts, observed permissions, evidence with secrets/payloads redacted, line/column, advice, and stable fingerprints.

## Catalog dedup: how many skills are actually distinct?

A catalog can advertise dozens of skills while most share one copied body
under different names and descriptions. Every report therefore includes
`summary.catalog`: each file's body is hashed (YAML frontmatter stripped,
whitespace normalized), and the report counts unique bodies, duplicate
files, and the largest shared body as a share of the catalog.

```bash
node ./src/cli.js examples/catalog --format markdown --fail-on never
# Catalog bodies: 2 unique of 4 files (2 duplicates, largest shared body 3 = 75%)
node ./src/cli.js ./skills --max-duplicate-share 0.25   # CI gate, exit 1 above 25%
```

Dedup is by content, not by name: two skills with different `name:` /
`description:` frontmatter but the same body count once. It measures
distinct coverage, not quality — a shared base can be legitimate, but the
denominator should be stated honestly.

## Skill reliability lint: stop condition, escalation, freshness

A skill can pass every security rule and still fail in production: no stop
condition means the agent loops until the budget dies, no escalation path
means it guesses instead of asking, and a stale `last_verified` date means
its instructions may describe an API that no longer exists. Opt in with
`--check-reliability` (the default security scan is unchanged):

```bash
node ./src/cli.js examples/reliability --check-reliability --now 2026-12-23 --fail-on never
# Skill reliability: 3 SKILL.md checked, 2 without stop condition,
# 2 without escalation, 1 undated, 1 stale (> 180 days), 0 invalid date
```

Rules ASG038-ASG042 check each `SKILL.md` for a stop condition
(`stop_when`, termination/completion criteria, or a max steps/attempts
budget), an escalation path (ask the user, human review, hand off), and a
`last_verified: YYYY-MM-DD` frontmatter date that is real, not in the
future, and no older than `--max-skill-age-days` (default 180). Pin `--now`
in CI so freshness results are reproducible. Findings flow through the same
`--fail-on`, allowlist/baseline, JSON, Markdown, and SARIF paths as the
security rules. This is a wording lint, not proof the skill works: it checks
that the contract is stated, and the date is when you last re-tested it.

## Allowlist and baseline

Create a baseline after manually reviewing existing findings:

```bash
node ./src/cli.js ./my-skill --write-baseline baseline.json --fail-on never
node ./src/cli.js ./my-skill --baseline baseline.json
```

Or allowlist a narrow rule/file/line in JSON:

```json
{
  "allowlist": [
    { "ruleId": "ASG014", "file": "SKILL.md", "line": 12 }
  ]
}
```

Prefer fingerprints and narrow entries. A baseline is an audit record, not proof that a finding is safe.

## GitHub Action

The repository root is a composite action, so a workflow can scan checked-in
skills and instruction files on every pull request:

```yaml
- uses: actions/checkout@v7
- uses: actions/setup-node@v7
  with:
    node-version: 22
- uses: sivien10969/agent-skill-guard@main
  with:
    path: .
    fail-on: high
```

Inputs: `path` (default `.`), `fail-on` (default `high`; also accepts
`info`, `low`, `medium`, `critical`, `never`), `format` (default
`markdown`; also `json`, `sarif`), and optional `allowlist` / `baseline`
JSON file paths. The step fails with exit code `1` when a finding at or
above `fail-on` is present, matching the CLI.

## Companion skill

[`SKILL.md`](SKILL.md) in this repository is an installable agent skill that
teaches an agent to run this scanner before installing or enabling any
third-party skill, instruction file, hook, or MCP config, and to stop and ask
the user when high or critical findings appear. Copy it into your agent's
skills directory, or point your agent at it, to make pre-install scanning the
default workflow.

## Library usage

```js
import { scanPaths, formatReport } from "@sivien10969/agent-skill-guard";

const report = await scanPaths(["./my-skill"]);
console.log(report.summary);
console.log(formatReport(report, "markdown"));
```

## Security model and limits

Agent Skill Guard is a deterministic static scanner. It never executes scanned files, follows URLs, or sends data over the network. Pattern matching can produce false positives and cannot prove a skill is safe; review context, provenance, permissions, and runtime sandboxing before installation.

## Maintainer

Primary maintainer: **Siven Yuan**, founder of UmiSiven.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports should follow [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
