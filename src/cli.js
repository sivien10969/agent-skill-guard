#!/usr/bin/env node
import { readFile, writeFile } from "node:fs/promises";
import { formatReport, scanPaths, SEVERITY_ORDER } from "./index.js";

const args = process.argv.slice(2);
const targets = [];
const options = { format: "markdown", failOn: "high" };

for (let i = 0; i < args.length; i += 1) {
  const arg = args[i];
  const next = () => {
    if (!args[i + 1]) throw new Error(`Missing value for ${arg}`);
    return args[++i];
  };
  if (arg === "--help" || arg === "-h") options.help = true;
  else if (arg === "--format") options.format = next();
  else if (arg === "--fail-on") options.failOn = next();
  else if (arg === "--allowlist") options.allowlistPath = next();
  else if (arg === "--baseline") options.baselinePath = next();
  else if (arg === "--write-baseline") options.writeBaselinePath = next();
  else if (arg === "--output" || arg === "-o") options.outputPath = next();
  else if (arg === "--max-duplicate-share") options.maxDuplicateShare = Number(next());
  else if (arg.startsWith("-")) throw new Error(`Unknown option: ${arg}`);
  else targets.push(arg);
}

if (options.help || !targets.length) {
  console.log(`Agent Skill Guard

Usage:
  agent-skill-guard <path...> [options]

Options:
  --format json|markdown|sarif
  --fail-on info|low|medium|high|critical|never   (default: high)
  --allowlist <file.json>
  --baseline <file.json>
  --write-baseline <file.json>
  --output <file>
  --max-duplicate-share <0..1>  fail if duplicate-body share exceeds this
  -h, --help`);
  process.exit(options.help ? 0 : 2);
}

try {
  if (options.allowlistPath) options.allowlist = JSON.parse(await readFile(options.allowlistPath, "utf8"));
  if (options.baselinePath) options.baseline = JSON.parse(await readFile(options.baselinePath, "utf8"));
  const report = await scanPaths(targets, options);

  if (options.writeBaselinePath) {
    const baseline = {
      version: 1,
      generatedBy: "agent-skill-guard",
      findings: report.findings.map(({ fingerprint, ruleId, file, line }) => ({ fingerprint, ruleId, file, line })),
    };
    await writeFile(options.writeBaselinePath, `${JSON.stringify(baseline, null, 2)}\n`);
  }

  const output = formatReport(report, options.format);
  if (options.outputPath) await writeFile(options.outputPath, output);
  else process.stdout.write(output);

  if (options.maxDuplicateShare !== undefined) {
    if (!(options.maxDuplicateShare >= 0 && options.maxDuplicateShare <= 1)) {
      throw new Error(`Invalid --max-duplicate-share value: ${options.maxDuplicateShare}`);
    }
    if (report.summary.catalog.duplicateShare > options.maxDuplicateShare) process.exit(1);
  }
  if (options.failOn !== "never") {
    const threshold = SEVERITY_ORDER.indexOf(options.failOn);
    if (threshold < 0) throw new Error(`Invalid --fail-on value: ${options.failOn}`);
    const failed = report.findings.some((finding) => SEVERITY_ORDER.indexOf(finding.severity) >= threshold);
    process.exit(failed ? 1 : 0);
  }
} catch (error) {
  console.error(`agent-skill-guard: ${error.message}`);
  process.exit(2);
}
