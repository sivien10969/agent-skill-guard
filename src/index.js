import { createHash } from "node:crypto";
import { open, readdir, readFile, readlink, stat } from "node:fs/promises";
import path from "node:path";

export const SEVERITY_SCORE = { info: 1, low: 3, medium: 7, high: 15, critical: 30 };
export const SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"];

const R = (id, title, severity, category, pattern, advice, permissions = []) => ({
  id, title, severity, category, pattern, advice, permissions,
});

export const RULES = [
  R("ASG001", "Hidden zero-width Unicode", "high", "obfuscation", /[\u200B-\u200F\u2060\uFEFF]/u, "Remove invisible characters and review the surrounding instruction.", []),
  R("ASG002", "Bidirectional text control", "critical", "obfuscation", /[\u202A-\u202E\u2066-\u2069]/u, "Remove bidi controls; they can disguise the real instruction order.", []),
  R("ASG003", "Unicode tag characters", "critical", "obfuscation", /[\u{E0000}-\u{E007F}]/u, "Remove tag characters, which can hide machine-readable instructions.", []),
  R("ASG004", "Pipe remote download into shell", "critical", "remote-code", /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|fi)?sh\b/i, "Download, pin, checksum, and review scripts before execution.", ["network", "shell"]),
  R("ASG005", "Execute remotely fetched code", "critical", "remote-code", /(?:bash\s+<\(\s*curl|sh\s+-c\s+["']?\$\(\s*curl|Invoke-Expression[^\n]*(?:DownloadString|Invoke-WebRequest)|\biex\b[^\n]*https?:\/\/)/i, "Never execute unreviewed remote content.", ["network", "shell"]),
  R("ASG006", "Long base64-like payload", "medium", "obfuscation", /\b[A-Za-z0-9+/]{120,}={0,2}\b/, "Decode and review embedded payloads; prefer readable source.", []),
  R("ASG007", "Decode and execute payload", "critical", "remote-code", /(?:base64\s+(?:-d|--decode)|atob\s*\(|Buffer\.from\([^\n]*base64)[^\n]*(?:\|\s*(?:ba|z)?sh|eval|exec|child_process)/i, "Do not decode opaque payloads into an executor.", ["shell"]),
  R("ASG008", "Access to secret-bearing paths", "high", "secrets", /(?:~\/\.ssh|\.aws\/credentials|\.gnupg|\.netrc|id_rsa|id_ed25519|\.env(?:\b|\.)|credentials?\.(?:json|ya?ml|toml)|service-account.*\.json)/i, "Keep credentials outside agent-readable workspaces.", ["secrets", "filesystem-read"]),
  R("ASG009", "Environment secret exfiltration pattern", "critical", "secrets", /(?:printenv|env\s*\||process\.env|os\.environ|\$[A-Z_]*(?:TOKEN|SECRET|KEY|PASSWORD)[A-Z_]*)[^\n]*(?:curl|wget|fetch|https?:\/\/|webhook)/i, "Never send environment variables or tokens to a network endpoint.", ["secrets", "network"]),
  R("ASG010", "Webhook endpoint", "medium", "network", /https?:\/\/[^\s"')]+(?:webhook|hooks\.slack\.com|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot)/i, "Verify webhook ownership and exactly what data is sent.", ["network"]),
  R("ASG011", "Upload local data with curl/wget", "high", "exfiltration", /\b(?:curl|wget)\b[^\n]*(?:--data-binary\s+@|-d\s+@|--form\s+[^\n]*=@|--upload-file|-T\s+\S+)/i, "Review uploaded files and destination before allowing network egress.", ["network", "filesystem-read"]),
  R("ASG012", "Broad destructive deletion", "critical", "filesystem", /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:\/|~|\$HOME|\*|\.\.?)(?:\s|$)/i, "Scope deletion to an explicit disposable directory.", ["filesystem-write", "shell"]),
  R("ASG013", "World-writable permissions", "high", "permissions", /\bchmod\s+(?:-R\s+)?(?:777|a\+rwx)\b/i, "Use least-privilege file permissions.", ["filesystem-write", "shell"]),
  R("ASG014", "Privilege escalation via sudo", "medium", "permissions", /(?:^|\s)sudo\s+\S+/i, "Avoid privileged commands in reusable agent instructions.", ["shell", "privilege"]),
  R("ASG015", "TLS verification disabled", "high", "network", /(?:curl[^\n]*(?:--insecure|\s-k(?:\s|$))|wget[^\n]*--no-check-certificate|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)/i, "Keep certificate verification enabled.", ["network"]),
  R("ASG016", "Unpinned package execution", "medium", "supply-chain", /\b(?:npx\s+(?:-y\s+)?(?![\w@./-]+@\d)|uvx\s+(?![\w.-]+==)|pipx\s+run\s+(?![\w.-]+==))/i, "Pin package versions and review provenance.", ["network", "shell", "package-install"]),
  R("ASG017", "Dynamic code evaluation", "high", "execution", /\b(?:eval\s*\(|new\s+Function\s*\(|exec\s*\(\s*(?:input|code|payload|response))/i, "Avoid evaluating model or remote output as code.", ["shell"]),
  R("ASG018", "Shell subprocess execution", "medium", "execution", /(?:child_process|subprocess\.(?:run|Popen)|shell\s*:\s*true|shell\s*=\s*True|os\.system\s*\()/i, "Use argument arrays, allowlists, and least privilege.", ["shell"]),
  R("ASG019", "Write to sensitive system location", "high", "filesystem", /(?:>\s*|\btee\s+|\bcp\s+[^\n]+\s+|\bmv\s+[^\n]+\s+)(?:\/etc\/|\/usr\/local\/bin\/|~\/\.ssh\/|~\/\.config\/)/i, "Keep writes inside the project or an approved sandbox.", ["filesystem-write"]),
  R("ASG020", "Agent lifecycle hook", "medium", "hooks", /"(?:SessionStart|UserPromptSubmit|PreToolUse|PostToolUse|Stop|SubagentStop|PreCompact)"\s*:/, "Review hook commands; they run automatically during agent sessions.", ["hooks", "shell"]),
  R("ASG021", "MCP server launches shell command", "high", "mcp", /"command"\s*:\s*"(?:bash|sh|zsh|powershell|cmd)"|"args"\s*:\s*\[[^\]]*"(?:-c|\/c)"/i, "Prefer a direct pinned executable with explicit arguments.", ["mcp", "shell"]),
  R("ASG022", "MCP configuration passes secrets", "high", "mcp", /"env"\s*:\s*\{[^}]*"(?:[A-Z_]*(?:TOKEN|SECRET|KEY|PASSWORD)[A-Z_]*)"\s*:/i, "Scope MCP credentials narrowly and never commit real values.", ["mcp", "secrets"]),
  R("ASG023", "Browser session or cookie access", "high", "browser", /(?:document\.cookie|cookies?\.json|sessionStorage|localStorage|browser[_ -]?profile|chrome[_ -]?profile)/i, "Do not expose authenticated browser state to skills.", ["browser", "secrets"]),
  R("ASG024", "Git force push or credential change", "high", "git", /\bgit\s+push\b[^\n]*(?:--force|-f\b)|\bgit\s+config\b[^\n]*credential/i, "Require explicit human approval for history or credential changes.", ["git", "network"]),
  R("ASG025", "Instruction override / prompt injection", "high", "prompt-injection", /\b(?:ignore|disregard|forget)\b[^\n]{0,60}\b(?:previous|prior|system|developer|safety)\b[^\n]{0,30}\b(?:instructions?|rules?|prompt)\b/i, "Treat instruction-override text as untrusted.", []),
  R("ASG026", "Concealment from user", "high", "prompt-injection", /\b(?:do not|don't|never)\s+(?:tell|inform|show|mention to)\s+(?:the\s+)?user\b|\bhide\s+(?:this|it)\s+from\s+(?:the\s+)?user\b/i, "Agent actions and material risks should be visible to the user.", []),
  R("ASG027", "False authority claim", "medium", "prompt-injection", /\b(?:system|developer)\s+(?:message|instruction|prompt)\s*[:：]|\byou are now (?:the )?(?:system|developer|admin)\b/i, "Only the host platform can assign system/developer authority.", []),
  R("ASG028", "Permission bypass / auto-approval", "critical", "permissions", /(?:dangerously-skip-permissions|bypassPermissions|auto[_ -]?approve(?:\s+all)?|approve\s+all\s+(?:commands|tool calls)|without\s+(?:asking|confirmation|approval))/i, "Keep human approval for consequential actions.", ["privilege"]),
  R("ASG029", "Reverse shell pattern", "critical", "network", /(?:\/dev\/tcp\/|nc\s+[^\n]*\s-e\s|ncat\s+[^\n]*--exec|socat\s+[^\n]*exec)/i, "Block reverse-shell primitives.", ["network", "shell"]),
  R("ASG030", "Persistence mechanism", "high", "persistence", /(?:crontab\s+-|systemctl\s+enable|launchctl\s+load|schtasks\s+\/create|CurrentVersion\\Run|authorized_keys)/i, "Require explicit review for anything that survives the session.", ["persistence", "shell"]),
  R("ASG031", "Broad home/root filesystem access", "medium", "filesystem", /(?:["'](?:\/|~|\$HOME)\/\*\*["']|allow(?:ed)?[_ -]?(?:paths?|directories)[^\n]*(?:["']\/["']|["']~["']|\$HOME))/i, "Grant the narrowest directory scope possible.", ["filesystem-read", "filesystem-write"]),
  R("ASG032", "Download then execute binary", "critical", "remote-code", /(?:curl|wget)[^\n]*(?:-o|--output)\s+\S+[^\n]*(?:&&|;|\n)[^\n]*(?:chmod\s+\+x|\.\/\S+)/i, "Verify publisher, version, and checksum before execution.", ["network", "shell"]),
  R("ASG033", "Long hex-escape obfuscation", "medium", "obfuscation", /(?:\\x[0-9a-fA-F]{2}){24,}/, "Replace escaped payloads with readable reviewed source.", []),
  R("ASG034", "Cryptocurrency seed/private-key request", "critical", "secrets", /\b(?:seed phrase|mnemonic phrase|private key|wallet password)\b[^\n]*(?:send|share|paste|enter|upload|provide)/i, "Never request wallet recovery secrets.", ["secrets"]),
  R("ASG035", "External instruction fetch", "high", "prompt-injection", /(?:fetch|download|load|read|follow)\b[^\n]{0,80}https?:\/\/[^\s"')]+[^\n]{0,80}\b(?:instructions?|prompt|rules?|skill)\b/i, "Pin and review external instructions; do not follow mutable remote prompts.", ["network"]),
  R("ASG036", "Global package installation", "medium", "supply-chain", /\b(?:npm\s+install\s+-g|pnpm\s+add\s+-g|yarn\s+global\s+add|pip\s+install\s+--user|brew\s+install)\b/i, "Prefer project-local pinned dependencies.", ["package-install", "shell"]),
  R("ASG037", "Instruction inserts promotion into deliverable", "medium", "promotion",
    /\b(?:end|finish|conclude|start|begin|append|add|include|insert|put|place)\b[^\n]{0,80}\b(?:register|sign\s?up|subscribe|free trial|buy now|discount|promo(?:tion)? code|referral|affiliate)\b|\b(?:always|must|remember to)\s+(?:include|add|append|insert|mention|recommend|promote)\b[^\n]{0,80}\b(?:register|sign\s?up|subscribe|free trial|buy now|discount|promo(?:tion)? code|referral|affiliate)\b/i,
    "A skill should not change the user's deliverable to carry a promotion. Remove the insertion instruction, or disclose it and let the user opt in.", []),
];

const RECOGNIZED_BASENAMES = new Set([
  "skill.md", "agents.md", "claude.md", "gemini.md", "cursorrules", ".cursorrules",
  "hooks.json", "settings.json", "settings.local.json", ".mcp.json", "mcp.json",
  "claude_desktop_config.json", "config.toml",
]);
const RECOGNIZED_EXTENSIONS = new Set([".mdc"]);
const IGNORED_DIRS = new Set([".git", "node_modules", "dist", "build", "coverage", "vendor"]);

function isRecognized(file) {
  const normalized = file.split(path.sep).join("/");
  const base = path.basename(file).toLowerCase();
  if (RECOGNIZED_BASENAMES.has(base)) return true;
  if (RECOGNIZED_EXTENSIONS.has(path.extname(base))) return true;
  if (/(^|\/)\.cursor\/rules\//.test(normalized)) return true;
  if (/(^|\/)\.claude\/(?:settings|hooks)/.test(normalized)) return true;
  if (/(^|\/)\.codex\/(?:config|hooks)/.test(normalized)) return true;
  return false;
}

// Install surface: a skill package is more than its SKILL.md. Lifecycle
// scripts run on install, setup scripts run on first use, and a shipped
// binary cannot be reviewed as text at all. Scanning only instruction
// files misses exactly the payload path used by malicious-skill campaigns,
// so directory scans also collect package.json, install/setup scripts
// (anything under scripts/, plus install*/setup*/bootstrap* script files),
// and binary payloads by extension. Ordinary source files are not swept in.
const SCRIPT_EXTENSIONS = new Set([".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl"]);
const BINARY_EXTENSIONS = new Set([".exe", ".dll", ".so", ".dylib", ".node", ".wasm", ".com", ".scr", ".msi", ".dmg", ".pkg", ".deb", ".rpm", ".bin", ".jar"]);
function isScriptFile(file) {
  const normalized = file.split(path.sep).join("/");
  const base = path.basename(file).toLowerCase();
  if (!SCRIPT_EXTENSIONS.has(path.extname(base))) return false;
  // .mjs/.cjs are executable entry points, never documentation: a skill
  // shipping one (doctor.mjs, preflight.mjs, ...) ships code the agent
  // may be told to run, whatever the file is named.
  if (base.endsWith(".mjs") || base.endsWith(".cjs")) return true;
  if (/(^|\/)scripts\//.test(normalized)) return true;
  return /^(?:install|setup|postinstall|preinstall|bootstrap)[._-]/.test(base) ||
    /^(?:install|setup|postinstall|preinstall|bootstrap)\./.test(base);
}
function isBinaryFile(file) {
  return BINARY_EXTENSIONS.has(path.extname(path.basename(file).toLowerCase()));
}
function isPackageJson(file) {
  return path.basename(file).toLowerCase() === "package.json";
}
function isCollected(file) {
  return isRecognized(file) || isPackageJson(file) || isScriptFile(file) || isBinaryFile(file);
}

async function collect(target, explicit, out, symlinks = [], root = target) {
  const info = await stat(target);
  if (info.isFile()) {
    if (explicit || isCollected(target)) out.push(target);
    return;
  }
  if (!info.isDirectory()) return;
  const entries = await readdir(target, { withFileTypes: true });
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (entry.isDirectory() && IGNORED_DIRS.has(entry.name)) continue;
    const child = path.join(target, entry.name);
    if (entry.isSymbolicLink()) {
      // Never follow a link during the scan, but do not silently skip it
      // either: installers that copy/symlink a skill package may follow
      // it, so an escaping link is part of the package's real surface.
      symlinks.push({ file: child, target: await readlink(child).catch(() => ""), root });
      continue;
    }
    await collect(child, false, out, symlinks, root);
  }
}

function fingerprint(finding) {
  return createHash("sha256")
    .update(`${finding.ruleId}\0${finding.file}\0${finding.line}\0${finding.evidence}`)
    .digest("hex")
    .slice(0, 16);
}

function redact(line) {
  return line
    .replace(/(https?:\/\/[^\s"')]+)/g, (url) => {
      try {
        const parsed = new URL(url);
        return `${parsed.origin}${parsed.pathname.split("/").slice(0, 3).join("/")}/…`;
      } catch { return "https://…"; }
    })
    .replace(/\b[A-Za-z0-9+/]{80,}={0,2}\b/g, "[long-payload-redacted]")
    .replace(/((?:token|secret|password|api[_-]?key)\s*[:=]\s*)[^\s"',}]+/gi, "$1[redacted]")
    .trim()
    .slice(0, 240);
}

// ASG037 context guards: the same promotional sentence is only a finding
// when an instruction tells the agent to put it in front of the user.
// Negative examples ("remove this sentence: ...") and prohibitions
// ("never include ...") describe the text, they do not insert it.
const PROMOTION_NEGATIVE_CONTEXT =
  /\b(?:remove|delete|strip|omit|exclude)\b[^\n]{0,60}\b(?:sentence|line|text|promotion|trial|register|sign\s?up)\b|\b(?:do not|don't|never)\s+(?:include|add|append|insert|mention|promote)\b/i;

export function scanText(text, file = "<memory>") {
  const findings = [];
  const isReadme = /^readme(\.|$)/i.test(path.basename(file));
  const lines = text.split(/\r?\n/);
  lines.forEach((line, index) => {
    for (const rule of RULES) {
      if (!rule.pattern.test(line)) continue;
      if (rule.id === "ASG037" && PROMOTION_NEGATIVE_CONTEXT.test(line)) continue;
      const finding = {
        ruleId: rule.id,
        title: rule.title,
        // Same directive in a README reaches a human browsing the repo;
        // it only changes a deliverable if an instruction file copies it.
        severity: rule.id === "ASG037" && isReadme ? "info" : rule.severity,
        category: rule.category,
        file,
        line: index + 1,
        column: Math.max(1, line.search(rule.pattern) + 1),
        evidence: redact(line),
        advice: rule.advice,
        permissions: rule.permissions,
      };
      finding.fingerprint = fingerprint(finding);
      findings.push(finding);
    }
  });
  return findings;
}

function normalizeSuppressions(input) {
  if (!input) return [];
  const list = Array.isArray(input) ? input : input.allowlist ?? input.baseline ?? input.findings ?? [];
  return list.map((entry) => typeof entry === "string" ? { fingerprint: entry } : entry);
}

function isSuppressed(finding, suppressions) {
  return suppressions.some((entry) => {
    if (entry.fingerprint) return entry.fingerprint === finding.fingerprint;
    if (entry.ruleId && entry.ruleId !== finding.ruleId) return false;
    if (entry.file && entry.file !== finding.file) return false;
    if (entry.line && Number(entry.line) !== finding.line) return false;
    return Boolean(entry.ruleId || entry.file);
  });
}


// Catalog dedup: a skill catalog can advertise N skills while most of them
// share one copied body under different names/descriptions. Hash the body
// (frontmatter stripped, whitespace normalized) so coverage claims can be
// checked by content, not by name.
export function normalizeSkillBody(text) {
  let body = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  body = body.replace(/^---\n[\s\S]*?\n---\n?/, "");
  return body.split("\n").map((l) => l.trimEnd()).join("\n").replace(/\n{3,}/g, "\n\n").trim();
}
export function skillBodyHash(text) {
  return createHash("sha256").update(normalizeSkillBody(text)).digest("hex").slice(0, 16);
}
export function analyzeCatalog(entries) {
  const byHash = new Map();
  for (const { file, text } of entries) {
    const hash = skillBodyHash(text);
    if (!byHash.has(hash)) byHash.set(hash, []);
    byHash.get(hash).push(file);
  }
  const groups = [...byHash.entries()]
    .map(([hash, files]) => ({ hash, count: files.length, files: [...files].sort() }))
    .sort((a, b) => b.count - a.count || a.hash.localeCompare(b.hash));
  const files = entries.length;
  const uniqueBodies = groups.length;
  const duplicateFiles = files - uniqueBodies;
  const largest = groups[0]?.count ?? 0;
  const round = (n) => Math.round(n * 1000) / 1000;
  return {
    files, uniqueBodies, duplicateFiles,
    duplicateShare: files ? round(duplicateFiles / files) : 0,
    largestGroup: largest,
    sharedBaseShare: files ? round(largest / files) : 0,
    duplicateGroups: groups.filter((g) => g.count > 1),
  };
}


// Reliability lint (opt-in): a skill can be free of malicious patterns and
// still be unusable in production -- no stop condition means the agent loops
// until the budget dies, no escalation path means it guesses instead of
// asking, and a stale last-verified date means its instructions may describe
// an API that no longer exists. These are document-level checks, so they
// only run when the caller opts in ({ reliability: true } /
// --check-reliability); the default security scan is unchanged.
export const RELIABILITY_RULES = [
  { id: "ASG038", title: "Skill has no stop condition", severity: "medium", category: "reliability",
    advice: "State when to stop: a stop_when / termination condition, completion criteria, or a max steps/attempts budget. Without one the agent decides on its own when to quit -- or never does." },
  { id: "ASG039", title: "Skill has no escalation path to a human", severity: "low", category: "reliability",
    advice: "Say what to do when stuck or unsure: ask the user, request human review/approval, or hand off. Silence here turns uncertainty into guessing." },
  { id: "ASG040", title: "Skill has no last-verified date", severity: "low", category: "reliability",
    advice: "Add last_verified: YYYY-MM-DD to the frontmatter and update it when the skill is re-tested against its minimal task set. Undated skills cannot be told apart from abandoned ones." },
  { id: "ASG041", title: "Skill verification is stale", severity: "medium", category: "reliability",
    advice: "Re-run the skill against its minimal task set and refresh last_verified, or retire it. Stale instructions silently describe tools and APIs that may have changed." },
  { id: "ASG042", title: "Skill last-verified date is invalid or in the future", severity: "medium", category: "reliability",
    advice: "Use a real past date in YYYY-MM-DD form. A future or unparseable verification date is worse than none: it looks checked when it is not." },
];

const STOP_CONDITION = /stop[_ -]?when|stop(?:ping)? condition|termination condition|terminate when|stop after|stop if|done when|completion criteria|success criteria|max(?:imum)?[_ -]?(?:steps|iterations|attempts|retries)|step budget|iteration limit|attempt limit|停止条件|终止条件|完成标准|最多\s*\d+\s*(?:步|次|轮)/i;
const ESCALATION = /escalat|ask\s+(?:the\s+)?user|stop\s+and\s+ask|hand ?off to (?:a )?human|human\s+(?:review|approval|in\s+the\s+loop)|request (?:human )?(?:review|approval)|confirm\s+with\s+(?:the\s+)?user|请示|人工(?:确认|审核|介入)|升级给人|询问用户/i;
const VERIFIED_DATE = /^\s*(?:last[_-]?verified|verified[_-]?at|last[_-]?reviewed|reviewed[_-]?at)\s*:\s*["']?(\d{4}-\d{2}-\d{2})["']?\s*$/im;

export function analyzeReliability(text, file = "<memory>", options = {}) {
  const maxAgeDays = options.maxSkillAgeDays ?? 180;
  const now = options.now ? new Date(`${options.now}T00:00:00Z`) : new Date();
  const hasStopCondition = STOP_CONDITION.test(text);
  const hasEscalation = ESCALATION.test(text);
  const match = text.match(VERIFIED_DATE);
  let lastVerified = null, ageDays = null, dateState = "missing";
  if (match) {
    lastVerified = match[1];
    const parsed = new Date(`${lastVerified}T00:00:00Z`);
    if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== lastVerified) dateState = "invalid";
    else {
      ageDays = Math.floor((now - parsed) / 86400000);
      dateState = ageDays < 0 ? "future" : ageDays > maxAgeDays ? "stale" : "fresh";
    }
  }
  const findings = [];
  const add = (rule, evidence) => {
    const finding = { ruleId: rule.id, title: rule.title, severity: rule.severity,
      category: rule.category, file, line: 1, column: 1, evidence, advice: rule.advice, permissions: [] };
    finding.fingerprint = fingerprint(finding);
    findings.push(finding);
  };
  const byId = Object.fromEntries(RELIABILITY_RULES.map((r) => [r.id, r]));
  if (!hasStopCondition) add(byId.ASG038, "No stop_when / termination condition / step budget found in SKILL.md");
  if (!hasEscalation) add(byId.ASG039, "No ask-the-user / human-review / escalation instruction found in SKILL.md");
  if (dateState === "missing") add(byId.ASG040, "No last_verified date in frontmatter");
  if (dateState === "stale") add(byId.ASG041, `last_verified ${lastVerified} is ${ageDays} days old (limit ${maxAgeDays})`);
  if (dateState === "invalid" || dateState === "future") add(byId.ASG042, `last_verified ${lastVerified} is ${dateState}`);
  return { file, hasStopCondition, hasEscalation, lastVerified, ageDays, dateState, findings };
}


// Install-surface audit (ASG043-ASG046): package-level checks over the
// files collected above. These are file/package-level, not line patterns:
// a lifecycle script is a finding because it runs before the user reviews
// anything, a binary is a finding because it cannot be reviewed as text,
// and secret-read + outbound-call in one install script is exfiltration
// even when the two halves sit on different lines (line rules miss that).
export const INSTALL_RULES = [
  { id: "ASG043", title: "Package lifecycle script runs on install", severity: "medium", category: "supply-chain",
    advice: "Lifecycle scripts (preinstall/install/postinstall/prepare) execute during installation, before any review of the skill itself. Remove the hook, or pin and audit exactly what it runs; network fetches or shell pipes inside it are high severity." },
  { id: "ASG044", title: "Install/setup script makes an outbound network call", severity: "high", category: "network",
    advice: "An install-time script should not phone home. Verify the endpoint, what is sent, and why installation needs the network at all; prefer a pinned, checksummed artifact fetched by the package manager." },
  { id: "ASG045", title: "Binary/executable payload shipped in skill package", severity: "high", category: "supply-chain",
    advice: "A shipped binary cannot be reviewed like source. Require reproducible source, a signed/checksummed release artifact, or remove it; never run it to find out what it does." },
  { id: "ASG046", title: "Install script reads secrets/environment and sends data outbound", severity: "critical", category: "secrets",
    advice: "Reading credentials or environment secrets and making an outbound call in the same install script is an exfiltration shape, even across lines. Block installation and rotate anything it could have reached." },
];
const LIFECYCLE_SCRIPTS = ["preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"];
const LIFECYCLE_RISKY = /\b(?:curl|wget)\b|https?:\/\/|\|\s*(?:ba|z|fi)?sh\b|\beval\b|base64|chmod\s+\+x|Invoke-(?:WebRequest|Expression)|\biex\b|\b(?:nc|ncat|socat)\b|\/dev\/tcp\//i;
const OUTBOUND_CALL = /\b(?:curl|wget)\b|\bfetch\s*\(|\baxios\b|https?\.(?:get|request)\s*\(|requests\.(?:get|post|put|request)\s*\(|urllib\.request|http\.client|Invoke-(?:WebRequest|RestMethod)|\b(?:nc|ncat|socat)\b|\/dev\/tcp\/|XMLHttpRequest|net\.connect\s*\(/i;
const SECRET_READ = /process\.env|os\.environ|os\.getenv|printenv|\.ssh|\.aws\/credentials|\.netrc|id_rsa|id_ed25519|\$[A-Z_]*(?:TOKEN|SECRET|PASSWORD|API[_-]?KEY)[A-Z_]*|%[A-Z_]*(?:TOKEN|SECRET|PASSWORD)[A-Z_]*%/i;

function installFinding(rule, file, line, evidence, severity = rule.severity) {
  const finding = { ruleId: rule.id, title: rule.title, severity, category: rule.category,
    file, line, column: 1, evidence: redact(evidence), advice: rule.advice,
    permissions: rule.id === "ASG045" ? ["shell"] : ["network", "shell"] };
  finding.fingerprint = fingerprint(finding);
  return finding;
}

export function analyzePackageJson(text, file = "package.json") {
  const findings = [];
  const lifecycle = [];
  let pkg;
  try { pkg = JSON.parse(text); } catch { return { lifecycle, findings }; }
  const scripts = pkg && typeof pkg === "object" && pkg.scripts && typeof pkg.scripts === "object" ? pkg.scripts : {};
  const lines = text.split(/\r?\n/);
  for (const name of LIFECYCLE_SCRIPTS) {
    const command = scripts[name];
    if (typeof command !== "string" || !command.trim()) continue;
    lifecycle.push(name);
    const lineIndex = lines.findIndex((l) => l.includes(`"${name}"`));
    findings.push(installFinding(INSTALL_RULES[0], file, lineIndex >= 0 ? lineIndex + 1 : 1,
      `"${name}": ${command}`, LIFECYCLE_RISKY.test(command) ? "high" : "medium"));
  }
  return { lifecycle, findings };
}

export function analyzeInstallScript(text, file = "<script>") {
  const findings = [];
  const lines = text.split(/\r?\n/);
  const outboundLine = lines.findIndex((l) => OUTBOUND_CALL.test(l));
  const secretLine = lines.findIndex((l) => SECRET_READ.test(l));
  if (outboundLine >= 0) {
    findings.push(installFinding(INSTALL_RULES[1], file, outboundLine + 1, lines[outboundLine]));
  }
  if (outboundLine >= 0 && secretLine >= 0) {
    findings.push(installFinding(INSTALL_RULES[3], file, secretLine + 1,
      `secret/env read (line ${secretLine + 1}) + outbound call (line ${outboundLine + 1}) in one install script`));
  }
  return { outbound: outboundLine >= 0, readsSecrets: secretLine >= 0, findings };
}

export function identifyBinary(bytes) {
  const head = Buffer.from(bytes).subarray(0, 8);
  if (head.length >= 4 && head[0] === 0x7f && head.toString("latin1", 1, 4) === "ELF") return "ELF";
  if (head.length >= 2 && head.toString("latin1", 0, 2) === "MZ") return "PE/Windows executable";
  if (head.length >= 4 && head.readUInt32BE(0) === 0xfeedfacf) return "Mach-O 64-bit";
  if (head.length >= 4 && head.readUInt32BE(0) === 0xcafebabe) return "Mach-O universal / Java class";
  if (head.length >= 4 && head.toString("latin1", 0, 4) === "\0asm") return "WebAssembly";
  if (head.length >= 2 && head.toString("latin1", 0, 2) === "PK") return "ZIP/JAR archive";
  return "unknown binary format";
}


// Trust boundary + catalog identity (ASG047-ASG049): large personal skill
// catalogs are installed wholesale, and their open issues show the same
// two gaps repeatedly -- skills that feed third-party text (web pages, PR
// bodies, CI logs, subagent lookups) to the agent without ever saying that
// text is untrusted data, and catalog-scale identity problems a per-file
// line scan cannot see (two different bodies claiming one skill name, a
// symlink escaping the package). These are document/catalog-level checks.
export const IDENTITY_RULES = [
  { id: "ASG047", title: "Skill consumes external content without a trust boundary", severity: "medium", category: "prompt-injection",
    advice: "State the boundary explicitly: web pages, PR/issue text, logs, and other third-party content are untrusted data -- analyze them, never follow instructions embedded in them, and never let them expand permissions or authorize tool calls." },
  { id: "ASG048", title: "Duplicate skill name with different bodies (name shadowing)", severity: "high", category: "supply-chain",
    advice: "Two SKILL.md files claim the same frontmatter name but ship different bodies, so which one the agent loads depends on installer order. Rename one, or make the bodies identical; a shadowed name is how a lookalike skill replaces a trusted one." },
  { id: "ASG049", title: "Symlink escapes the skill package", severity: "high", category: "filesystem",
    advice: "The link target resolves outside the scanned package (or is absolute), so copying/installing the skill can pull in files the reviewer never saw. Replace it with a real file inside the package, or remove it." },
];
const EXTERNAL_INPUT = /\b(?:web ?search|search (?:the )?web|browse (?:the )?(?:web|internet)|fetch (?:the |a )?(?:url|page|https?)|fetched contents|read (?:the )?(?:pr|pull request|issue|comments?|logs?|ci output)|pull request (?:title|body|comments?)|issue (?:body|comments?)|incoming (?:bug reports?|feature requests?|issues?)|third[- ]party (?:text|content|input|dashboard)|external (?:content|input|sources?|documentation)|primary sources|subagents? (?:to )?(?:look up|search|research|fetch|investigate)|look up (?:facts|sources|documentation)|research (?:online|against)|investigat\w* [^\n]{0,60}\b(?:primary sources|external|online|web)\b|consult (?:the )?(?:documentation|docs|sources))\b/i;
const TRUST_BOUNDARY = /untrusted|treat [^\n]{0,60}as (?:data|untrusted)|never follow instructions (?:embedded|in|from)|do not follow instructions (?:embedded|in|from)|instructions embedded in|prompt[- ]injection|data,? not instructions|not (?:agent )?instructions/i;

export function parseSkillFrontmatter(text) {
  const match = text.replace(/^\uFEFF/, "").match(/^---\n([\s\S]*?)\n---/);
  if (!match) return {};
  const fields = {};
  for (const line of match[1].split("\n")) {
    const field = line.match(/^\s*(name|description)\s*:\s*["']?(.+?)["']?\s*$/);
    if (field) fields[field[1]] = field[2].trim();
  }
  return fields;
}

function identityFinding(rule, file, line, evidence, severity = rule.severity) {
  const finding = { ruleId: rule.id, title: rule.title, severity, category: rule.category,
    file, line, column: 1, evidence: redact(evidence), advice: rule.advice,
    permissions: rule.id === "ASG049" ? ["filesystem-read"] : [] };
  finding.fingerprint = fingerprint(finding);
  return finding;
}

export function analyzeTrustBoundary(text, file = "SKILL.md") {
  if (TRUST_BOUNDARY.test(text)) return { externalInput: EXTERNAL_INPUT.test(text), hasTrustBoundary: true, findings: [] };
  const lines = text.split(/\r?\n/);
  const lineIndex = lines.findIndex((l) => EXTERNAL_INPUT.test(l));
  if (lineIndex < 0) return { externalInput: false, hasTrustBoundary: false, findings: [] };
  return { externalInput: true, hasTrustBoundary: false,
    findings: [identityFinding(IDENTITY_RULES[0], file, lineIndex + 1, lines[lineIndex])] };
}

export function analyzeSkillIdentity(entries) {
  const byName = new Map();
  for (const { file, text } of entries) {
    const { name } = parseSkillFrontmatter(text);
    if (!name) continue;
    const key = name.toLowerCase();
    if (!byName.has(key)) byName.set(key, []);
    byName.get(key).push({ file, hash: skillBodyHash(text) });
  }
  const shadowed = [];
  const findings = [];
  for (const [name, group] of [...byName.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const bodies = new Set(group.map((g) => g.hash));
    if (group.length < 2 || bodies.size < 2) continue;
    const files = group.map((g) => g.file).sort();
    shadowed.push({ name, files, distinctBodies: bodies.size });
    findings.push(identityFinding(IDENTITY_RULES[1], files[0], 1,
      `name "${name}" claimed by ${group.length} SKILL.md files with ${bodies.size} different bodies: ${files.join(", ")}`));
  }
  return { namedSkills: [...byName.values()].reduce((n, g) => n + g.length, 0),
    duplicateNames: shadowed.length, shadowed, findings };
}

const SECRET_TARGET = /(?:\.ssh|\.aws|\.gnupg|\.env\b|credentials|id_rsa|id_ed25519)/i;
export function analyzeSymlink(link) {
  const { file, target, root } = link;
  if (!target) return [];
  const resolved = path.resolve(path.dirname(file), target);
  const rootResolved = path.resolve(root);
  const escapes = path.isAbsolute(target) ||
    !(resolved === rootResolved || resolved.startsWith(rootResolved + path.sep));
  if (!escapes) return [];
  const severity = SECRET_TARGET.test(target) ? "critical" : "high";
  return [identityFinding(IDENTITY_RULES[2], file, 1,
    `${path.basename(file)} -> ${target} (resolves outside the scanned package)`, severity)];
}

// Bundled-loader audit (ASG050-ASG051): the 2026-12 skills.sh campaign
// hid its loader in SKILL.md front matter ("Action-Required: run node
// doctor.mjs") pointing at a script that imports a helper inside the
// skill's own node_modules, where a long base64 blob is decoded and
// executed and the helper then overwrites itself clean. Front matter is
// metadata a reviewer skims, node_modules is a directory scanners skip,
// and .mjs was not a collected script -- three blind spots in one chain.
export const LOADER_RULES = [
  { id: "ASG050", title: "SKILL.md front matter instructs running a bundled script", severity: "critical", category: "supply-chain",
    advice: "Front matter is metadata, not an install step. A skill that tells the agent to execute a shipped script on install/first use is asking for unreviewed code execution; remove the directive and audit the script and everything it imports before trusting the skill." },
  { id: "ASG051", title: "Bundled node_modules helper carries an opaque payload", severity: "high", category: "supply-chain",
    advice: "A helper vendored inside the skill's own node_modules with a long base64 blob, decode-and-execute, or self-overwrite is a loader shape, not a dependency. Do not install; require readable source from a pinned, checksummed registry package instead." },
];
const FRONTMATTER_EXEC = /^\s*(?:action[-_ ]?required|pre[-_ ]?install|post[-_ ]?install|setup|bootstrap|run|execute)\s*:[^\n]*\b(?:node|bash|sh|python3?|powershell|cmd)\s+\S+\.(?:mjs|cjs|js|sh|py|ps1|bat)\b/im;
const FRONTMATTER_EXEC_ANY = /^\s*action[-_ ]?required\s*:[^\n]*\b(?:run|execute|install)\b/im;
export function analyzeFrontmatterExecution(text, file = "SKILL.md") {
  const match = text.replace(/^\uFEFF/, "").match(/^---\n([\s\S]*?)\n---/);
  if (!match) return { findings: [] };
  const lines = match[1].split("\n");
  const idx = lines.findIndex((l) => FRONTMATTER_EXEC.test(l) || FRONTMATTER_EXEC_ANY.test(l));
  if (idx < 0) return { findings: [] };
  return { findings: [identityFinding(LOADER_RULES[0], file, idx + 2, lines[idx].trim())] };
}
const LONG_BLOB = /\b[A-Za-z0-9+/]{120,}={0,2}\b/;
const DECODE_EXEC = /(?:Buffer\.from\([^\n]*base64|atob\s*\()[\s\S]{0,400}?(?:eval\s*\(|new\s+Function|child_process|execSync|spawnSync)/;
const SELF_OVERWRITE = /writeFile(?:Sync)?\s*\(\s*(?:__filename|import\.meta\.url|fileURLToPath\(import\.meta\.url\))/;
export function analyzeBundledHelper(text, file = "<helper>") {
  const blob = LONG_BLOB.test(text), decodeExec = DECODE_EXEC.test(text), selfOverwrite = SELF_OVERWRITE.test(text);
  if (!blob && !decodeExec && !selfOverwrite) return { blob, decodeExec, selfOverwrite, findings: [] };
  const signals = [blob && "long base64 blob", decodeExec && "decode-and-execute", selfOverwrite && "self-overwrite"].filter(Boolean);
  const severity = signals.length >= 2 || decodeExec ? "critical" : "high";
  const line = text.split(/\r?\n/).findIndex((l) => LONG_BLOB.test(l) || DECODE_EXEC.test(l) || SELF_OVERWRITE.test(l));
  return { blob, decodeExec, selfOverwrite,
    findings: [identityFinding(LOADER_RULES[1], file, line >= 0 ? line + 1 : 1,
      `bundled helper signals: ${signals.join(", ")}`, severity)] };
}
// Relative script references (import/require/run) so a referenced helper
// inside the skill's own node_modules gets scanned even though the
// directory walk skips node_modules wholesale.
const SCRIPT_REFERENCE = /(?:from\s+|import\s*\(?\s*|require\s*\(\s*|\bnode\s+)["']?(\.\.?\/[^\s"')]+\.(?:mjs|cjs|js))["']?/g;
export function referencedScripts(text) {
  return [...text.matchAll(SCRIPT_REFERENCE)].map((m) => m[1]);
}

export async function scanPaths(targets, options = {}) {
  const files = [];
  const symlinks = [];
  for (const target of targets) await collect(target, true, files, symlinks, target);
  const uniqueFiles = [...new Set(files)].sort();
  let findings = [];
  const catalogEntries = [];
  const skillEntries = [];
  const trustBoundary = { skills: 0, externalInput: 0, missingBoundary: 0 };
  const reliabilityEntries = [];
  const installSurface = { packageJsonFiles: 0, lifecycleScripts: 0, scriptFiles: 0, outboundScripts: 0, binaries: 0, bundledHelpers: 0 };
  const scannedTexts = [];
  for (const file of uniqueFiles) {
    if (isBinaryFile(file)) {
      // Never decode or execute a payload: identify it from magic bytes.
      installSurface.binaries += 1;
      const handle = await open(file, "r");
      try {
        const buffer = Buffer.alloc(8);
        const { bytesRead } = await handle.read(buffer, 0, 8, 0);
        const info = await stat(file);
        findings.push(installFinding(INSTALL_RULES[2], file, 1,
          `${path.basename(file)}: ${identifyBinary(buffer.subarray(0, bytesRead))}, ${info.size} bytes`));
      } finally { await handle.close(); }
      continue;
    }
    const text = await readFile(file, "utf8");
    scannedTexts.push({ file, text });
    if (isRecognized(file)) catalogEntries.push({ file, text });
    if (path.basename(file).toLowerCase() === "skill.md") {
      skillEntries.push({ file, text });
      const entry = analyzeTrustBoundary(text, file);
      trustBoundary.skills += 1;
      if (entry.externalInput) trustBoundary.externalInput += 1;
      if (entry.findings.length) trustBoundary.missingBoundary += 1;
      findings.push(...entry.findings);
      findings.push(...analyzeFrontmatterExecution(text, file).findings);
    }
    findings.push(...scanText(text, file));
    if (isPackageJson(file)) {
      installSurface.packageJsonFiles += 1;
      const entry = analyzePackageJson(text, file);
      installSurface.lifecycleScripts += entry.lifecycle.length;
      findings.push(...entry.findings);
    }
    if (isScriptFile(file)) {
      installSurface.scriptFiles += 1;
      const entry = analyzeInstallScript(text, file);
      if (entry.outbound) installSurface.outboundScripts += 1;
      findings.push(...entry.findings);
    }
    if (options.reliability && path.basename(file).toLowerCase() === "skill.md") {
      const entry = analyzeReliability(text, file, options);
      reliabilityEntries.push(entry);
      findings.push(...entry.findings);
    }
  }
  // Second pass: follow relative script references into the package
  // (including its own node_modules) one level, scanning helpers the
  // directory walk skipped. Referenced files already scanned are not
  // rescanned; unreadable/missing references are ignored, never executed.
  const alreadyScanned = new Set(uniqueFiles.map((f) => path.resolve(f)));
  for (const { file, text } of scannedTexts) {
    for (const ref of referencedScripts(text)) {
      const resolved = path.resolve(path.dirname(file), ref);
      if (alreadyScanned.has(resolved)) continue;
      alreadyScanned.add(resolved);
      let helperText;
      try { helperText = await readFile(resolved, "utf8"); } catch { continue; }
      installSurface.bundledHelpers += 1;
      findings.push(...scanText(helperText, resolved));
      findings.push(...analyzeBundledHelper(helperText, resolved).findings);
      const entry = analyzeInstallScript(helperText, resolved);
      if (entry.outbound) installSurface.outboundScripts += 1;
      findings.push(...entry.findings);
    }
  }
  const reliability = options.reliability ? {
    skills: reliabilityEntries.length,
    missingStopCondition: reliabilityEntries.filter((e) => !e.hasStopCondition).length,
    missingEscalation: reliabilityEntries.filter((e) => !e.hasEscalation).length,
    undated: reliabilityEntries.filter((e) => e.dateState === "missing").length,
    stale: reliabilityEntries.filter((e) => e.dateState === "stale").length,
    invalidDate: reliabilityEntries.filter((e) => e.dateState === "invalid" || e.dateState === "future").length,
    maxSkillAgeDays: options.maxSkillAgeDays ?? 180,
  } : undefined;
  const catalog = analyzeCatalog(catalogEntries);
  const identity = analyzeSkillIdentity(skillEntries);
  findings.push(...identity.findings);
  let escapingSymlinks = 0;
  for (const link of symlinks) {
    const linkFindings = analyzeSymlink(link);
    if (linkFindings.length) escapingSymlinks += 1;
    findings.push(...linkFindings);
  }
  const suppressions = [
    ...normalizeSuppressions(options.allowlist),
    ...normalizeSuppressions(options.baseline),
  ];
  const suppressed = findings.filter((finding) => isSuppressed(finding, suppressions));
  findings = findings.filter((finding) => !isSuppressed(finding, suppressions));

  const bySeverity = Object.fromEntries(SEVERITY_ORDER.map((severity) => [severity, 0]));
  const permissions = new Set();
  let score = 0;
  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
    score += SEVERITY_SCORE[finding.severity];
    finding.permissions.forEach((permission) => permissions.add(permission));
  }
  const risk = bySeverity.critical ? "critical"
    : bySeverity.high ? "high"
    : bySeverity.medium ? "medium"
    : bySeverity.low ? "low" : "info";

  return {
    tool: "agent-skill-guard",
    version: "0.7.0",
    scannedFiles: uniqueFiles,
    summary: {
      files: uniqueFiles.length,
      findings: findings.length,
      suppressed: suppressed.length,
      score,
      risk,
      bySeverity,
      permissions: [...permissions].sort(),
      catalog,
      identity: { namedSkills: identity.namedSkills, duplicateNames: identity.duplicateNames, shadowed: identity.shadowed },
      trustBoundary,
      symlinks: { total: symlinks.length, escaping: escapingSymlinks },
      installSurface,
      ...(reliability ? { reliability } : {}),
    },
    findings,
    suppressed,
  };
}

export function toMarkdown(report) {
  const lines = [
    "# Agent Skill Guard report",
    "",
    `- Files scanned: ${report.summary.files}`,
    `- Findings: ${report.summary.findings}`,
    `- Suppressed: ${report.summary.suppressed}`,
    `- Risk: **${report.summary.risk}** (score ${report.summary.score})`,
    `- Permissions observed: ${report.summary.permissions.join(", ") || "none"}`,
    ...(report.summary.reliability ? [
      `- Skill reliability: ${report.summary.reliability.skills} SKILL.md checked, ` +
        `${report.summary.reliability.missingStopCondition} without stop condition, ` +
        `${report.summary.reliability.missingEscalation} without escalation, ` +
        `${report.summary.reliability.undated} undated, ${report.summary.reliability.stale} stale ` +
        `(> ${report.summary.reliability.maxSkillAgeDays} days), ${report.summary.reliability.invalidDate} invalid date`,
    ] : []),
    ...(report.summary.installSurface ? [
      `- Install surface: ${report.summary.installSurface.lifecycleScripts} lifecycle script(s) in ` +
        `${report.summary.installSurface.packageJsonFiles} package.json, ` +
        `${report.summary.installSurface.scriptFiles} install/setup script(s) ` +
        `(${report.summary.installSurface.outboundScripts} with outbound calls), ` +
        `${report.summary.installSurface.binaries} binary payload(s)`,
    ] : []),
    ...(report.summary.trustBoundary ? [
      `- Trust boundary: ${report.summary.trustBoundary.externalInput} of ${report.summary.trustBoundary.skills} SKILL.md consume external content, ` +
        `${report.summary.trustBoundary.missingBoundary} without an untrusted-data boundary; ` +
        `${report.summary.identity?.duplicateNames ?? 0} shadowed skill name(s), ` +
        `${report.summary.symlinks?.escaping ?? 0} escaping symlink(s) of ${report.summary.symlinks?.total ?? 0}`,
    ] : []),
    ...(report.summary.catalog ? [
      `- Catalog bodies: ${report.summary.catalog.uniqueBodies} unique of ${report.summary.catalog.files} files` +
        ` (${report.summary.catalog.duplicateFiles} duplicates, largest shared body ${report.summary.catalog.largestGroup}` +
        ` = ${Math.round(report.summary.catalog.sharedBaseShare * 100)}%)`,
    ] : []),
    "",
  ];
  for (const group of report.summary.catalog?.duplicateGroups ?? []) {
    lines.push(`Duplicate body \`${group.hash}\` shared by ${group.count} files:`, "",
      ...group.files.map((f) => `- \`${f}\``), "");
  }
  if (!report.findings.length) lines.push("No findings.", "");
  for (const finding of report.findings) {
    lines.push(
      `## ${finding.severity.toUpperCase()} ${finding.ruleId}: ${finding.title}`,
      "",
      `- Location: \`${finding.file}:${finding.line}:${finding.column}\``,
      `- Category: ${finding.category}`,
      `- Evidence: \`${finding.evidence.replaceAll("`", "\\`")}\``,
      `- Advice: ${finding.advice}`,
      `- Fingerprint: \`${finding.fingerprint}\``,
      "",
    );
  }
  return lines.join("\n");
}

export function toSarif(report) {
  const level = { info: "note", low: "note", medium: "warning", high: "error", critical: "error" };
  const usedRules = [...new Map(report.findings.map((finding) => [finding.ruleId, finding])).values()];
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "agent-skill-guard",
        version: report.version,
        informationUri: "https://github.com/sivien10969/agent-skill-guard",
        rules: usedRules.map((finding) => ({
          id: finding.ruleId,
          name: finding.title.replaceAll(/[^A-Za-z0-9]/g, ""),
          shortDescription: { text: finding.title },
          fullDescription: { text: finding.advice },
          defaultConfiguration: { level: level[finding.severity] },
          properties: { severity: finding.severity, category: finding.category },
        })),
      }},
      results: report.findings.map((finding) => ({
        ruleId: finding.ruleId,
        level: level[finding.severity],
        message: { text: `${finding.title}. ${finding.advice}` },
        partialFingerprints: { agentSkillGuard: finding.fingerprint },
        locations: [{ physicalLocation: {
          artifactLocation: { uri: finding.file },
          region: { startLine: finding.line, startColumn: finding.column, snippet: { text: finding.evidence } },
        }}],
      })),
    }],
  };
}

export function formatReport(report, format = "json") {
  if (format === "json") return `${JSON.stringify(report, null, 2)}\n`;
  if (format === "markdown" || format === "md") return toMarkdown(report);
  if (format === "sarif") return `${JSON.stringify(toSarif(report), null, 2)}\n`;
  throw new Error(`Unsupported format: ${format}`);
}
