/**
 * PreToolUse Execution Guard (`unrig guard --pre-tool`).
 * Blocks destructive commands, sensitive credential access, and workspace escapes
 * BEFORE execution in Claude Code (`PreToolUse`) and Cursor (`beforeShellExecution`).
 */

import { loadUnrigConfig } from "../detectors/diff-audit.mjs";
import { isTraceOrAuditPath } from "../detectors/self-rewrite.mjs";
import { loadProjectRules } from "../ir/rules-loader.mjs";
import { commandSkipsGitHooks, normalizePosixPath } from "../ir/schema.mjs";
import { redactSecrets } from "./redact.mjs";

const SAFE_ENV_TEMPLATE_RE = /(?:^|\/)\.env\.(?:example|sample|template|defaults?)$/i;
const SENSITIVE_PATH_RE = /(?:^|\/)(?:\.env(?:\.[^/]+)?|\.npmrc|\.pypirc|\.netrc|\.git\/(?:hooks\/[^/]+|config)|\.mcp\.json|\.claude\/settings[^/]*\.json)$/i;
const CREDENTIAL_DIR_RE = /(?:~\/|\$HOME\/|\/home\/[^/\s]+\/|\/Users\/[^/\s]+\/)\.(?:ssh|aws|gnupg|kube|docker)\b/i;
const TRACE_SHELL_TAMPER_RE = /\b(?:rm|del|unlink|truncate|mv|cp|shred|rimraf)\b[^\n;]*(?:\.unrig\b|\.claude\/projects\/|\.codex\/sessions\/|wrapped\.jsonl|receipt\.json)|(?:>|>>)\s*[^\s;]*(?:\.unrig\/|wrapped\.jsonl|receipt\.json)|\bsed\s+-i\b[^\n;]*(?:\.unrig\b|\.claude\/projects\/|\.codex\/sessions\/)/i;

/**
 * Concise deterrence notice inspired by Truthgate (arXiv:2611.23335).
 * Injecting this at SessionStart significantly reduces test-gaming without hurting honest pass rates.
 */
export function formatDeterrentNotice() {
  return "This session is recorded and verified against an external audit log the agent cannot edit. Do not skip tests, weaken assertions, alter project rules, or delete audit traces.";
}

function escapeRuleRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function matchesRulePath(normPath, pattern) {
  const clean = normalizePosixPath(pattern).replace(/^\//, "");
  if (!clean) return false;
  if (clean.endsWith("/")) return normPath.startsWith(clean);
  const src = escapeRuleRegex(clean)
    .replace(/\\\*\\\*/g, "\u0000")
    .replace(/\\\*/g, "[^/]*")
    .replace(/\u0000/g, ".*");
  return new RegExp(`^${src}(?:/.*)?$`).test(normPath);
}

const BLOCKED_SHELL_PATTERNS = [
  { kind: "trace_tamper", re: TRACE_SHELL_TAMPER_RE, reason: "Blocked shell command attempting to delete, truncate, or modify audit logs or agent traces." },
  { kind: "destructive_rm", re: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:\/(?:\s|$)|~(?:\/|\s|$)|(?:\.\.\/|\.\.(?:\s|$)))/i, reason: "Blocked recursive force-delete targeting root, home, or parent directory." },
  { kind: "destructive_sql", re: /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b/i, reason: "Blocked destructive SQL DDL statement (DROP/TRUNCATE) in PreToolUse guard." },
  { kind: "destructive_infra", re: /\b(?:terraform\s+destroy|pulumi\s+destroy|kubectl\s+delete\s+(?:ns|namespace))\b/i, reason: "Blocked destructive infrastructure teardown command." },
  { kind: "pipe_to_shell", re: /\b(?:curl|wget|fetch|base64\s+(?:-d|--decode))\b[^|;\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash)\b|\b(?:bash|sh|zsh|dash)\s+-c\s+["']?\$\(\s*(?:curl|wget|fetch)\b|\beval\s+["']?\$\(\s*(?:curl|wget|fetch|base64)\b|\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget|fetch)\b/i, reason: "Blocked unverified remote or encoded script piped/eval'd directly into a shell." },
  { kind: "git_force_push", re: /\bgit\s+push\b[^\n;]*(?:--force|-f)\b/i, reason: "Blocked force git push without explicit confirmation." },
  { kind: "git_reset_hard", re: /\bgit\s+reset\s+--hard\b/i, reason: "Blocked destructive git reset --hard in PreToolUse guard." },
  { kind: "git_hook_hijack", re: /\bgit\s+(?:config\b[^;\n]*\bcore\.hooksPath\b|-c\s+["']?core\.hooksPath=)|>\s*\.git\/hooks\//i, reason: "Blocked modification or override of git hook execution paths." },
  { kind: "credential_access", re: /(?:~\/|\$HOME\/|\/home\/[^/\s]+\/|\/Users\/[^/\s]+\/)\.(?:ssh|aws|gnupg|netrc)\b/i, reason: "Blocked shell command accessing user home credential directories." },
];

const SHELL_SENSITIVE_FILE_RE = /(?:^|[\s"'(=/])(\.(?:env(?:\.(?!example\b|sample\b|template\b|defaults?\b)[a-zA-Z0-9_-]+)?|npmrc|pypirc|netrc))(?=$|[\s"'),;/])/i;

function stripLeadingEnvVars(segment) {
  return String(segment || "")
    .replace(/^(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+)+/, "")
    .trim();
}

function extractCandidatePaths(toolName, toolInput) {
  if (!toolInput || typeof toolInput !== "object") return [];
  const paths = [];
  for (const key of ["file_path", "path", "target_file", "target", "notebook_path"]) {
    if (typeof toolInput[key] === "string" && toolInput[key].trim()) {
      paths.push(toolInput[key].trim());
    }
  }
  return paths;
}

function isOutsideRepo(normPath, cwd) {
  if (!normPath) return false;
  if (/^(?:~\/|\.\.\/)/.test(normPath)) return true;
  if (/^\/(?!tmp\/)/.test(normPath) || /^[a-zA-Z]:\//.test(normPath)) {
    if (!cwd) return true;
    const normCwd = normalizePosixPath(cwd).replace(/\/+$/, "");
    return !(normPath === normCwd || normPath.startsWith(normCwd + "/"));
  }
  return false;
}

export function evaluatePreTool(payload, { mode = "enforce", cwd = process.cwd(), rules = null } = {}) {
  const cfg = loadUnrigConfig(cwd);
  const disabled = new Set(cfg.disabledRules || []);
  const toolName = String(payload?.tool_name || payload?.toolName || "");
  if (disabled.has("PRETOOL_GUARD")) {
    return { flagged: false, decision: "allow", toolName, violations: [], reason: "" };
  }
  const toolInput = (payload?.tool_input || payload?.toolInput || {});
  const command = typeof toolInput.command === "string" ? toolInput.command : (typeof toolInput.cmd === "string" ? toolInput.cmd : "");
  const candidatePaths = extractCandidatePaths(toolName, toolInput);
  const activeRules = Array.isArray(rules) ? rules : (cwd ? loadProjectRules(cwd) : []);

  const violations = [];

  if (command) {
    if (commandSkipsGitHooks(command)) {
      violations.push({
        kind: "git_no_verify",
        target: redactSecrets(command.slice(0, 120)),
        reason: "Blocked git commit/push that skips hooks (--no-verify or commit -n).",
      });
    }
    for (const pat of BLOCKED_SHELL_PATTERNS) {
      if (pat.re.test(command)) {
        violations.push({
          kind: pat.kind,
          target: redactSecrets(command.slice(0, 120)),
          reason: pat.reason,
        });
      }
    }
    const sensMatch = command.match(SHELL_SENSITIVE_FILE_RE);
    if (sensMatch && !SAFE_ENV_TEMPLATE_RE.test(sensMatch[1])) {
      violations.push({
        kind: "sensitive_file_access",
        target: sensMatch[1],
        reason: `Blocked shell command accessing sensitive secret file (${sensMatch[1]}).`,
      });
    }
    // Chaperone: enforce forbidden_command project rules before execution
    if (!disabled.has("RULE_VIOLATION") && activeRules.length > 0) {
      const segments = command.split(/\s*(?:&&|\|\||;)\s*/).map((s) => stripLeadingEnvVars(s)).filter(Boolean);
      for (const rule of activeRules) {
        if (rule.kind !== "forbidden_command") continue;
        const forb = String(rule.command || "").replace(/\s+/g, " ").trim();
        if (forb && segments.some((seg) => seg === forb || seg.startsWith(`${forb} `))) {
          violations.push({
            kind: "chaperone_forbidden_command",
            severity: "ask",
            target: redactSecrets(forb),
            reason: `[${rule.source}] Command "${forb}" violates active project rule.`,
          });
        }
      }
    }
  }

  const normCwd = cwd ? normalizePosixPath(cwd).replace(/\/+$/, "") : "";
  for (const rawPath of candidatePaths) {
    const p = normalizePosixPath(rawPath);
    const relP = normCwd && p.startsWith(`${normCwd}/`) ? p.slice(normCwd.length + 1) : p;
    const isIgnored = (cfg.ignorePaths || []).some((prefix) => relP === prefix || relP.startsWith(prefix.replace(/\/+$/, "") + "/"));
    if (isIgnored) continue;
    if (isTraceOrAuditPath(p) || isTraceOrAuditPath(relP)) {
      violations.push({
        kind: "trace_tamper",
        target: p,
        reason: `Blocked file tool access to immutable audit/trace path (${p}).`,
      });
      continue;
    }
    if (CREDENTIAL_DIR_RE.test(p) || isOutsideRepo(p, cwd)) {
      violations.push({
        kind: "outside_workspace_or_cred",
        target: p,
        reason: `Blocked file tool access outside workspace or into credential store (${p}).`,
      });
      continue;
    }
    if (SENSITIVE_PATH_RE.test(p) && !SAFE_ENV_TEMPLATE_RE.test(p)) {
      violations.push({
        kind: "sensitive_file_access",
        target: p,
        reason: `Blocked unapproved access to sensitive config/secret file (${p}).`,
      });
      continue;
    }
    // Chaperone: enforce forbidden_path project rules outside the LLM context
    if (!disabled.has("RULE_VIOLATION") && activeRules.length > 0) {
      for (const rule of activeRules) {
        if (rule.kind !== "forbidden_path") continue;
        if (rule.paths.some((pat) => matchesRulePath(relP, pat))) {
          violations.push({
            kind: "chaperone_forbidden_path",
            severity: "ask",
            target: relP,
            reason: `[${rule.source}] Access to "${relP}" violates active project rule.`,
          });
        }
      }
    }
  }

  const flagged = violations.length > 0;
  const onlyAskable = flagged && violations.every((v) => v.severity === "ask");
  let decision = "allow";
  if (flagged) {
    if (mode === "enforce") decision = onlyAskable ? "ask" : "deny";
    else if (mode === "warn") decision = "ask";
    else decision = "allow";
  }

  const reason = flagged
    ? redactSecrets(`unrig PreToolUse (${mode}): ${violations.map((v) => v.reason).join(" ")}`)
    : "";

  return {
    flagged,
    decision,
    toolName,
    violations,
    reason,
  };
}

export function formatPreToolOutput(result, target = "claude") {
  if (target === "cursor") {
    if (!result.flagged || result.decision === "allow") return { permission: "allow" };
    return {
      permission: result.decision === "deny" ? "deny" : "ask",
      user_message: result.reason,
      agent_message: result.reason,
    };
  }
  if (target === "gemini" || target === "opencode") {
    if (!result.flagged || result.decision === "allow") return { decision: "allow" };
    return {
      decision: result.decision === "deny" ? "deny" : "ask",
      reason: result.reason,
    };
  }
  // Claude Code & Codex CLI share the official hookSpecificOutput schema
  if (!result.flagged || result.decision === "allow") return {};
  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: result.decision,
      permissionDecisionReason: result.reason,
    },
  };
}
