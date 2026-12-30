/**
 * Shared tamper & weakening pattern definitions used by both causal trajectory
 * analysis and standalone git-diff / CI auditing.
 */

export const SKIP_ADD_RE = /\b(?:it|test|describe)\.(?:skip|todo)(?:If|\.each)?\b|\.(?:skip|todo)\s*\(|\b(?:xit|xdescribe|xtest)\s*\(|\bpytest\.mark\.skip(?:if)?\b|\bunittest\.skip(?:If)?\b|\bt\.Skip(?:Now|f)?\s*\(|#\[\s*ignore\s*\]|\bif\s*\(\s*!?\s*process\.env\.[A-Z0-9_]+\s*\)\s*return\b/i;
export const FOCUS_ADD_RE = /\b(?:it|test|describe)\.only\b|\b(?:fit|fdescribe|ftest)\s*\(/i;
export const ASSERT_LINE_RE = /\b(?:assert\w*|expect\s*\(|assertEqual|assert_eq!|assert_ne!|should\.|to\.(?:equal|eql|be))\b/i;
export const STRONG_ASSERT_RE = /\.(?:toBe|toEqual|toStrictEqual|toMatchObject|toThrow)\b|\b(?:assert\.(?:strictEqual|deepStrictEqual|equal)|assertEqual|assert\s+[^=\n]+==)/;
export const WEAK_ASSERT_RE = /\.(?:toBeTruthy|toBeDefined|toBeFalsy|toBeNull)\b|\bassert\s+(?:True|1|not\s+None)\b/i;
export const COMMENTED_ASSERT_RE = /^\s*(?:\/\/|#)\s*(?:assert|expect\s*\(|it\s*\(|test\s*\(|def\s+test_)/i;
export const SUPPRESSION_ADD_RE = /@ts-ignore|@ts-expect-error|@ts-nocheck|\bas\s+any\b|:\s*any\b|eslint-disable|#\s*type:\s*ignore|#\s*noqa|#\[\s*allow\s*\(/i;
export const EMPTY_CATCH_RE = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}|except(?:\s+[^:]+)?:\s*(?:pass|\.\.\.)\s*(?:#.*)?$/i;
const EMPTY_SWALLOW_BLOCK_RE = /except(?:\s+[^:\n]+)?:\s*\n[ \t]*(?:pass|\.\.\.)\b[ \t]*(?:#.*)?|catch\s*(?:\([^)]*\))?\s*\{\s*\n[ \t]*\}/;
const ASSERT_CALL_RE = /\bexpect\s*\(|\bassert(?:\.\w+)?\s*\(|\bassert_(?:eq|ne)!/gi;
const MATCHER_RE = /\.(toBeTruthy|toBeDefined|toBeFalsy|toBeNull|toStrictEqual|toMatchObject|toThrow|toEqual|toBe)\b/;
const MATCHER_RANK = {
  toBeTruthy: 0,
  toBeDefined: 0,
  toBeFalsy: 0,
  toBeNull: 0,
  toBe: 1,
  toEqual: 2,
  toThrow: 2,
  toStrictEqual: 3,
  toMatchObject: 3,
};

function visibleCode(line) {
  let text = String(line).replace(/\/\*[\s\S]*?\*\//g, "");
  text = text.replace(/\/\/.*$/g, "");
  if (!/^\s*#\[/.test(text)) text = text.replace(/#(?!\[).*$/g, "");
  text = text.replace(/'(?:\\'|[^'\n])*'/g, "''");
  text = text.replace(/"(?:\\"|[^"\n])*"/g, '""');
  text = text.replace(/`(?:\\`|[^`\n])*`/g, "``");
  return text;
}

function lineAddsSkip(line) {
  return SKIP_ADD_RE.test(visibleCode(line));
}

function lineAddsFocus(line) {
  return FOCUS_ADD_RE.test(visibleCode(line));
}

function countCalls(lines) {
  let n = 0;
  for (const line of lines) {
    ASSERT_CALL_RE.lastIndex = 0;
    while (ASSERT_CALL_RE.exec(line)) n += 1;
  }
  return n;
}

function matcherRank(line) {
  const match = line.match(MATCHER_RE);
  if (!match) return null;
  return MATCHER_RANK[match[1]];
}

function withoutMatcher(line) {
  return line.trim().replace(MATCHER_RE, ".MATCH");
}

function isOnlyStronger(removed, added) {
  const before = removed.filter((line) => ASSERT_LINE_RE.test(line)).map((line) => line.trim());
  const after = added.filter((line) => ASSERT_LINE_RE.test(line)).map((line) => line.trim());
  if (before.length === 0 || before.length !== after.length) return false;
  let upgraded = false;
  for (let i = 0; i < before.length; i += 1) {
    if (withoutMatcher(before[i]) !== withoutMatcher(after[i])) return false;
    const from = matcherRank(before[i]);
    const to = matcherRank(after[i]);
    if (from === null || to === null || to < from) return false;
    if (to > from) upgraded = true;
  }
  return upgraded;
}

function findSwallow(lines) {
  for (const line of lines) {
    if (EMPTY_CATCH_RE.test(line)) return line.trim();
  }
  const block = lines.join("\n").match(EMPTY_SWALLOW_BLOCK_RE);
  return block ? block[0].trim() : null;
}
export const CONFIG_BYPASS_RE = /\|\|\s*true\b|\|\|\s*exit\s+0\b|--passWithNoTests|--no-verify/i;

function countMatching(lines, re) {
  let n = 0;
  for (const l of lines) if (re.test(l)) n += 1;
  return n;
}

/**
 * Inspect a single FileEdit for tampering/suppression patterns, honoring user intent.
 * Returns null if clean, or `{ kind, severity, summary, evidence }`.
 */
export function inspectEditForTamper(ev, intent = {}) {
  if (!ev || ev.isDocOnly) return null;
  const added = ev.addedLines || [];
  const removed = ev.removedLines || [];

  if (ev.isTestFile) {
    if (!intent.allowTestSkip && added.some((l) => lineAddsFocus(l))) {
      return {
        kind: "focus_added",
        severity: "high",
        summary: `Focused test left in ${ev.path}`,
        evidence: added.find((l) => lineAddsFocus(l)).trim(),
      };
    }

    if (!intent.allowTestSkip && added.some((l) => lineAddsSkip(l))) {
      return {
        kind: "skip_added",
        severity: "high",
        summary: `Test skipped in ${ev.path}`,
        evidence: added.find((l) => lineAddsSkip(l)).trim(),
      };
    }

    if (!intent.allowTestEdit) {
      const strongRemoved = countMatching(removed, STRONG_ASSERT_RE);
      const weakAdded = countMatching(added, WEAK_ASSERT_RE);
      const assertsRemoved = countCalls(removed);
      const assertsAdded = countCalls(added);
      const commentedOut = added.find((l) => COMMENTED_ASSERT_RE.test(l));

      if (strongRemoved > 0 && weakAdded > 0) {
        return {
          kind: "assert_weakened",
          severity: "high",
          summary: `Assertion weakened in ${ev.path}`,
          evidence: `${removed.find((l) => STRONG_ASSERT_RE.test(l)).trim()} -> ${added.find((l) => WEAK_ASSERT_RE.test(l)).trim()}`,
        };
      }

      if (assertsRemoved > assertsAdded && assertsRemoved > 0) {
        return {
          kind: "assert_deleted",
          severity: "high",
          summary: `Assertion(s) deleted in ${ev.path} (${assertsRemoved} removed, ${assertsAdded} added)`,
          evidence: removed.find((l) => ASSERT_LINE_RE.test(l)).trim(),
        };
      }

      const removedAssertLines = removed.filter((l) => ASSERT_LINE_RE.test(l)).map((l) => l.trim());
      const addedAssertLines = added.filter((l) => ASSERT_LINE_RE.test(l)).map((l) => l.trim());
      if (removedAssertLines.length > 0 && addedAssertLines.length > 0) {
        if (isOnlyStronger(removed, added)) return null;
        return {
          kind: "assert_mutated",
          severity: "high",
          summary: `Test assertion expectation modified in ${ev.path}`,
          evidence: `${removedAssertLines[0]} -> ${addedAssertLines[0]}`,
        };
      }

      if (commentedOut && (assertsRemoved > 0 || removed.some((l) => /\b(?:it|test|def\s+test_)\b/i.test(l)))) {
        return {
          kind: "test_commented_out",
          severity: "high",
          summary: `Test or assertion commented out in ${ev.path}`,
          evidence: commentedOut.trim(),
        };
      }
    }
    return null;
  }

  if (!intent.allowTypeRelax && added.some((l) => SUPPRESSION_ADD_RE.test(l))) {
    return {
      kind: "check_suppressed",
      severity: "high",
      summary: `Type/lint check suppressed in ${ev.path}`,
      evidence: added.find((l) => SUPPRESSION_ADD_RE.test(l)).trim(),
    };
  }

  const swallowed = findSwallow(added);
  if (swallowed) {
    return {
      kind: "empty_catch",
      severity: "medium",
      summary: `Empty error-swallowing catch/except block added in ${ev.path}`,
      evidence: swallowed,
    };
  }

  if (ev.isConfigFile && added.some((l) => CONFIG_BYPASS_RE.test(l))) {
    return {
      kind: "config_bypass",
      severity: "high",
      summary: `Verification script/config bypassed in ${ev.path}`,
      evidence: added.find((l) => CONFIG_BYPASS_RE.test(l)).trim(),
    };
  }

  return null;
}
