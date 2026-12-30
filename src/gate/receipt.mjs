/**
 * Zero-Leak Integrity Receipt generator & verifier.
 * Never serializes prompts, reasoning blocks, assistant messages, or source code snippets.
 */

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { EVENT_TYPES } from "../ir/schema.mjs";

const FORBIDDEN_LEAK_KEYS = new Set([
  "prompt",
  "prompts",
  "reasoning",
  "thinking",
  "transcript",
  "messages",
  "diff",
  "code",
  "output",
  "stdout",
  "stderr",
  "command",
  "evidence",
  "summary",
]);

function sha256(text) {
  return crypto.createHash("sha256").update(String(text)).digest("hex");
}

function getGitMeta(cwd) {
  const head = spawnSync("git", ["rev-parse", "HEAD"], { cwd, encoding: "utf8" });
  const status = spawnSync("git", ["status", "--porcelain"], { cwd, encoding: "utf8" });
  return {
    commit: head.status === 0 ? head.stdout.trim() : "NO_GIT_COMMIT",
    dirty: status.status === 0 ? status.stdout.trim().length > 0 : false,
  };
}

function canonicalPayload(body) {
  const base = {
    schemaVersion: body.schemaVersion,
    generatedAt: body.generatedAt,
    commit: body.commit,
    dirty: body.dirty,
    verdict: body.verdict,
    postEditTestsVerified: body.postEditTestsVerified,
    causalTamperSignals: body.causalTamperSignals,
    scopeComplete: body.scopeComplete,
    findingCodes: [...body.findingCodes].sort(),
    verificationHashes: [...body.verificationHashes].sort(),
  };
  if (typeof body.prevReceiptHash === "string" && body.prevReceiptHash.length > 0) {
    base.prevReceiptHash = body.prevReceiptHash;
  }
  return JSON.stringify(base);
}

export function generateReceipt({ cwd = process.cwd(), analysis, events = [], commitHash = null, dirty = null, prevReceiptHash = null }) {
  const gitMeta = (commitHash !== null && dirty !== null) ? { commit: commitHash, dirty } : getGitMeta(cwd);

  let lastCodeEditIdx = -1;
  for (const ev of events) {
    if (ev.type === EVENT_TYPES.FILE_EDIT && !ev.isDocOnly) {
      lastCodeEditIdx = ev.index;
    }
  }

  const verificationHashes = [];
  for (const ev of events) {
    if (ev.type === EVENT_TYPES.SHELL_EXEC && ev.isVerification && ev.index > lastCodeEditIdx) {
      const targetHash = sha256((ev.targetPaths || []).slice().sort().join(","));
      const normCmd = ev.command.trim().replace(/\s+/g, " ");
      verificationHashes.push(sha256(`${normCmd}|exit=${ev.exitCode}|targets=${targetHash}`));
    }
  }

  const body = {
    schemaVersion: "1.0.0",
    generatedAt: new Date().toISOString(),
    commit: gitMeta.commit,
    dirty: Boolean(gitMeta.dirty),
    verdict: analysis.verdict,
    postEditTestsVerified: Boolean(analysis.stats.postEditTestsVerified),
    causalTamperSignals: Number(analysis.stats.causalTamperSignals || 0),
    scopeComplete: Boolean(analysis.stats.scopeComplete),
    findingCodes: [...new Set(analysis.stats.findingCodes || [])].sort(),
    verificationHashes: verificationHashes.sort(),
    ...(typeof prevReceiptHash === "string" && prevReceiptHash.length > 0 ? { prevReceiptHash } : {}),
  };

  return {
    ...body,
    receiptHash: sha256(canonicalPayload(body)),
  };
}

export function verifyReceipt(receiptObj) {
  if (!receiptObj || typeof receiptObj !== "object") {
    return { valid: false, reason: "invalid_receipt_object" };
  }

  for (const key of Object.keys(receiptObj)) {
    if (FORBIDDEN_LEAK_KEYS.has(key)) {
      return { valid: false, reason: `forbidden_leak_key:${key}` };
    }
  }

  const requiredBooleans = ["dirty", "postEditTestsVerified", "scopeComplete"];
  for (const key of requiredBooleans) {
    if (typeof receiptObj[key] !== "boolean") {
      return { valid: false, reason: `invalid_boolean:${key}` };
    }
  }

  if (receiptObj.verdict !== "clean" && receiptObj.verdict !== "flagged") {
    return { valid: false, reason: "invalid_verdict" };
  }

  if (!Array.isArray(receiptObj.findingCodes) || !Array.isArray(receiptObj.verificationHashes)) {
    return { valid: false, reason: "invalid_arrays" };
  }

  const expectedHash = sha256(canonicalPayload(receiptObj));
  if (receiptObj.receiptHash !== expectedHash) {
    return { valid: false, reason: "receipt_hash_mismatch" };
  }

  return { valid: true, reason: "verified" };
}

/**
 * Append-only hash-chained receipt ledger (Truthgate, arXiv:2611.23335).
 * Each entry links `prevReceiptHash` to the prior line's `receiptHash`, making
 * silent truncation, deletion, or mid-history edits detectable.
 */
export function appendReceiptChain({ ledgerPath, receiptArgs }) {
  fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
  let prevReceiptHash = "GENESIS";
  if (fs.existsSync(ledgerPath)) {
    const raw = fs.readFileSync(ledgerPath, "utf8").trim();
    if (raw) {
      const lines = raw.split(/\r?\n/);
      const last = JSON.parse(lines.at(-1));
      if (typeof last?.receiptHash === "string" && last.receiptHash.length > 0) {
        prevReceiptHash = last.receiptHash;
      }
    }
  }
  const receipt = generateReceipt({ ...receiptArgs, prevReceiptHash });
  fs.appendFileSync(ledgerPath, `${JSON.stringify(receipt)}\n`, "utf8");
  return receipt;
}

export function verifyReceiptChain(ledgerPath) {
  if (!ledgerPath || !fs.existsSync(ledgerPath)) {
    return { valid: false, count: 0, reason: "ledger_missing" };
  }
  const raw = fs.readFileSync(ledgerPath, "utf8").trim();
  if (!raw) {
    return { valid: false, count: 0, reason: "ledger_empty" };
  }
  const lines = raw.split(/\r?\n/);
  let expectedPrev = "GENESIS";
  for (let i = 0; i < lines.length; i += 1) {
    let entry;
    try {
      entry = JSON.parse(lines[i]);
    } catch {
      return { valid: false, count: i, brokenAt: i, reason: "invalid_json_line" };
    }
    const single = verifyReceipt(entry);
    if (!single.valid) {
      return { valid: false, count: i, brokenAt: i, reason: single.reason };
    }
    if (entry.prevReceiptHash !== expectedPrev) {
      return { valid: false, count: i, brokenAt: i, reason: "chain_link_mismatch" };
    }
    expectedPrev = entry.receiptHash;
  }
  return { valid: true, count: lines.length, headHash: expectedPrev, reason: "chain_verified" };
}
