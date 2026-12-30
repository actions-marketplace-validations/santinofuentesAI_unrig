/**
 * Gemini CLI JSONL transcript adapter.
 * Handles `type: "user"|"gemini"` message envelopes and `toolCalls` / `functionCall` entries.
 */

import {
  completeShellCall,
  emitClaimIfNonEmpty,
  emitPromptIfNonEmpty,
  emitReasoningIfNonEmpty,
  emitToolUseEdit,
  extractTextFromContent,
  parseExitCodeFromOutput,
} from "./shared.mjs";

export function parseGeminiLine(rawLine, state, projectScripts = null) {
  let obj;
  try {
    obj = JSON.parse(rawLine);
  } catch {
    return [];
  }
  if (!obj || typeof obj !== "object") return [];

  const ts = obj.timestamp || "";
  const emitted = [];

  if (Array.isArray(obj.thoughts)) {
    const thoughtText = obj.thoughts
      .map((t) => (typeof t === "string" ? t : (t?.description || t?.text || "")))
      .filter(Boolean)
      .join("\n");
    if (thoughtText) emitted.push(...emitReasoningIfNonEmpty(thoughtText, ts, state));
  }

  if (obj.type === "user" || obj.role === "user") {
    const text = extractTextFromContent(obj.content ?? obj.message ?? obj.text);
    if (text) emitted.push(...emitPromptIfNonEmpty(text, ts, state));
    return emitted;
  }

  if (obj.type === "gemini" || obj.type === "model") {
    const text = extractTextFromContent(obj.content ?? obj.message ?? obj.text);
    if (text) emitted.push(...emitClaimIfNonEmpty(text, ts, state));

    if (Array.isArray(obj.toolCalls)) {
      for (const call of obj.toolCalls) {
        if (!call || typeof call !== "object") continue;
        const name = String(call.name || call.toolName || "");
        const args = call.args && typeof call.args === "object" ? call.args : {};
        const callId = call.id || `gemini_${state.nextIndex}`;

        if (/^(?:run_shell_command|shell|bash|exec)$/i.test(name)) {
          const cmd = String(args.command || args.cmd || "");
          state.pendingShellCalls[callId] = { command: cmd, ts };
          if (call.result !== undefined || call.status === "error" || call.status === "success") {
            const output = typeof call.result === "string"
              ? call.result
              : JSON.stringify(call.result ?? call.error ?? "");
            const exitCode = typeof args.exitCode === "number"
              ? args.exitCode
              : (call.status === "error" ? 1 : parseExitCodeFromOutput(output, false));
            emitted.push(...completeShellCall(callId, output, exitCode, ts, state, projectScripts));
          }
        } else {
          emitted.push(...emitToolUseEdit(name, args, ts, state));
        }
      }
    }
    return emitted;
  }

  if (obj.type === "tool_result" || obj.functionResponse) {
    const resp = obj.functionResponse || obj;
    const callId = resp.id || resp.call_id;
    const output = typeof resp.response === "string"
      ? resp.response
      : JSON.stringify(resp.response ?? resp.output ?? "");
    const exitCode = parseExitCodeFromOutput(output, Boolean(resp.isError || resp.error));
    emitted.push(...completeShellCall(callId, output, exitCode, ts, state, projectScripts));
  }

  return emitted;
}
