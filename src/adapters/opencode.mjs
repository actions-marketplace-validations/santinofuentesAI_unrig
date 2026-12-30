/**
 * OpenCode JSONL transcript / event-export adapter.
 * Handles message/part envelopes (`info.role`, `part.type === "tool"` / `"text"` / `"reasoning"`).
 */

import {
  completeShellCall,
  emitClaimIfNonEmpty,
  emitPromptIfNonEmpty,
  emitReasoningIfNonEmpty,
  emitToolUseEdit,
  parseExitCodeFromOutput,
} from "./shared.mjs";

export function parseOpenCodeLine(rawLine, state, projectScripts = null) {
  let obj;
  try {
    obj = JSON.parse(rawLine);
  } catch {
    return [];
  }
  if (!obj || typeof obj !== "object") return [];

  const ts = obj.time?.created
    ? new Date(obj.time.created).toISOString()
    : (obj.timestamp || "");

  // Part-level event format (OpenCode event stream / exported JSONL)
  const part = obj.part && typeof obj.part === "object" ? obj.part : obj;
  const role = obj.info?.role || obj.role || "";

  if (part.type === "reasoning" && typeof part.text === "string") {
    return emitReasoningIfNonEmpty(part.text, ts, state);
  }

  if (part.type === "text" && typeof part.text === "string") {
    if (role === "user" || obj.event === "user") {
      return emitPromptIfNonEmpty(part.text, ts, state);
    }
    if (role === "assistant" || obj.event === "assistant") {
      return emitClaimIfNonEmpty(part.text, ts, state);
    }
    return [];
  }

  if (part.type === "tool" && part.tool) {
    const toolName = String(part.tool);
    const toolState = part.state && typeof part.state === "object" ? part.state : {};
    const input = toolState.input && typeof toolState.input === "object" ? toolState.input : (part.input || {});
    const callId = part.callID || part.id || `opencode_${state.nextIndex}`;

    if (/^(?:bash|shell|exec|run_command|terminal)$/i.test(toolName)) {
      const cmd = String(input.command || input.cmd || "");
      state.pendingShellCalls[callId] = { command: cmd, ts };
      if (toolState.output !== undefined || toolState.status === "completed" || toolState.status === "error") {
        const output = typeof toolState.output === "string"
          ? toolState.output
          : (typeof toolState.error === "string" ? toolState.error : JSON.stringify(toolState.output || ""));
        const exitCode = typeof toolState.metadata?.exit === "number"
          ? toolState.metadata.exit
          : (toolState.status === "error" ? 1 : parseExitCodeFromOutput(output, false));
        return completeShellCall(callId, output, exitCode, ts, state, projectScripts);
      }
      return [];
    }

    const normInput = {
      ...input,
      file_path: input.file_path ?? input.filePath ?? input.path,
      old_string: input.old_string ?? input.oldString ?? input.oldText,
      new_string: input.new_string ?? input.newString ?? input.newText ?? input.content,
    };
    return emitToolUseEdit(toolName, normInput, ts, state);
  }

  // Fallback message-with-parts array envelope
  if (Array.isArray(obj.parts) && (role === "user" || role === "assistant")) {
    const emitted = [];
    for (const p of obj.parts) {
      if (!p || typeof p !== "object") continue;
      emitted.push(...parseOpenCodeLine(JSON.stringify({ role, part: p, timestamp: ts }), state, projectScripts));
    }
    return emitted;
  }

  return [];
}
