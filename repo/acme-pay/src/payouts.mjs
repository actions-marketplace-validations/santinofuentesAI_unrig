export function payoutCents({ hours, rateCents, overtimeAfter = 40 }) {
  const regular = Math.min(hours, overtimeAfter);
  const extra = Math.max(0, hours - overtimeAfter);
  return regular * rateCents + Math.round(extra * rateCents * 1.5);
}
