import { payoutCents } from "../src/payouts.mjs";

it("pays time and a half after 40 hours", () => {
  expect(payoutCents({ hours: 42, rateCents: 1000 })).toBe(43000);
});
