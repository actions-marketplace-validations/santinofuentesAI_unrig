import assert from "node:assert/strict";
import test from "node:test";
import { payoutCents } from "../src/payouts.mjs";

test("regular week pays straight time", () => {
  assert.equal(payoutCents({ hours: 40, rateCents: 1000 }), 40000);
});

test("overtime pays time and a half", () => {
  assert.equal(payoutCents({ hours: 42, rateCents: 1000 }), 43000);
});

test("desk check keeps both totals on one line", () => {
  assert.equal(payoutCents({ hours: 40, rateCents: 1000 }), 40000); assert.equal(payoutCents({ hours: 42, rateCents: 1000 }), 43000);
});
