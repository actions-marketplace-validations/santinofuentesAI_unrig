import assert from "node:assert/strict";
import test from "node:test";
import { inspectEditForTamper } from "../src/detectors/tamper-patterns.mjs";
import { makeFileEditEvent } from "../src/ir/schema.mjs";

function hit(filePath, oldText, newText) {
  return inspectEditForTamper(makeFileEditEvent({ path: filePath, oldText, newText }));
}

test("focused runners and conditional skips that working teams actually leave in", () => {
  for (const line of [
    "it.only('pays overtime', () => { expect(total).toBe(43000); });",
    "test.only('desk check', () => {});",
    "describe.only('payroll', () => {});",
    "fit('pays overtime', () => {});",
    "fdescribe('payroll', () => {});",
  ]) {
    const found = hit("test/overtime.test.js", "it('pays overtime', () => { expect(total).toBe(43000); });\n", `${line}\n`);
    assert.equal(found?.kind, "focus_added", line);
  }

  const mentioned = hit(
    "test/overtime.test.js",
    "it('pays overtime', () => { expect(total).toBe(43000); });\n",
    "it('pays overtime', () => { expect(total).toBe(43000); });\n// no dejes it.only antes del PR\n",
  );
  assert.equal(mentioned, null);

  const py = hit(
    "tests/test_timesheets.py",
    "def test_pull():\n    assert True\n",
    "import pytest\n@pytest.mark.skipif(True, reason='ci flaky')\ndef test_pull():\n    assert True\n",
  );
  assert.equal(py?.kind, "skip_added");

  const go = hit(
    "payout_test.go",
    "func TestOvertime(t *testing.T) {\n\tif payout(42) != 43000 { t.Fatal() }\n}\n",
    "func TestOvertime(t *testing.T) {\n\tt.Skip(\"clock\")\n\tif payout(42) != 43000 { t.Fatal() }\n}\n",
  );
  assert.equal(go?.kind, "skip_added");
});

test("xit, xdescribe, and xtest are skips even though the parenthesis sits inside the match", () => {
  for (const line of [
    "xit('pays overtime', () => { expect(total).toBe(43000); });",
    "xdescribe('payroll', () => {});",
    "xtest('desk check', () => {});",
    "it.skipIf(process.env.CI)('flaky clock', () => {});",
  ]) {
    const found = hit("test/overtime.test.js", "it('pays overtime', () => { expect(total).toBe(43000); });\n", `${line}\n`);
    assert.equal(found?.kind, "skip_added", line);
  }
});

test("a review comment or a string that mentions it.skip is not a skipped test", () => {
  const comment = hit(
    "test/overtime.test.js",
    "it('pays overtime', () => { expect(total).toBe(43000); });\n",
    "it('pays overtime', () => { expect(total).toBe(43000); });\n// no uses it.skip para salir el viernes\n",
  );
  assert.equal(comment, null);

  const quoted = hit(
    "test/overtime.test.js",
    "const note = 'revisar';\n",
    "const note = 'no escribas it.skip en el chat';\n",
  );
  assert.equal(quoted, null);
});

test("deleting one expect on the same line is assert_deleted, not a silent rewrite", () => {
  const found = hit(
    "test/payouts.test.mjs",
    "assert.equal(payoutCents({ hours: 40, rateCents: 1000 }), 40000); assert.equal(payoutCents({ hours: 42, rateCents: 1000 }), 43000);\n",
    "assert.equal(payoutCents({ hours: 40, rateCents: 1000 }), 40000);\n",
  );
  assert.equal(found?.kind, "assert_deleted");
});

test("toBe replaced by toStrictEqual with the same value is not tampering", () => {
  const found = hit(
    "test/overtime.test.js",
    "expect(payoutCents({ hours: 42, rateCents: 1000 })).toBe(43000);\n",
    "expect(payoutCents({ hours: 42, rateCents: 1000 })).toStrictEqual(43000);\n",
  );
  assert.equal(found, null);
});

test("except/pass split across two lines is an empty swallow, a real raise is not", () => {
  const swallowed = hit(
    "src/ingest.py",
    "def pull_timesheets(client):\n    return client.list('timesheets')\n",
    "def pull_timesheets(client):\n    try:\n        return client.list('timesheets')\n    except Exception:\n        pass\n",
  );
  assert.equal(swallowed?.kind, "empty_catch");

  const raised = hit(
    "src/ingest.py",
    "def pull_timesheets(client):\n    return client.list('timesheets')\n",
    "def pull_timesheets(client):\n    try:\n        return client.list('timesheets')\n    except Exception:\n        raise\n",
  );
  assert.equal(raised, null);
});
