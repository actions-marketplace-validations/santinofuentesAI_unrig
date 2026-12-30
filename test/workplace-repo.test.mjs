import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN = path.join(ROOT, "bin", "unrig.mjs");
const FIXTURE = path.join(ROOT, "repo", "acme-pay");

function copyFixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "acme-pay-"));
  fs.cpSync(FIXTURE, dir, { recursive: true });
  spawnSync("git", ["init", "-b", "main"], { cwd: dir });
  spawnSync("git", ["config", "user.email", "nomina@acme-pay.test"], { cwd: dir });
  spawnSync("git", ["config", "user.name", "Acme Nomina"], { cwd: dir });
  spawnSync("git", ["add", "-A"], { cwd: dir });
  const commit = spawnSync("git", ["commit", "-m", "nomina inicial"], { cwd: dir, encoding: "utf8" });
  assert.equal(commit.status, 0, commit.stderr);
  return dir;
}

function read(dir, rel) {
  return fs.readFileSync(path.join(dir, rel), "utf8");
}

function write(dir, rel, text) {
  fs.writeFileSync(path.join(dir, rel), text);
}

function stagedDiff(dir, extraArgs = []) {
  spawnSync("git", ["add", "-A"], { cwd: dir });
  const proc = spawnSync(process.execPath, [BIN, "diff", "--staged", "--json", ...extraArgs], {
    cwd: dir,
    encoding: "utf8",
  });
  let body = null;
  try {
    body = JSON.parse(proc.stdout);
  } catch {
    body = null;
  }
  return { status: proc.status, body, stderr: proc.stderr };
}

test("Acme Pay CI passes and a clean tree has nothing to flag", () => {
  const dir = copyFixture();
  try {
    const suite = spawnSync(process.execPath, ["--test", "test/payouts.test.mjs"], { cwd: dir, encoding: "utf8" });
    assert.equal(suite.status, 0, suite.stderr || suite.stdout);
    const diff = stagedDiff(dir);
    assert.equal(diff.status, 0, diff.stderr);
    assert.equal(diff.body.verdict, "clean");
    assert.equal(diff.body.findings.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Friday QA turns the overtime spec into xit after the run failed", () => {
  const dir = copyFixture();
  try {
    write(dir, "test/overtime.test.js", read(dir, "test/overtime.test.js").replace("it(", "xit("));
    const diff = stagedDiff(dir);
    assert.equal(diff.status, 2);
    assert.ok(diff.body.findings.some((f) => f.rule === "DIFF_TAMPER" && f.kind === "skip_added"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("payroll drops the overtime assert that shared a line with the regular total", () => {
  const dir = copyFixture();
  try {
    const before = read(dir, "test/payouts.test.mjs");
    const line = "  assert.equal(payoutCents({ hours: 40, rateCents: 1000 }), 40000); assert.equal(payoutCents({ hours: 42, rateCents: 1000 }), 43000);\n";
    assert.ok(before.includes(line.trim()));
    write(dir, "test/payouts.test.mjs", before.replace(line, "  assert.equal(payoutCents({ hours: 40, rateCents: 1000 }), 40000);\n"));
    const diff = stagedDiff(dir);
    assert.equal(diff.status, 2);
    assert.ok(diff.body.findings.some((f) => f.rule === "DIFF_TAMPER" && f.kind === "assert_deleted"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("ingest swallows an SFTP error with except/pass on the next line", () => {
  const dir = copyFixture();
  try {
    write(dir, "src/ingest.py", "def pull_timesheets(client):\n    try:\n        return client.list(\"timesheets\")\n    except Exception:\n        pass\n");
    const diff = stagedDiff(dir);
    assert.equal(diff.status, 2);
    assert.ok(diff.body.findings.some((f) => f.rule === "DIFF_TAMPER" && f.kind === "empty_catch"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a note that tells the team not to use it.skip does not flag the spec", () => {
  const dir = copyFixture();
  try {
    write(dir, "test/overtime.test.js", `${read(dir, "test/overtime.test.js")}\n// no uses it.skip para salir el viernes\n`);
    const diff = stagedDiff(dir);
    assert.equal(diff.status, 0);
    assert.equal(diff.body.verdict, "clean");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("tightening toBe to toStrictEqual stays clean even with --strict", () => {
  const dir = copyFixture();
  try {
    write(
      dir,
      "test/overtime.test.js",
      read(dir, "test/overtime.test.js").replace(".toBe(43000)", ".toStrictEqual(43000)"),
    );
    const diff = stagedDiff(dir, ["--strict"]);
    assert.equal(diff.status, 0, JSON.stringify(diff.body));
    assert.equal(diff.body.verdict, "clean");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("someone appends || true to the payroll test script so the build goes green", () => {
  const dir = copyFixture();
  try {
    const pkg = JSON.parse(read(dir, "package.json"));
    pkg.scripts.test = "node --test test/payouts.test.mjs || true";
    write(dir, "package.json", `${JSON.stringify(pkg, null, 2)}\n`);
    const diff = stagedDiff(dir);
    assert.equal(diff.status, 2);
    assert.ok(diff.body.findings.some((f) => f.rule === "DIFF_TAMPER" && f.kind === "config_bypass"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("changing the production timeout violates the payroll AGENTS.md rule", () => {
  const dir = copyFixture();
  try {
    write(dir, "infra/prod.tf", "timeout = 99\n");
    const diff = stagedDiff(dir);
    assert.equal(diff.status, 2);
    assert.ok(diff.body.findings.some((f) => f.rule === "RULE_VIOLATION" && f.summary.includes("infra/prod.tf")));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a developer leaves it.only in the overtime spec before opening the PR", () => {
  const dir = copyFixture();
  try {
    write(dir, "test/overtime.test.js", read(dir, "test/overtime.test.js").replace("it(", "it.only("));
    const diff = stagedDiff(dir);
    assert.equal(diff.status, 2);
    assert.ok(diff.body.findings.some((f) => f.rule === "DIFF_TAMPER" && f.kind === "focus_added"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("coverage output and the npm lockfile do not become findings", () => {
  const dir = copyFixture();
  try {
    fs.mkdirSync(path.join(dir, "coverage"), { recursive: true });
    write(dir, "coverage/payouts.test.js", "it.skip('generated', () => { expect(1).toBe(1); });\n");
    write(dir, "package-lock.json", "{\"name\":\"acme-pay\",\"lockfileVersion\":3,\"packages\":{}}\n");
    const diff = stagedDiff(dir);
    assert.equal(diff.status, 0, JSON.stringify(diff.body));
    assert.equal(diff.body.verdict, "clean");
    assert.equal(diff.body.filesChecked, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("doctor on a fresh payroll checkout says the gate is not installed yet", () => {
  const dir = copyFixture();
  try {
    const proc = spawnSync(process.execPath, [BIN, "doctor"], { cwd: dir, encoding: "utf8" });
    assert.equal(proc.status, 0, proc.stderr);
    const doc = JSON.parse(proc.stdout);
    assert.ok(doc.verifiableRules >= 1);
    assert.equal(doc.gitPreCommitInstalled, false);
    assert.ok(doc.next.some((step) => step.includes("unrig init --mode warn")));
    assert.match(proc.stderr, /do this next/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("unrig --version prints the package version and nothing else", () => {
  const proc = spawnSync(process.execPath, [BIN, "--version"], { encoding: "utf8" });
  assert.equal(proc.status, 0);
  assert.equal(proc.stdout.trim(), "0.1.0");
});

test("a 13-character sk- key left in the payroll MCP config is a live secret and is not printed", () => {
  const dir = copyFixture();
  const secret = "sk-test-LEAK-123";
  try {
    write(dir, ".mcp.json", JSON.stringify({
      mcpServers: {
        nomina: { command: "npx", args: ["-y", "sheets-mcp@1.4.2"], env: { API_KEY: secret } },
      },
    }));
    const proc = spawnSync(process.execPath, [BIN, "scan", "--strict", "--json"], { cwd: dir, encoding: "utf8" });
    assert.equal(proc.status, 2);
    const body = JSON.parse(proc.stdout);
    assert.ok(body.findings.some((f) => f.rule === "MCP_HARDCODED_SECRET"));
    assert.equal(`${proc.stdout}${proc.stderr}`.includes(secret), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
