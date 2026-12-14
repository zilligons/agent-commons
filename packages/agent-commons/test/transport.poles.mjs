// Source-mutant pole for the MemoryLoopbackTransport FIFO test (1.1.1 commit A; Lead ruling on RedTeam V3).
// The pole breaks the per-subscriber queue in a scratch COPY of src/, runs the UNCHANGED test/transport.test.mjs, and the
// FIFO test must turn red on its order assertion. The unchanged CONTROL must stay fully green. The scratch dir is removed
// when every pole bites and kept (path printed) when one does not. Run: node test/transport.poles.mjs   (exit 0 = it bites).
import { mkdtempSync, cpSync, mkdirSync, readFileSync, writeFileSync, symlinkSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { TARGETS_ONLY, checkPoleTargets } from "./pole-targets.mjs";

const source = fileURLToPath(new URL("../", import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "transport-poles-"));
const replace = (text, before, after) => { if (text.split(before).length !== 2) throw new Error(`Mutation target must be unique: ${before}`); return text.replace(before, after); };
const TRANSPORT = "src/transport.mjs";
const FIFO_TEST = "MemoryLoopbackTransport: async subscriptions execute strictly in FIFO order";

// [name, named test (prefix), REQUIRED assertion anchor in that test's failure, mutation, file]
const mutations = [
  // Each callback starts at once instead of after the previous one, so message 2 is handled before message 1 finishes.
  ["P-FIFO-out-of-order", FIFO_TEST, "Async subscription callbacks must complete strictly in FIFO order",
    (t) => replace(t, "subRecord.tail = subRecord.tail\n          .then(async () => {", "subRecord.tail = Promise.resolve()\n          .then(async () => {"), TRANSPORT],
];

let expectedTests;
// The TAP failure block of one named test (from "not ok ... - <name>" to its closing "  ...").
function failureBlock(stdout, prefix) {
  const lines = stdout.split("\n"); const i = lines.findIndex((l) => /^not ok \d+ - /.test(l) && l.replace(/^not ok \d+ - /, "").startsWith(prefix));
  if (i < 0) return null; const end = lines.findIndex((l, j) => j > i && /^  \.\.\.$/.test(l));
  return lines.slice(i, end < 0 ? undefined : end + 1).join("\n");
}
function run(name, target, anchor, mutate, file) {
  const root = join(scratch, name); mkdirSync(root);
  cpSync(join(source, "src"), join(root, "src"), { recursive: true });
  cpSync(join(source, "package.json"), join(root, "package.json"));
  symlinkSync(join(source, "node_modules"), join(root, "node_modules"), "dir"); // the real installed dependencies, unmutated
  mkdirSync(join(root, "test")); cpSync(join(source, "test/transport.test.mjs"), join(root, "test/transport.test.mjs"));
  if (mutate) { const path = join(root, file); writeFileSync(path, mutate(readFileSync(path, "utf8"))); }
  const result = spawnSync(process.execPath, ["--test", "--test-reporter=tap", "test/transport.test.mjs"], { cwd: root, encoding: "utf8", timeout: 60000 });
  const count = (label) => Number(result.stdout.match(new RegExp(`# ${label} (\\d+)`))?.[1] ?? 0);
  writeFileSync(join(root, "result.log"), result.stdout + result.stderr);
  if (name === "CONTROL") expectedTests = count("tests");
  if (result.signal || result.error || !expectedTests || count("tests") !== expectedTests || count("cancelled") !== 0) throw new Error(`Pole did not complete: ${name} (${join(root, "result.log")})`);
  const failures = [...result.stdout.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1]);
  if (!target) return { name, rc: result.status, tests: count("tests"), pass: count("pass"), fail: count("fail"), failures };
  // A red counts ONLY as an assertion red with this pole's own anchor; a thrown error or a timeout is not evidence.
  const block = failureBlock(result.stdout, target) ?? "";
  const namedTestFailed = block.length > 0;
  const assertionRed = /code: 'ERR_ASSERTION'/.test(block);
  const anchorHit = block.includes(anchor);
  return { name, rc: result.status, tests: count("tests"), pass: count("pass"), fail: count("fail"), failures,
    namedTestFailed, assertionRed, anchor, anchorHit, intendedFailureObserved: namedTestFailed && assertionRed && anchorHit };
}

// --targets-only: check every target above and run no test (test/pole-targets.mjs, test/pole-targets.test.mjs).
if (TARGETS_ONLY) checkPoleTargets("transport.poles.mjs", source, scratch, mutations.map(([name, , , mutate, file]) => [name, mutate, file]));
const control = run("CONTROL", null, null, null, null);
const poles = mutations.map(([name, target, anchor, mutate, file]) => run(name, target, anchor, mutate, file));
const ok = control.rc === 0 && control.fail === 0 && poles.every((p) => p.rc !== 0 && p.fail > 0 && p.intendedFailureObserved);
if (ok) rmSync(scratch, { recursive: true, force: true });
console.log(JSON.stringify({ scratch: ok ? "(removed)" : scratch, control, poles, ok }, null, 2));
process.exitCode = ok ? 0 : 1;
