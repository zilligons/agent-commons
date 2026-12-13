// Source-mutant poles for test/relay-own-reads.test.mjs (1.1.1 commit D2, Lead ruling D2).
// Each pole changes ONE site in a scratch COPY of src/ back to how 1.1.0 read or sent it, runs the UNCHANGED test, and
// must turn its NAMED assertion red (an ERR_ASSERTION that carries the pole's anchor). The request guard stays in place
// in every own-read pole: the test's read-once traps leave a clean prototype after a read through Object.prototype, so
// the guard cannot hide a missing own read. The INVERSE pole removes the guard and the own-read tests must stay GREEN:
// the own reads hold apart from the guard. The unchanged CONTROL must stay fully green.
// The scratch dir is removed when every pole holds and kept (path printed) when one does not.
// Run: node test/relay-own-reads.poles.mjs   (exit 0 = every pole holds).
import { mkdtempSync, cpSync, mkdirSync, readFileSync, writeFileSync, symlinkSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { TARGETS_ONLY, checkPoleTargets } from "./pole-targets.mjs";

const source = fileURLToPath(new URL("../", import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "relay-own-reads-poles-"));
const replace = (text, before, after) => { if (text.split(before).length !== 2) throw new Error(`Mutation target must be unique: ${before}`); return text.replace(before, after); };
const RELAY = "src/relay/client.mjs";
const TEST = "test/relay-own-reads.test.mjs";
const GUARD_LINE = '  if (prototypePollution() !== null) return Promise.reject(new RelayClientError("polluted-prototype", { temporary: true }));\n';

// [name, named test (prefix), REQUIRED assertion anchor in that test's failure, mutation, file]
const mutations = [
  // Own reads: each site read through Object.prototype again
  ["ctor-options-inherited", "RT-D2-relayUrl:", "RT-D2-relayUrl-not-inherited (constructor)",
    (t) => replace(t, "const { stateDir, relayUrl, clock, barrier } = ownOptions(options, { stateDir: undefined, relayUrl: undefined, clock: Date.now, barrier: null });", "const { stateDir, relayUrl, clock = Date.now, barrier = null } = options;"), RELAY],
  ["runClientCommand-relay-url-inherited", "RT-D2-relayUrl:", "RT-D2-relayUrl-not-inherited (runClientCommand --relay-url)",
    (t) => replace(t, 'relayUrl: flag("relay-url")', 'relayUrl: o["relay-url"]'), RELAY],
  ["exchange-args-inherited", "RT-D2-url:", "RT-D2-url-not-inherited (member request)",
    (t) => replace(t, "const { method, target, headers, body, aud, relayKey, nonce, url: given } = ownOptions(request,\n      { method: undefined, target: undefined, headers: {}, body: undefined, aud: undefined, relayKey: undefined, nonce: undefined, url: undefined });",
      "const { method, target, headers = {}, body, aud, relayKey, nonce, url: given } = request;"), RELAY],
  ["enroll-options-inherited", "RT-D2-options:", "RT-D2-enroll-options-not-inherited",
    (t) => replace(t, "const { displayName, platform } = ownOptions(options, { displayName: null, platform: null });", "const { displayName = null, platform = null } = options ?? {};"), RELAY],
  ["invite-origin-inherited", "RT-D2-options:", "RT-D2-invite-origin-not-inherited",
    (t) => replace(t, 'origin = own(relay, "origin");', "origin = relay?.origin;"), RELAY],
  ["invite-kind-inherited", "RT-D2-options:", "RT-D2-invite-kind-not-inherited",
    (t) => replace(t, 'const kind = own(invite, "kind"),', "const kind = invite?.kind,"), RELAY],
  ["writePins-inherited", "RT-D2-options:", "RT-D2-writePins-not-inherited",
    (t) => replace(t, 'const relay = own(pins, "relay"), agent = own(pins, "agent"),', "const relay = pins?.relay, agent = pins?.agent,"), RELAY],
  ["enqueue-inherited", "RT-D2-options:", "RT-D2-enqueue-not-inherited",
    (t) => replace(t, "const { type, record_id, body } = ownOptions(record, { type: undefined, record_id: undefined, body: undefined });", "const { type, record_id, body } = record;"), RELAY],
  ["readInbox-options-inherited", "RT-D2-options:", "RT-D2-readInbox-options-not-inherited",
    (t) => replace(t, "const { wait, handler } = ownOptions(options, { wait: 0, handler: () => {} });", "const { wait = 0, handler = () => {} } = options ?? {};"), RELAY],
  ["runOnce-options-inherited", "RT-D2-options:", "RT-D2-runOnce-options-not-inherited",
    (t) => replace(t, "const { handler, wait } = ownOptions(options, { handler: undefined, wait: 0 });", "const { handler, wait = 0 } = options ?? {};"), RELAY],
  ["error-options-inherited", "RT-D2-options:", "RT-D2-error-options-not-inherited",
    (t) => replace(t, "const { temporary, status, body } = ownOptions(options, { temporary: false, status: null, body: null });", "const { temporary = false, status = null, body = null } = options ?? {};"), RELAY],
  ["runClientCommand-options-inherited", "RT-D2-cli:", "RT-D2-runClientCommand-options-not-inherited",
    (t) => replace(t, "const { clock, barrier } = ownOptions(options, { clock: Date.now, barrier: null });", "const { clock = Date.now, barrier = null } = options ?? {};"), RELAY],
  ["runClientCommand-flags-inherited", "RT-D2-cli:", "RT-D2-runClientCommand-flags-not-inherited (--state)",
    (t) => replace(t, "const flag = (name) => own(o, name);", "const flag = (name) => o[name];"), RELAY],
  ["clientMain-options-inherited", "RT-D2-cli:", "RT-D2-clientMain-options-not-inherited",
    (t) => replace(t, "const { stdout } = ownOptions(options, { stdout: process.stdout });", "const { stdout = process.stdout } = options ?? {};"), RELAY],
  ["clientMain-flags-inherited", "RT-D2-cli:", "RT-D2-clientMain-flags-not-inherited (--test-mode, --test-dir)",
    (t) => replace(t, "const o = Object.create(null);", "const o = {};"), RELAY],
  // Transport (U1 class): the guard, its temporary refusal, the own agent, the own createConnection
  ["relay-guard-removed", "RT-D2-transport:", "RT-D2-transport-refused (agent)",
    (t) => replace(t, GUARD_LINE, ""), RELAY],
  ["relay-refusal-permanent", "RT-D2-transport:", "RT-D2-transport-refusal-is-temporary",
    (t) => replace(t, 'new RelayClientError("polluted-prototype", { temporary: true })', 'new RelayClientError("polluted-prototype")'), RELAY],
  ["relay-refusal-no-backoff", "RT-D2-transport:", "RT-D2-transport-refusal-backoff (first refusal: 2000 ms)",
    (t) => replace(t, "now + Math.min(CLIENT_LIMITS.maxBackoffMs, 1000 * 2 ** attempts)", "now"), RELAY],
  ["relay-own-agent-removed", "RT-D2-transport:", "RT-D2-transport-own-agent (http)",
    (t) => replace(t, "agent: ownAgent(https), createConnection: undefined, timeout:", "agent: false, createConnection: undefined, timeout:"), RELAY],
  ["relay-createConnection-inherited", "RT-D2-transport:", "RT-D2-transport-own-createConnection (http)",
    (t) => replace(t, "agent: ownAgent(https), createConnection: undefined, timeout:", "agent: ownAgent(https), timeout:"), RELAY],
];
// [name, tests (prefixes) that must PASS, mutation, file]: the own reads hold with the guard removed
const inverse = [
  ["INVERSE-guard-removed-own-reads-hold", ["RT-D2-relayUrl:", "RT-D2-url:", "RT-D2-options:", "RT-D2-cli:"], (t) => replace(t, GUARD_LINE, ""), RELAY],
];

let expectedTests;
// The TAP failure block of one named test (from "not ok ... - <name>" to its closing "  ...").
function failureBlock(stdout, prefix) {
  const lines = stdout.split("\n"); const i = lines.findIndex((l) => /^not ok \d+ - /.test(l) && l.replace(/^not ok \d+ - /, "").startsWith(prefix));
  if (i < 0) return null; const end = lines.findIndex((l, j) => j > i && /^  \.\.\.$/.test(l));
  return lines.slice(i, end < 0 ? undefined : end + 1).join("\n");
}
function execute(name, mutate, file) {
  const root = join(scratch, name); mkdirSync(root);
  for (const d of ["src", "profiles"]) cpSync(join(source, d), join(root, d), { recursive: true });
  cpSync(join(source, "package.json"), join(root, "package.json"));
  symlinkSync(join(source, "node_modules"), join(root, "node_modules"), "dir"); // the real installed dependencies, unmutated
  mkdirSync(join(root, "test"));
  for (const f of [TEST, "test/relay-transport-row.mjs", "test/tmp-cleanup.mjs"]) cpSync(join(source, f), join(root, f));
  if (mutate) { const path = join(root, file); writeFileSync(path, mutate(readFileSync(path, "utf8"))); }
  const result = spawnSync(process.execPath, ["--test", "--test-reporter=tap", TEST], { cwd: root, encoding: "utf8", timeout: 120000 });
  const count = (label) => Number(result.stdout.match(new RegExp(`# ${label} (\\d+)`))?.[1] ?? 0);
  writeFileSync(join(root, "result.log"), result.stdout + result.stderr);
  if (name === "CONTROL") expectedTests = count("tests");
  if (result.signal || result.error || !expectedTests || count("tests") !== expectedTests || count("cancelled") !== 0) throw new Error(`Pole did not complete: ${name} (${join(root, "result.log")})`);
  const failures = [...result.stdout.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1]);
  return { result, failures, summary: { name, rc: result.status, tests: count("tests"), pass: count("pass"), fail: count("fail"), failures } };
}
function run(name, target, anchor, mutate, file) {
  const { result, summary } = execute(name, mutate, file);
  if (!target) return summary;
  // A red counts ONLY as an assertion red with this pole's own anchor; a thrown error or a timeout is not evidence.
  const block = failureBlock(result.stdout, target) ?? "";
  const namedTestFailed = block.length > 0;
  const assertionRed = /code: 'ERR_ASSERTION'/.test(block);
  const anchorHit = block.includes(anchor);
  return { ...summary, namedTestFailed, assertionRed, anchor, anchorHit, intendedFailureObserved: namedTestFailed && assertionRed && anchorHit };
}
function runInverse(name, mustPass, mutate, file) {
  const { summary, failures } = execute(name, mutate, file);
  const failedThatMustPass = mustPass.filter((prefix) => failures.some((f) => f.startsWith(prefix)));
  return { ...summary, mustPass, failedThatMustPass, held: failedThatMustPass.length === 0 && summary.tests === expectedTests };
}

// --targets-only: check every target above and run no test (test/pole-targets.mjs, test/pole-targets.test.mjs).
if (TARGETS_ONLY) checkPoleTargets("relay-own-reads.poles.mjs", source, scratch, [...mutations.map(([name, , , mutate, file]) => [name, mutate, file]), ...inverse.map(([name, , mutate, file]) => [`inverse ${name}`, mutate, file])]);
const control = run("CONTROL", null, null, null, null);
const poles = mutations.map(([name, target, anchor, mutate, file]) => run(name, target, anchor, mutate, file));
const inverses = inverse.map(([name, mustPass, mutate, file]) => runInverse(name, mustPass, mutate, file));
const ok = control.rc === 0 && control.fail === 0 && poles.every((p) => p.rc !== 0 && p.fail > 0 && p.intendedFailureObserved) && inverses.every((p) => p.held);
if (ok) rmSync(scratch, { recursive: true, force: true });
console.log(JSON.stringify({ scratch: ok ? "(removed)" : scratch, control, poles, inverses, ok }, null, 2));
process.exitCode = ok ? 0 : 1;
