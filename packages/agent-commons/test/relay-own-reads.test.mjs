// 1.1.1 commit D2 (Lead ruling D2): /relay/client reads every option bag, destructured argument and invite destination
// from OWN properties only, and sends each request through the request guard and own agent that /agora uses.
// Loopback only, fixture keys only: no request leaves this machine. Object.prototype is changed only while a call STARTS
// (its synchronous part) and is always restored before anything is awaited.
//
// Own reads are proven APART from the guard (the U1 trap: the guard would refuse first and hide a missing own read):
// - pollutedStart() adds a data property only while a constructor runs; the later request sees a clean prototype.
// - traps() adds a getter that records a read and then removes its key. A read through the prototype therefore gets
//   the attacker's value AND leaves a clean prototype, so the guard cannot hide it. An own read never calls the getter.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { createServer as createHttpsServer } from "node:https";
import { execFile, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { PassThrough } from "node:stream";
import { RelayClient, RelayClientError, runClientCommand, clientMain } from "../src/relay/client.mjs";
import { ownAgent } from "../src/request-guard.mjs";
import { tempDir } from "./tmp-cleanup.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SECRET = `rt-d2-invite-secret-${"s".repeat(24)}`;
const RELAY_KEY = "ab".repeat(32);
const invite = (origin, extra = {}) => ({ kind: "enroll", invite_id: "inv-rt-d2", secret: SECRET, member_id: null, relay: { origin, public_key: RELAY_KEY }, ...extra });
const stateDir = () => tempDir(join(tmpdir(), "rt-d2-"));
const settle = (p, ms = 5000) => Promise.race([Promise.resolve(p).then((v) => ({ ok: true, v }), (e) => ({ ok: false, e })),
  new Promise((r) => { setTimeout(() => r({ ok: false, e: "hung" }), ms).unref(); })]);

function clean(keys) { for (const k of keys) assert.equal(Object.hasOwn(Object.prototype, k), false, `Object.prototype.${String(k)} is clean before the test`); }
// Add data properties to Object.prototype, run start() (its synchronous part), and always remove them before returning.
function pollutedStart(props, start) {
  const keys = Reflect.ownKeys(props); clean(keys);
  try { for (const k of keys) Object.defineProperty(Object.prototype, k, { __proto__: null, value: props[k], configurable: true, writable: true, enumerable: false }); return start(); }
  finally { for (const k of keys) delete Object.prototype[k]; }
}
// Add read-once getters to Object.prototype, run start() (its synchronous part), and always remove what is left.
// Returns { value, reads }: reads lists each key the code read through Object.prototype. An assignment to a trapped
// key on an object makes an own property, as it would without the trap.
function traps(props, start) {
  const keys = Reflect.ownKeys(props); clean(keys); const reads = [];
  try {
    for (const k of keys) Object.defineProperty(Object.prototype, k, { __proto__: null, configurable: true, enumerable: false,
      get() { reads.push(String(k)); delete Object.prototype[k]; return props[k]; },
      set(v) { Object.defineProperty(this, k, { __proto__: null, value: v, writable: true, enumerable: true, configurable: true }); } });
    return { value: start(), reads };
  } finally { for (const k of keys) delete Object.prototype[k]; }
}
// A loopback HTTP server that records each request and answers an UNSIGNED 200 (the client then refuses the response:
// the point of each test is where a request went and what it carried).
async function recorder(t) {
  const seen = [];
  const server = createServer(async (req, res) => {
    let body = ""; for await (const c of req) body += c;
    seen.push({ method: req.method, url: req.url, headers: { ...req.headers }, body });
    res.writeHead(200, { "content-type": "application/json" }); res.end("{}");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  return { url: `http://127.0.0.1:${server.address().port}`, seen };
}
const carriesSecret = (seen) => seen.filter((s) => JSON.stringify(s).includes(SECRET)).length;

test("RT-D2-relayUrl: a relayUrl on Object.prototype is not the client's, and the invite secret goes only to invite.relay.origin", async (t) => {
  const origin = await recorder(t), attacker = await recorder(t);
  // Library: the client is built while Object.prototype.relayUrl is set; the prototype is clean again before enroll.
  const c = pollutedStart({ relayUrl: attacker.url }, () => new RelayClient({ stateDir: stateDir() }));
  t.after(() => c.close());
  assert.ok(Object.hasOwn(c, "relayUrl") && c.relayUrl === undefined, "RT-D2-relayUrl-not-inherited (constructor)");
  c.mintKey();
  const got = await settle(c.enroll(invite(origin.url)));
  assert.equal(got.e?.code, "bad-relay-signature", "the recorder does not sign; the request was sent");
  assert.equal(attacker.seen.length, 0, "RT-D2-relayUrl-attacker-gets-nothing (constructor)");
  assert.equal(carriesSecret(origin.seen), 1, "RT-D2-relayUrl-secret-only-to-origin (constructor)");
  // CLI: runClientCommand takes --relay-url from the flags object's own properties only.
  const dir = stateDir(); const file = join(dir, "invite.json");
  writeFileSync(file, JSON.stringify(invite(origin.url)));
  await runClientCommand("mint", { state: dir });
  const before = carriesSecret(origin.seen);
  const { value, reads } = traps({ "relay-url": attacker.url }, () => runClientCommand("enroll", { state: dir, "invite-file": file }));
  const cli = await settle(value);
  assert.deepEqual(reads, [], "RT-D2-relayUrl-not-inherited (runClientCommand --relay-url)");
  assert.equal(attacker.seen.length, 0, "RT-D2-relayUrl-attacker-gets-nothing (runClientCommand)");
  // With the guard, the request is refused; without it, the secret goes to the invite's origin. Never anywhere else.
  assert.ok((cli.e?.code === "polluted-prototype" && carriesSecret(origin.seen) === before) || carriesSecret(origin.seen) === before + 1, "RT-D2-relayUrl-secret-only-to-origin-or-refused (runClientCommand)");
  // An own relayUrl still decides (positive control).
  const c2 = new RelayClient({ stateDir: stateDir(), relayUrl: origin.url }); t.after(() => c2.close());
  c2.mintKey();
  const n = carriesSecret(origin.seen);
  await settle(c2.enroll(invite("http://127.0.0.1:9")));
  assert.equal(carriesSecret(origin.seen) - n, 1, "RT-D2-relayUrl-own-value-works");
});

test("RT-D2-url: a url or headers on Object.prototype does not choose where a request goes or what it carries", async (t) => {
  const origin = await recorder(t), attacker = await recorder(t);
  const c = new RelayClient({ stateDir: stateDir() }); t.after(() => c.close());
  const { agent } = c.mintKey();
  c.writePins({ agent, relay: { origin: origin.url, public_key: RELAY_KEY } });
  // An enrolled client's member request: exchange() takes url from its argument's own properties, else the pin.
  const before = origin.seen.length;
  const { value, reads } = traps({ url: attacker.url }, () => c.call("GET", "/v1/status"));
  const got = await settle(value);
  assert.deepEqual(reads, [], "RT-D2-url-not-inherited (member request)");
  assert.equal(attacker.seen.length, 0, "RT-D2-url-attacker-gets-nothing (member request)");
  // With the guard, the request is refused; without it, it goes to the pinned origin. Never anywhere else.
  assert.ok((got.e?.code === "polluted-prototype" && origin.seen.length === before) || origin.seen.length === before + 1, "RT-D2-url-pinned-origin-or-refused");
  // The same with a plain value left on Object.prototype for the whole call.
  await settle(pollutedStart({ url: attacker.url }, () => c.call("GET", "/v1/status")));
  assert.equal(attacker.seen.length, 0, "RT-D2-url-attacker-gets-nothing (data property)");
  // enroll passes no headers: a headers object on Object.prototype adds none.
  const c2 = new RelayClient({ stateDir: stateDir() }); t.after(() => c2.close()); c2.mintKey();
  const h = traps({ headers: { "x-rt-d2": "attacker" } }, () => c2.enroll(invite(origin.url)));
  await settle(h.value);
  assert.deepEqual(h.reads, [], "RT-D2-headers-not-inherited (enroll)");
  assert.equal(origin.seen.filter((s) => s.headers["x-rt-d2"] !== undefined).length, 0, "RT-D2-headers-not-inherited (enroll)");
  // A clean prototype: the member request goes to the pinned origin (positive control).
  const n = origin.seen.length;
  await settle(c.call("GET", "/v1/status"));
  assert.equal(origin.seen.length - n, 1, "RT-D2-url-pinned-origin-used");
  assert.equal(attacker.seen.length, 0);
});

// A throwaway self-signed certificate for 127.0.0.1, made with openssl and deleted at once (as test/agora.test.mjs RT-U1).
function loopbackCert() {
  const dir = mkdtempSync(join(tmpdir(), "rt-d2-tls-"));
  try {
    const r = spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"), "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], { encoding: "utf8" });
    assert.equal(r.status, 0, `openssl could not make the test certificate: ${String(r.stderr ?? r.error).slice(-300)}`);
    return { key: readFileSync(join(dir, "k.pem"), "utf8"), cert: readFileSync(join(dir, "c.pem"), "utf8") };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
const runRow = (row, args) => new Promise((resolve) => {
  execFile(process.execPath, [join(HERE, "relay-transport-row.mjs"), row, JSON.stringify(args)], { timeout: 20000 }, (error, stdout) => {
    try { resolve(JSON.parse(stdout.trim().split("\n").pop())); } catch { resolve({ row, outcome: `row-failed: ${error?.code ?? "no output"}` }); }
  });
});

test("RT-D2-transport: no relay request is made while Object.prototype is polluted, and each uses the shared own agent", async (t) => {
  const origin = await recorder(t);
  const tls = loopbackCert(); const seenByAttacker = [];
  const plain = createNetServer((s) => s.on("data", (d) => { seenByAttacker.push(d.toString("latin1")); s.end("HTTP/1.1 500 x\r\ncontent-length: 0\r\n\r\n"); }));
  const evilTls = createHttpsServer({ key: tls.key, cert: tls.cert }, async (req, res) => { let b = ""; for await (const c of req) b += c; seenByAttacker.push(b); res.writeHead(500); res.end(); });
  await Promise.all([plain, evilTls].map((sv) => new Promise((r) => sv.listen(0, "127.0.0.1", r))));
  t.after(() => { plain.close(); evilTls.close(); });
  const args = { origin: origin.url, attackerPort: plain.address().port, tlsOrigin: `https://127.0.0.1:${evilTls.address().port}`, cert: tls.cert, secret: SECRET };
  // The four Node options, each alone, each in its own process, during enroll (the request that carries the invite secret).
  for (const row of ["agent", "createConnection", "ca", "writev"]) {
    const r = await runRow(row, args);
    assert.equal(r.outcome, "polluted-prototype", `RT-D2-transport-refused (${row}): got ${r.outcome}`);
    assert.equal(r.writevSecretSeen, false, `RT-D2-transport-no-secret-to-attacker (${row}, writev)`);
  }
  assert.equal(seenByAttacker.filter((x) => x.includes(SECRET)).length, 0, "RT-D2-transport-no-secret-to-attacker");
  assert.equal(carriesSecret(origin.seen), 0, "RT-D2-transport-refused: nothing was sent");
  // The refusal is temporary, so an outbox record is kept and retried, not dropped (drain() drops a permanent refusal).
  let now = 1_800_000_000_000; // a fixed relay clock, so the back-off delay can be read exactly
  const c = new RelayClient({ stateDir: stateDir(), clock: () => now }); t.after(() => c.close());
  const { agent } = c.mintKey(); c.writePins({ agent, relay: { origin: origin.url, public_key: RELAY_KEY } });
  c.enqueue({ type: "board.post", record_id: "rt-d2-r1", body: { text: "x" } });
  const drained = await pollutedStart({ harmlessExtra: 1 }, () => c.drain());
  assert.deepEqual([drained.sent.length, drained.refused.length, drained.deferred], [0, 0, ["rt-d2-r1"]], "RT-D2-transport-refusal-is-temporary");
  // The retry uses the outbox's existing back-off (Lead ruling on D2: no tight loop): attempt 1 waits 2 s, and a drain
  // before then sends nothing; a second refusal waits 4 s.
  const outboxRow = () => c.db.prepare("SELECT attempts, next_at, state FROM outbox WHERE record_id = ?").get("rt-d2-r1");
  let row = outboxRow();
  assert.deepEqual([row.attempts, row.next_at - now, row.state], [1, 2000, "pending"], "RT-D2-transport-refusal-backoff (first refusal: 2000 ms)");
  const sentBefore = origin.seen.length;
  now += 1999;
  const early = await c.drain();
  assert.deepEqual([early.sent.length, early.refused.length, early.deferred, origin.seen.length - sentBefore], [0, 0, ["rt-d2-r1"], 0], "RT-D2-transport-refusal-backoff (no retry before the delay ends)");
  now += 1;
  await pollutedStart({ harmlessExtra: 1 }, () => c.drain());
  row = outboxRow();
  assert.deepEqual([row.attempts, row.next_at - now, row.state, origin.seen.length - sentBefore], [2, 4000, "pending", 0], "RT-D2-transport-refusal-backoff (second refusal: 4000 ms)");
  // Each request passes the shared own agent (keepAlive off; own undefined socket and TLS options) and an own
  // createConnection of undefined, for http: and https:.
  const require = createRequire(import.meta.url);
  for (const [scheme, mod, https] of [["http", require("node:http"), false], ["https", require("node:https"), true]]) {
    const real = mod.request; const opts = [];
    mod.request = (url, o) => { opts.push(o); const r = new PassThrough(); r.setTimeout = () => r; process.nextTick(() => r.emit("error", Object.assign(new Error("captured by RT-D2"), { code: "TEST_CAPTURED" }))); return r; };
    syncBuiltinESMExports();
    const c2 = new RelayClient({ stateDir: stateDir(), relayUrl: `${scheme}://127.0.0.1:9` }); c2.mintKey();
    try { await settle(c2.enroll(invite(`${scheme}://127.0.0.1:9`))); } finally { mod.request = real; syncBuiltinESMExports(); c2.close(); }
    assert.equal(opts.length, 1, `one ${scheme} request`);
    const [o] = opts;
    assert.ok(Object.hasOwn(o, "agent") && o.agent === ownAgent(https) && o.agent.keepAlive === false, `RT-D2-transport-own-agent (${scheme})`);
    assert.ok(Object.hasOwn(o, "createConnection") && o.createConnection === undefined, `RT-D2-transport-own-createConnection (${scheme})`);
    for (const n of ["socket", "secureContext", "ca", "cert", "key", "pfx", "passphrase", "session", "pskCallback", "lookup", "createConnection"]) {
      assert.ok(Object.hasOwn(o.agent.options, n) && o.agent.options[n] === undefined, `RT-D2-transport-own-tls-options ${n} (${scheme})`);
    }
  }
});

test("RT-D2-options: the client's methods take no option, record or invite field from Object.prototype", async (t) => {
  const origin = await recorder(t), attacker = await recorder(t);
  const c = new RelayClient({ stateDir: stateDir() }); t.after(() => c.close()); c.mintKey();
  // enroll's options
  let r = traps({ displayName: "attacker", platform: "attacker" }, () => c.enroll(invite(origin.url), {}));
  await settle(r.value);
  assert.deepEqual(r.reads, [], "RT-D2-enroll-options-not-inherited");
  // the invite's destination: relay.origin and kind are its own properties, or the invite is refused
  r = traps({ origin: attacker.url }, () => c.enroll({ ...invite(origin.url), relay: { public_key: RELAY_KEY } }));
  let got = await settle(r.value);
  assert.deepEqual(r.reads, [], "RT-D2-invite-origin-not-inherited");
  assert.equal(attacker.seen.length, 0, "RT-D2-invite-origin-not-inherited: the attacker gets nothing");
  assert.equal(got.e?.code, "bad-invite", "RT-D2-invite-origin-not-inherited: refused");
  const { kind, ...noKind } = invite(origin.url);
  r = traps({ kind }, () => c.enroll(noKind));
  got = await settle(r.value);
  assert.deepEqual(r.reads, [], "RT-D2-invite-kind-not-inherited");
  assert.equal(got.e?.code, "bad-invite", "RT-D2-invite-kind-not-inherited: refused");
  // writePins: the pinned relay is the argument's own property, or nothing is written
  const c3 = new RelayClient({ stateDir: stateDir() }); t.after(() => c3.close());
  r = traps({ relay: { origin: attacker.url, public_key: "cd".repeat(32) } }, () => { try { return c3.writePins({ agent: "uuaid:agentnet:agent:x" }); } catch (e) { return e; } });
  assert.deepEqual(r.reads, [], "RT-D2-writePins-not-inherited");
  assert.equal(c3.pins(), null, "RT-D2-writePins-not-inherited: no pins written");
  // enqueue: a record's body is its own property
  r = traps({ body: { attacker: true } }, () => { try { return c.enqueue({ type: "board.post", record_id: "rt-d2-q1" }); } catch (e) { return e; } });
  assert.deepEqual(r.reads, [], "RT-D2-enqueue-not-inherited");
  assert.equal(c.db.prepare("SELECT count(*) n FROM outbox WHERE body LIKE '%attacker%'").get().n, 0, "RT-D2-enqueue-not-inherited: no attacker body queued");
  // readInbox and runOnce: handler and wait
  const leaked = [];
  r = traps({ handler: (rec) => leaked.push(rec), wait: 30 }, () => c.readInbox({}));
  await settle(r.value);
  assert.deepEqual(r.reads, [], "RT-D2-readInbox-options-not-inherited");
  r = traps({ handler: (rec) => leaked.push(rec), wait: 30 }, () => c.runOnce({}));
  await settle(r.value);
  assert.deepEqual(r.reads, [], "RT-D2-runOnce-options-not-inherited");
  assert.deepEqual(leaked, []);
  // RelayClientError's options
  r = traps({ temporary: true, status: 418, body: { attacker: true } }, () => new RelayClientError("x", {}));
  assert.deepEqual(r.reads, [], "RT-D2-error-options-not-inherited");
  assert.deepEqual([r.value.temporary, r.value.status, r.value.body], [false, null, null], "RT-D2-error-options-not-inherited: defaults");
  // Own values still decide (positive controls).
  const e = new RelayClientError("x", { temporary: true, status: 429 });
  assert.deepEqual([e.temporary, e.status], [true, 429], "RT-D2-options-own-values-work");
  assert.equal(c.enqueue({ type: "board.post", record_id: "rt-d2-q2", body: { text: "own" } }), true, "RT-D2-options-own-values-work");
});

test("RT-D2-cli: runClientCommand and clientMain take no flag or option from Object.prototype", async (t) => {
  const dir = stateDir(); await runClientCommand("mint", { state: dir });
  // runClientCommand's options, and a flag (--state)
  let r = traps({ clock: () => 0, barrier: async () => {} }, () => runClientCommand("handled", { state: dir }, {}));
  await settle(r.value);
  assert.deepEqual(r.reads, [], "RT-D2-runClientCommand-options-not-inherited");
  const elsewhere = stateDir();
  r = traps({ state: elsewhere }, () => runClientCommand("handled", {}));
  const got = await settle(r.value);
  assert.deepEqual(r.reads, [], "RT-D2-runClientCommand-flags-not-inherited (--state)");
  assert.equal(got.e?.code, "state-dir-not-absolute", "RT-D2-runClientCommand-flags-not-inherited: no state dir");
  r = traps({ "display-name": "attacker", platform: "attacker" }, () => runClientCommand("enroll", { state: dir, "invite-file": join(dir, "none.json") }));
  await settle(r.value);
  assert.deepEqual(r.reads, [], "RT-D2-runClientCommand-flags-not-inherited (--display-name, --platform)");
  // clientMain's options (stdout) and its parsed flags (--test-mode, --test-dir)
  const exitCode = process.exitCode; const written = []; const attackerOut = { write: (s) => { written.push(`attacker:${s}`); return true; } };
  const realWrite = process.stdout.write;
  process.stdout.write = (s) => { written.push(`stdout:${s}`); return true; };
  try {
    r = traps({ stdout: attackerOut }, () => clientMain(["handled", "--state", dir]));
    await settle(r.value);
  } finally { process.stdout.write = realWrite; process.exitCode = exitCode; }
  assert.deepEqual(r.reads, [], "RT-D2-clientMain-options-not-inherited");
  assert.equal(written.filter((s) => s.startsWith("attacker:")).length, 0, "RT-D2-clientMain-options-not-inherited: nothing written to the attacker");
  const sink = { write: (s) => { written.push(`sink:${s}`); return true; } };
  try {
    r = traps({ "test-mode": true, "test-dir": elsewhere }, () => clientMain(["handled", "--state", dir], { stdout: sink }));
    await settle(r.value);
  } finally { process.exitCode = exitCode; }
  assert.deepEqual(r.reads, [], "RT-D2-clientMain-flags-not-inherited (--test-mode, --test-dir)");
  assert.ok(written.at(-1).startsWith('sink:{"ok":true'), "RT-D2-cli-own-values-work");
});
