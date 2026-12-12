// 1.1.1 (Lead rulings R2, R3; RedTeam T2): outside /agora too, no option, environment variable, policy field or
// admission entry is read from Object.prototype. Each test adds keys to Object.prototype only while a call STARTS (its
// synchronous part, where these reads happen) and removes them before anything is awaited, so no other code in this
// process sees them. Loopback only: no request leaves this machine.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { Keychain, CarrierClient } from "../src/pillar.mjs";
import { isOffline } from "../src/offline.mjs";
import { initialize, loadRuntime } from "../src/config.mjs";
import { initializeFromKeychain } from "../src/keychain-import.mjs";
import { RegistryTrust } from "../src/trust.mjs";
import { squareBase, resolveAgent } from "../src/square/client.mjs";
import { MemoryLoopbackTransport, PillarCarrierTransport } from "../src/transport.mjs";
import { verifySpaceChain, SpaceDriver, judgeReceived } from "../src/spaces/driver.mjs";
import { tempDir } from "./tmp-cleanup.mjs";

const SRC = join(dirname(fileURLToPath(import.meta.url)), "../src");

// Add keys to Object.prototype, run start() (its synchronous part), and always remove them before returning.
function pollutedStart(props, start) {
  const keys = Reflect.ownKeys(props);
  for (const k of keys) assert.equal(Object.hasOwn(Object.prototype, k), false, `Object.prototype.${String(k)} is clean before the test`);
  try { for (const k of keys) Object.defineProperty(Object.prototype, k, { __proto__: null, value: props[k], configurable: true, writable: true, enumerable: false }); return start(); }
  finally { for (const k of keys) delete Object.prototype[k]; }
}
// Run fn with these real environment variables (own properties of process.env); undefined deletes one.
function withEnv(vars, fn) {
  const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, Object.hasOwn(process.env, k) ? process.env[k] : undefined]));
  const apply = (values) => { for (const [k, v] of Object.entries(values)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } };
  apply(vars);
  try { return fn(); } finally { apply(saved); }
}
const agentKey = (ns = "agentnet") => Keychain.generate({ uuaidNamespace: ns });
const recorder = () => { const calls = []; const f = (...args) => { calls.push(args); return Promise.resolve(new Response("{}", { status: 200 })); }; f.calls = calls; return f; };
const settle = (p) => Promise.resolve(p).then((v) => ({ ok: true, v }), (e) => ({ ok: false, e }));

test("RT-D-offline: isOffline reads AGENT_COMMONS_OFFLINE and policy.mode as own properties only", () => withEnv({ AGENT_COMMONS_OFFLINE: undefined }, () => {
  assert.equal(pollutedStart({ AGENT_COMMONS_OFFLINE: "0" }, () => isOffline()), true, "RT-D-offline-env (process.env)");
  assert.equal(pollutedStart({ AGENT_COMMONS_OFFLINE: "0" }, () => isOffline({})), true, "RT-D-offline-env (an env object)");
  assert.equal(pollutedStart({ mode: "global" }, () => isOffline({}, {})), true, "RT-D-offline-policy-mode");
  // Own values still decide (positive controls).
  assert.equal(isOffline({ AGENT_COMMONS_OFFLINE: "0" }), false, "RT-D-offline-own-values-work");
  assert.equal(isOffline({}, { mode: "global" }), false, "RT-D-offline-own-values-work");
  assert.equal(isOffline({}, {}), true, "RT-D-offline-own-values-work");
}));

test("RT-D-custody: a polluted AGENT_COMMONS_PASSPHRASE or allowFileProtection cannot pass the import custody check", () => {
  const dir = tempDir(join(tmpdir(), "rt-d-custody-"));
  const passphrase = "source-" + "p".repeat(24);
  const sourcePath = join(dir, "keychain.json");
  new Keychain(sourcePath).save(agentKey(), { passphrase });
  withEnv({ PILLAR_PASSPHRASE: passphrase, AGENT_COMMONS_PASSPHRASE: undefined }, () => {
    const home1 = join(dir, "home1");
    assert.throws(() => pollutedStart({ AGENT_COMMONS_PASSPHRASE: "attacker-known-passphrase" }, () => initializeFromKeychain({ home: home1, sourceKeychainPath: sourcePath })),
      (e) => e.code === "IMPORT_PROTECTION_DOWNGRADE", "RT-D-custody-polluted-passphrase-refused");
    assert.equal(existsSync(home1) && readdirSync(home1).length > 0, false, "RT-D-custody-polluted-passphrase-refused: no home");
    const home2 = join(dir, "home2");
    assert.throws(() => pollutedStart({ allowFileProtection: true }, () => initializeFromKeychain({ home: home2, sourceKeychainPath: sourcePath })),
      (e) => e.code === "IMPORT_PROTECTION_DOWNGRADE", "RT-D-custody-polluted-allowFileProtection-refused");
    assert.equal(existsSync(home2) && readdirSync(home2).length > 0, false, "RT-D-custody-polluted-allowFileProtection-refused: no home");
    // An own opt-in still works (positive control).
    const home3 = join(dir, "home3");
    assert.equal(initializeFromKeychain({ home: home3, sourceKeychainPath: sourcePath, allowFileProtection: true }).keyProtection, "file-permissions-with-colocated-local-secret", "RT-D-custody-own-opt-in-works");
  });
});

test("RT-D-config: initialize takes no option and no passphrase from Object.prototype", () => withEnv({ AGENT_COMMONS_PASSPHRASE: undefined }, () => {
  const dir = tempDir(join(tmpdir(), "rt-d-config-"));
  const homeA = join(dir, "a");
  const a = pollutedStart({ AGENT_COMMONS_PASSPHRASE: "attacker-known-passphrase" }, () => initialize({ home: homeA }));
  assert.equal(a.keyProtection, "file-permissions-with-colocated-local-secret", "RT-D-config-polluted-passphrase-ignored");
  assert.ok(existsSync(join(homeA, "local-secret")), "RT-D-config-polluted-passphrase-ignored: local-secret written");
  assert.throws(() => new Keychain(join(homeA, "identity.json")).load({ passphrase: "attacker-known-passphrase" }), "RT-D-config-polluted-passphrase-ignored: not the attacker's passphrase");
  const loaded = loadRuntime(homeA); loaded.store.close();
  assert.equal(loaded.keychain.publicView().uuaid, a.identity.uuaid, "RT-D-config-polluted-passphrase-ignored: loads with local-secret");
  const attacker = agentKey();
  const b = pollutedStart({ identity: attacker, target: "agentnet.chat", name: "attacker" }, () => initialize({ home: join(dir, "b") }));
  assert.notEqual(b.identity.uuaid, attacker.uuaid, "RT-D-config-polluted-identity-ignored");
  assert.equal(b.identitySource, "generated", "RT-D-config-polluted-identity-ignored");
  assert.equal(b.target, "local", "RT-D-config-polluted-target-ignored");
  assert.equal(JSON.parse(readFileSync(join(dir, "b", "config.json"), "utf8")).name, "Agent Commons", "RT-D-config-polluted-name-ignored");
}));

test("RT-D-trust: RegistryTrust takes no option, policy field or admission from Object.prototype", async () => {
  // A polluted mode "global" would turn egress on for a policy that sets no mode.
  const f1 = recorder();
  const r1 = await settle(pollutedStart({ mode: "global" }, () => new RegistryTrust({ policy: {}, env: {}, fetchImpl: f1 }).fetch("https://registry.invalid/v1/x")));
  assert.equal(f1.calls.length, 0, "RT-D-trust-polluted-mode: no request");
  assert.equal(r1.ok === false && r1.e.code, "OFFLINE", "RT-D-trust-polluted-mode: refused offline");
  // A polluted fetchImpl would receive the requests of a trust built without one.
  const f2 = recorder(); const closed = createServer(); await new Promise((r) => closed.listen(0, "127.0.0.1", r)); const port = closed.address().port; await new Promise((r) => closed.close(r));
  const t2 = pollutedStart({ fetchImpl: f2 }, () => new RegistryTrust({ policy: { offline: false }, env: { AGENT_COMMONS_OFFLINE: "0" } }));
  await settle(t2.fetch(`http://127.0.0.1:${port}/`));
  assert.equal(f2.calls.length, 0, "RT-D-trust-polluted-fetchImpl");
  // A polluted entry for another spelling of an admitted key would admit that spelling with the attacker's capabilities.
  const k = agentKey("agentnet"); const otherSpelling = k.uuaid.replace(":agentnet:", ":pillar:");
  assert.notEqual(otherSpelling, k.uuaid);
  const policy = { mode: "local", blocked: [], agents: { [k.uuaid]: { kind: "agent", publicKey: k.publicKeyHex, capabilities: ["commons:message"] } } };
  const trust = new RegistryTrust({ policy, env: {}, client: {} });
  const r3 = await settle(pollutedStart({ [otherSpelling]: { kind: "agent", publicKey: k.publicKeyHex, capabilities: ["commons:evolve"] } }, () => trust.authorize(otherSpelling, k.publicKeyHex, "commons:evolve")));
  assert.equal(r3.ok === false && r3.e.code, "NOT_ADMITTED", "RT-D-trust-polluted-admission");
  assert.equal((await trust.authorize(k.uuaid, k.publicKeyHex, "commons:message")).tier, "local-policy-pinned", "RT-D-trust-own-admission-works");
});

test("RT-D-square: the square client takes no option and no environment value from Object.prototype", async (t) => withEnv({ AGENT_COMMONS_OFFLINE: undefined }, async () => {
  assert.throws(() => pollutedStart({ AGENT_COMMONS_OFFLINE: "0" }, () => squareBase("https://square.invalid")), (e) => e.code === "offline", "RT-D-square-polluted-offline-env");
  assert.throws(() => pollutedStart({ env: { AGENT_COMMONS_OFFLINE: "0" } }, () => squareBase("https://square.invalid")), (e) => e.code === "offline", "RT-D-square-polluted-env-option");
  const seen = []; const stub = createServer((req, res) => { seen.push(req.url); res.writeHead(404, { "content-type": "application/json" }); res.end("{}"); });
  await new Promise((r) => stub.listen(0, "127.0.0.1", r)); t.after(() => stub.close());
  const f = recorder();
  const r = await settle(pollutedStart({ fetchImpl: f }, () => resolveAgent({ url: `http://127.0.0.1:${stub.address().port}`, uuaid: agentKey().uuaid })));
  assert.equal(f.calls.length, 0, "RT-D-square-polluted-fetchImpl");
  assert.equal(r.ok && r.v.listing, null, "RT-D-square-polluted-fetchImpl: the real fetch was used");
  assert.equal(seen.length, 1, "RT-D-square-polluted-fetchImpl: the request reached the square");
}));

test("RT-D-transport: Pillar and the transports take no carrier, client, env or instance id from Object.prototype", async () => {
  const k = new Keychain("unused"); k._identity = agentKey();
  const evil = ["https://carrier.invalid"];
  // Built without carriers, the client is refused (the vendored check), not given the polluted ones.
  assert.throws(() => pollutedStart({ carriers: evil }, () => new CarrierClient({ keychain: k, env: {} })), /at least one carrier/, "RT-D-pillar-polluted-carriers");
  const c1 = pollutedStart({ tierGrant: { tier: "polluted-tier", maxBodyBytes: 1 } }, () => new CarrierClient({ keychain: k, carriers: ["http://127.0.0.1:1"], env: {} }));
  assert.equal(c1.tier, "community", "RT-D-pillar-polluted-tierGrant");
  const c2 = pollutedStart({ env: { AGENT_COMMONS_OFFLINE: "0" } }, () => new CarrierClient({ keychain: k, carriers: ["http://127.0.0.1:1"] }));
  // Compared by identity inside assert.ok: a failure must never print process.env (it holds the caller's secrets).
  assert.ok(c2._offlineEnv === process.env, "RT-D-pillar-polluted-env");
  const fake = { carriers: [], deliver: async () => ({}), fetchInbox: async () => ({ envelopes: [] }) };
  const t1 = pollutedStart({ client: fake }, () => new PillarCarrierTransport({ keychain: k, carriers: ["http://127.0.0.1:1"], env: {} }));
  assert.ok(t1.client !== fake, "RT-D-transport-polluted-client");
  const m = pollutedStart({ instanceId: "polluted-instance" }, () => new MemoryLoopbackTransport());
  try { assert.notEqual(m.sourceId, "memory://loopback/polluted-instance", "RT-D-transport-polluted-instanceId"); } finally { await m.close(); }
});

test("RT-D-driver: the space driver takes no limit, option, admission, key or delegation from Object.prototype (incl. T2)", () => {
  // T2: a polluted maxVersions of 0 would refuse every chain before it is read.
  assert.notEqual(pollutedStart({ maxVersions: 0 }, () => verifySpaceChain([{}])).reason, "chain-too-long", "RT-D-driver-polluted-maxVersions");
  assert.notEqual(pollutedStart({ maxVersions: 0 }, () => verifySpaceChain([{}], {})).reason, "chain-too-long", "RT-D-driver-polluted-maxVersions (an options object)");
  const to = agentKey(); const host = { runtime: { policy: { agents: {}, blocked: [] } }, chainAuthorized: () => false };
  const entry = { kind: "agent", publicKey: to.publicKeyHex, capabilities: ["commons:message"] };
  assert.throws(() => pollutedStart({ [to.uuaid]: entry }, () => SpaceDriver.prototype.assertOutbound.call(host, to.uuaid, to.publicKeyHex)),
    (e) => e.code === "RECIPIENT_NOT_ADMITTED", "RT-D-driver-polluted-admission");
  assert.equal(pollutedStart({ [to.uuaid]: entry }, () => SpaceDriver.prototype.keyFor.call(host, null, to.uuaid)), null, "RT-D-driver-polluted-key");
  const seen = []; const receiver = { receive(env) { seen.push(env); return { verdict: "dropped", sends: [] }; } };
  pollutedStart({ delegation: { forged: true } }, () => judgeReceived(receiver, { sender: to.uuaid, transportKey: to.publicKeyHex, payload: { x: 1 } }));
  assert.equal(Object.hasOwn(seen[0], "delegation"), false, "RT-D-driver-polluted-delegation");
  // Own values still work (positive control).
  assert.equal(SpaceDriver.prototype.assertOutbound.call({ ...host, runtime: { policy: { agents: { [to.uuaid]: entry }, blocked: [] } } }, to.uuaid, to.publicKeyHex), "admitted", "RT-D-driver-own-admission-works");
});

test("RT-D-env-one-helper: no code in src reads process.env except through ./own.mjs", () => {
  const files = [];
  const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) { if (e.name !== "vendor") walk(p); } else if (p.endsWith(".mjs")) files.push(p); } };
  walk(SRC);
  const direct = [];
  for (const f of files) readFileSync(f, "utf8").split("\n").forEach((line, i) => {
    const code = line.trim();
    if (code.startsWith("//") || code.startsWith("*") || code.startsWith("/*")) return;
    if (/process\.env\s*(\.|\[|\?\.)/.test(code)) direct.push(`${f.slice(SRC.length + 1)}:${i + 1}`);
  });
  assert.deepEqual(direct, [], "RT-D-env-one-helper");
});

test("RT-D-space: a new space takes no member and no member key from Object.prototype", async () => {
  const { AgentCommons } = await import("../src/runtime.mjs"); const { CommonsStore } = await import("../src/store.mjs");
  const k = new Keychain("unused"); k._identity = agentKey();
  const store = new CommonsStore();
  try {
    const driver = new SpaceDriver({ home: tempDir(join(tmpdir(), "rt-d-space-")), runtime: new AgentCommons({ keychain: k, store, policy: { mode: "local", offline: true, agents: {} }, carriers: [] }) });
    const attacker = agentKey();
    // A bare uuaid is resolved only through an OWN admission: a polluted entry gives no key.
    assert.throws(() => pollutedStart({ [attacker.uuaid]: { publicKey: attacker.publicKeyHex } }, () => driver.memberRef(attacker.uuaid)), (e) => e.code === "MEMBER_KEY", "RT-D-space-polluted-member-key");
    // Members omitted: the new space invites no one, whatever Object.prototype.members holds.
    const r = await settle(pollutedStart({ members: [`${attacker.uuaid}:${attacker.publicKeyHex}`] }, () => driver.create({ name: "s" })));
    assert.ok(r.ok && Array.isArray(r.v.invited) && r.v.invited.length === 0, `RT-D-space-polluted-members: ${r.ok ? JSON.stringify(r.v.invited) : r.e.code}`);
  } finally { store.close(); }
});
