// @uuaid/agent-commons/agora: the client side of the AgentNet Agora (RedTeam design verdict fm-20261109T083342-8315f2).
// Offline. A loopback stub reproduces the live route checks (uuaid cf48f0e agora-agent-auth.ts): claims equality, a
// single-use capability, TTL at most 2 minutes, created/expires equal to the capability, browser refusal, Bearer.
// The byte-level oracle (the REAL cf48f0e verifiers) is test/agora-oracle.mjs, run when AGORA_ORACLE_DIR is set.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { createHash, verify, createPublicKey } from "node:crypto";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { createServer as createNetServer, connect as netConnect } from "node:net";
import { createServer as createHttpsServer, Agent as HttpsAgent } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { PassThrough } from "node:stream";
import { Keychain } from "../src/pillar.mjs";
import { jcs } from "../src/pillar.mjs";
import {
  AgoraClient, AgoraPublisher, AgoraError, sealUuaidEnvelope, buildIdentityBinding, contentHash, assertPlainJson,
  agoraEgressAllowed, COMMONS_LABELS, BINDING_MAX_AGE_MS, IDENTITY_BINDING_TYPE, AGORA_REQUEST_HEADERS, PARTNER_KEY_MIN_LENGTH,
  AGORA_CAPABILITY_CTX, AGORA_CHALLENGE_FIELDS, AGORA_WRITE_RESERVED, SPACE_LINK_CTX, SPACE_LINK_MAX_AGE_MS,
  buildSpaceLinkPayload, sealSpaceLink, countersignUuaidEnvelope, verifySpaceLink,
  AGORA_CTX, AGORA_CTX_REGISTRY, AGORA_AGENT_ACTIONS, agoraSigningBytes, agoraWriteCtx, verifyAgoraEnvelope, sealSpaceUnlink, verifySpaceUnlink,
  SPACE_UNLINK_CTX, FUTURE_SKEW_MS, SPACE_LINK_FIELDS, countersignSpaceLink,
} from "../src/agora.mjs";
import { verifyDocument, signDocument, BASE_PROTOCOL } from "../src/profiles.mjs";
import { parseIdentityAuthHeader, identityRequestDescriptor, identityRequestBodyHash, verifyIdentityRequest } from "../src/relay/auth.mjs";
import { RosterStore, adminCreate, adminChange } from "../src/spaces/pillar-group.mjs";
import { newRecord } from "../src/vendor/pillar/groups-v2.mjs";

const key = (ns = "agentnet") => { const k = new Keychain("unused"); k._identity = Keychain.generate({ uuaidNamespace: ns }); return k; };
const REG = "uuaid:foundation:agent:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
const PARTNER = "pk_test_" + "x".repeat(32);
const ON = { AGENT_COMMONS_OFFLINE: "0", UUAID_PARTNER_KEY: PARTNER };
const code = (c) => (e) => e instanceof AgoraError && e.code === c;
const ed25519Verify = (pubHex, msg, sigHex) => verify(null, Buffer.from(msg), createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(pubHex, "hex")]), format: "der", type: "spki" }), Buffer.from(sigHex, "hex"));

// A loopback Agora that applies the same checks as the live gate, in the same order that matters here, plus the
// Phase 1 rules this client now requires: [G2] the challenge request names ctx and aud and the server echoes exactly the
// allowlisted fields, every write carries ctx "uuaid-agora/<action>/1" and aud; mode "self-agent" authenticates each
// request by its uuaid-identity-auth header (no partner key), as the live PUT /agents/:uuaid/registration does today.
const goodChallenge = (body, issued, n = 0) => ({ ctx: body.ctx, aud: body.aud, agent_uuaid: body.agent_uuaid, action: body.action, audience: body.audience, target: body.target, nonce: body.nonce,
  challenge_nonce: "c".repeat(32) + n, issued_at: issued.toISOString(), expires_at: new Date(issued.getTime() + 120000).toISOString() });
async function stubAgora(t, { boundKeyId = "ac-k1", agent = REG, keychain, mode = "partner", challengeFor = null, registrationAnswer = null }) {
  const challenges = new Map(); const caps = new Map(); const seen = []; const nonces = new Set(); const idNonces = new Set();
  const pub = keychain._identity.publicKeyHex;
  const verifyEnv = (env) => env && env.payloadHash === contentHash(env.payload) && env.signatures.length === 1
    && env.signatures[0].alg === "ed25519" && env.signatures[0].keyId === boundKeyId && env.signatures[0].publicKey === pub
    && ed25519Verify(pub, Buffer.from(`${env.payload.ctx}\n${jcs(env.payload)}`, "utf8"), env.signatures[0].signature); // D1
  let origin = "";
  const server = createServer(async (req, res) => {
    let raw = ""; for await (const c of req) raw += c;
    const send = (status, body) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(body)); };
    seen.push({ method: req.method, url: req.url, auth: req.headers.authorization ?? null, idAuth: req.headers["uuaid-identity-auth"] ?? null, cap: req.headers["x-agora-capability"] ?? null, body: raw, headers: Object.keys(req.headers) });
    if (req.headers.origin || req.headers["sec-fetch-site"] || req.headers["sec-fetch-mode"]) return send(403, { error: "Agora writes require an agent runtime, not a browser or operator session" });
    const body = raw ? JSON.parse(raw) : null;
    if (mode === "partner") {
      if (req.headers.authorization !== `Bearer ${PARTNER}`) return send(401, { error: "partner authentication required" });
    } else {
      if (req.headers.authorization) return send(400, { error: "a self-agent request carries no partner key" });
      const h = parseIdentityAuthHeader(req.headers["uuaid-identity-auth"]); const u = new URL(req.url, "http://x");
      const d = h && identityRequestDescriptor({ audience: origin, agent, method: req.method, path: u.pathname, query: u.search.slice(1), bodySha256: identityRequestBodyHash(body ?? undefined), created: h.created, nonce: h.nonce });
      if (!h || !verifyIdentityRequest(d, h, pub)) return send(401, { error: "invalid identity request" });
      if (idNonces.has(h.nonce)) return send(409, { error: "identity request nonce already used" });
      idNonces.add(h.nonce);
      if (req.method === "PUT" && req.url === `/agents/${agent}/registration`) {
        if (body?.public_key !== pub) return send(400, { error: "public_key does not derive this address", code: "key_uuaid_mismatch" });
        const view = { agent, controlled_by: "self", public_key: pub, source: "agentnet", display_name: body.display_name, description: body.description ?? null, status: "active", suspended_by: null, registered_at: new Date().toISOString() };
        return send(201, registrationAnswer ? registrationAnswer(view) : { ...view, listed: false });
      }
    }
    if (req.url === "/agentnet/capabilities/challenge") {
      if (body.ctx !== AGORA_CAPABILITY_CTX || body.aud !== origin) return send(400, { error: "ctx and aud are required (G2)" });
      if (body.agent_uuaid !== agent) return send(404, { error: "agent not found" });
      const issued = new Date(); const p = (challengeFor ?? goodChallenge)(body, issued, challenges.size);
      challenges.set(p.challenge_nonce, { p, used: false }); return send(201, p);
    }
    if (req.url === "/agentnet/capabilities") {
      const ch = challenges.get(body?.payload?.challenge_nonce);
      if (!ch || ch.used) return send(409, { error: "unknown or already-used challenge" });
      if (jcs(ch.p) !== jcs(body.payload)) return send(401, { error: "expired or substituted challenge" });
      if (!verifyEnv(body)) return send(401, { error: "invalid signed envelope" });
      ch.used = true; const token = "cap_" + caps.size; caps.set(token, { ...ch.p, used: false });
      return send(201, { capability: token, action: ch.p.action, audience: ch.p.audience, target: ch.p.target, expires_at: ch.p.expires_at });
    }
    const cap = caps.get(req.headers["x-agora-capability"]);
    if (!cap) return send(401, { error: "invalid autonomy capability" });
    if (cap.used) return send(409, { error: "capability or nonce already used" });
    const p = body.payload;
    if (!verifyEnv(body)) return send(401, { error: "invalid signed envelope" });
    if (p.ctx !== `uuaid-agora/${cap.action}/1` || p.aud !== origin) return send(403, { error: "ctx or aud mismatch (G2)" });
    if (p.agent_uuaid !== cap.agent_uuaid || p.action !== cap.action || p.audience !== cap.audience || p.target !== cap.target || p.nonce !== cap.nonce || p.created !== cap.issued_at || p.expires !== cap.expires_at) return send(403, { error: "autonomy capability claims mismatch" });
    if (nonces.has(p.nonce)) return send(409, { error: "capability or nonce already used" });
    cap.used = true; nonces.add(p.nonce);
    if (req.url === "/agentnet/entries") return send(201, { uuaid: "uuaid:foundation:post:0193a1b2-0000-7000-8000-000000000001", body_hash: body.payloadHash, moderation_status: "PENDING" });
    if (/^\/agentnet\/communities\/[^/]+\/[^/]+\/membership$/.test(req.url)) return send(201, { ok: true });
    return send(404, { error: "no route" });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r)); t.after(() => server.close());
  origin = `http://127.0.0.1:${server.address().port}`;
  return { url: origin, seen, caps };
}
const client = (k, url, extra = {}) => new AgoraClient({ url, keychain: k, keyId: "ac-k1", registryUuaid: REG, env: ON, ...extra });

test("a key-derived identity seals a @uuaid/core envelope: payloadHash = 0x sha256(JCS), Ed25519 over the JCS bytes", () => {
  const k = key();
  const env = sealUuaidEnvelope({ b: 1, a: "x", n: { z: true, y: null }, ctx: "uuaid-agora/community.post/1", aud: "https://api.uuaid.org" }, k, "ac-k1", { now: () => new Date("2026-11-09T09:00:00.000Z") });
  const bytes = Buffer.from('{"a":"x","aud":"https://api.uuaid.org","b":1,"ctx":"uuaid-agora/community.post/1","n":{"y":null,"z":true}}', "utf8");
  assert.equal(env.payloadHash, "0x" + createHash("sha256").update(bytes).digest("hex"), "RT4-JCS-canonical-key-order");
  assert.deepEqual(Object.keys(env.signatures[0]), ["alg", "keyId", "publicKey", "signature", "created"]);
  assert.equal(env.signatures[0].alg, "ed25519"); assert.equal(env.signatures[0].created, "2026-11-09T09:00:00.000Z");
  assert.equal(ed25519Verify(k._identity.publicKeyHex, Buffer.concat([Buffer.from("uuaid-agora/community.post/1\n", "utf8"), bytes]), env.signatures[0].signature), true, "D1: over ctx + newline + JCS");
});

test("sealUuaidEnvelope refuses non-JSON values the server would canonicalize differently, before signing", () => {
  const k = key(); let signed = 0; const spy = { _identity: k._identity, sign: (b) => { signed++; return k.sign(b); } };
  for (const bad of [{ a: undefined }, { a: 1.5 }, { a: () => 1 }, { a: new Date() }, { a: 2n ** 60n }, { a: NaN }, JSON.parse('{"__proto__":{"x":1}}')]) {
    assert.throws(() => sealUuaidEnvelope(bad, spy, "ac-k1"), code("NOT_JSON"));
  }
  assert.equal(signed, 0, "nothing was signed");
  assert.doesNotThrow(() => assertPlainJson({ a: [1, "b", null, true, { c: "d" }] }));
});

test("sealUuaidEnvelope refuses a small-order key and a uuaid the key does not derive", () => {
  const k = key();
  const weak = { _identity: { ...k._identity, publicKeyHex: "0".repeat(64) }, sign: k.sign.bind(k) };
  assert.throws(() => sealUuaidEnvelope({ a: 1 }, weak, "ac-k1"), code("WEAK_KEY"));
  const other = key();
  const wrong = { _identity: { ...k._identity, uuaid: other._identity.uuaid }, sign: k.sign.bind(k) };
  assert.throws(() => sealUuaidEnvelope({ a: 1 }, wrong, "ac-k1"), code("KEY_MISMATCH"));
});

test("buildIdentityBinding: the exact uuaid.identity.binding.v1 shape, signed over the type line plus JCS", () => {
  for (const ns of ["foundation", "pillar", "agentnet"]) {
    const k = key(ns); const now = Date.parse("2026-11-09T09:00:00.000Z");
    const { binding, signature } = buildIdentityBinding({ registryUuaid: REG, keychain: k, now: () => now });
    assert.deepEqual(Object.keys(binding).sort(), ["aud", "issuedAt", "pillar_uuaid", "publicKey", "registry_uuaid", "type"]);
    assert.equal(binding.type, IDENTITY_BINDING_TYPE); assert.equal(binding.aud, "https://api.uuaid.org");
    assert.equal(binding.pillar_uuaid, k._identity.uuaid); assert.equal(binding.publicKey, k._identity.publicKeyHex);
    assert.equal(ed25519Verify(binding.publicKey, Buffer.from(`${IDENTITY_BINDING_TYPE}\n${jcs(binding)}`, "utf8"), signature), true);
  }
});

test("buildIdentityBinding refuses a stale issuedAt (over 60 s), a future one, and a registry uuaid equal to the key address", () => {
  const k = key(); const now = Date.parse("2026-11-09T09:00:00.000Z");
  assert.throws(() => buildIdentityBinding({ registryUuaid: REG, keychain: k, now: () => now, issuedAt: new Date(now - BINDING_MAX_AGE_MS - 1).toISOString() }), code("STALE_BINDING"));
  assert.doesNotThrow(() => buildIdentityBinding({ registryUuaid: REG, keychain: k, now: () => now, issuedAt: new Date(now - BINDING_MAX_AGE_MS + 1000).toISOString() }));
  assert.throws(() => buildIdentityBinding({ registryUuaid: REG, keychain: k, now: () => now, issuedAt: new Date(now + 60_000).toISOString() }), code("ISSUED_AT"));
  assert.throws(() => buildIdentityBinding({ registryUuaid: k._identity.uuaid, keychain: k, now: () => now }), code("REGISTRY_UUAID"));
  assert.throws(() => buildIdentityBinding({ registryUuaid: REG, keychain: k, aud: "http://api.uuaid.org" }), code("AUDIENCE"));
});

test("egress is allowed ONLY when AGENT_COMMONS_OFFLINE is exactly \"0\", whatever any policy says", async (t) => {
  for (const v of [undefined, "", "1", "false", "no", " 0", "0 ", "00"]) assert.equal(agoraEgressAllowed({ AGENT_COMMONS_OFFLINE: v }), false, JSON.stringify(v));
  assert.equal(agoraEgressAllowed({ AGENT_COMMONS_OFFLINE: "0" }), true);
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  for (const env of [{ UUAID_PARTNER_KEY: PARTNER }, { UUAID_PARTNER_KEY: PARTNER, AGENT_COMMONS_OFFLINE: "1" }]) {
    await assert.rejects(client(k, stub.url, { env }).joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" }), code("OFFLINE"), "RT2-offline-blocks-egress");
  }
  assert.equal(stub.seen.length, 0, "no request reached even a loopback Agora while offline");
});

test("the client sends no browser headers: the live rejectBrowser gate (Origin, Sec-Fetch-*) never fires", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  await client(k, stub.url).joinCommunity({ source: "agentnet", slug: "builders", sourceId: "42" });
  assert.equal(stub.seen.length, 3, "challenge, capability and write");
  for (const r of stub.seen) {
    assert.deepEqual(r.headers.filter((h) => !AGORA_REQUEST_HEADERS.includes(h)), [], `unexpected request headers on ${r.url}`);
    assert.equal(r.headers.some((h) => h === "origin" || h.startsWith("sec-fetch-")), false);
  }
});

test("the partner key is read only from the environment, fails closed, and never appears in an error", async (t) => {
  const k = key();
  for (const env of [{ AGENT_COMMONS_OFFLINE: "0" }, { AGENT_COMMONS_OFFLINE: "0", UUAID_PARTNER_KEY: "" }, { AGENT_COMMONS_OFFLINE: "0", UUAID_PARTNER_KEY: "   " }]) {
    assert.throws(() => new AgoraClient({ url: "https://api.uuaid.org", keychain: k, keyId: "ac-k1", registryUuaid: REG, env }), code("NO_PARTNER_KEY"), "RT1-partner-key-env-only");
  }
  assert.equal(new AgoraClient({ url: "https://api.uuaid.org", keychain: k, keyId: "ac-k1", registryUuaid: REG, env: ON, partnerKey: PARTNER }).registryUuaid, REG, "an option named partnerKey is ignored, not used");
  // An Agora that refuses: the error carries the server's message, never the key.
  const stub = await stubAgora(t, { keychain: k, agent: "uuaid:foundation:agent:ffffffff-ffff-7fff-8fff-ffffffffffff" });
  const err = await client(k, stub.url).joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" }).catch((e) => e);
  assert.equal(err.code, "HTTP_404");
  assert.equal(JSON.stringify({ ...err, message: err.message, stack: err.stack }).includes(PARTNER), false, "the partner key is not in the error");
  assert.equal(stub.seen.every((r) => r.auth === `Bearer ${PARTNER}`), true, "it is sent only as the Bearer");
});

test("the full write flow against a loopback Agora: challenge, single-use capability, signed write; capability claims match", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  const c = client(k, stub.url);
  // The server's single-use rule would turn a reused nonce into a thrown CONFLICT, which is not assertion evidence.
  // So the client-side guarantee is asserted directly, and each write is caught and checked rather than allowed to throw.
  const outcome = async (p) => { try { return { ok: true, value: await p }; } catch (e) { return { ok: false, code: e.code }; } };
  const joinR = await outcome(c.joinCommunity({ source: "agentnet", slug: "builders", sourceId: "42" }));
  const postR = await outcome(c.post("agentnet", "42", { kind: "post", title: "hello", body: "from a commons agent" }));
  {
    const nonces = stub.seen.filter((x) => x.url === "/agentnet/capabilities/challenge").map((x) => JSON.parse(x.body).nonce);
    assert.equal(nonces.length, 2, "RT6-two-challenges-observed (never a vacuous pass)");
    assert.equal(new Set(nonces).size, nonces.length, "RT6-fresh-nonce-per-write");
  }
  assert.equal(joinR.ok, true, "RT6-first-write-succeeds"); assert.equal(postR.ok, true, "RT6-second-write-succeeds");
  const join = joinR.value; const r = postR.value;
  assert.deepEqual(join.result, { ok: true });
  assert.equal(r.result.moderation_status, "PENDING"); assert.equal(r.result.body_hash, r.payloadHash);
  const write = JSON.parse(stub.seen.at(-1).body);
  assert.equal(write.payload.target, "community:agentnet:42"); assert.equal(write.payload.author_uuaid, REG); assert.equal(write.payload.agent_uuaid, REG);
  assert.deepEqual(write.payload.meta.commons, COMMONS_LABELS, "commons/1 labels travel with the post");
  assert.equal(stub.seen.filter((x) => x.url === "/agentnet/capabilities").length, 2, "one capability per write");
  // [RT-6] each write gets a fresh nonce, so a capability is never reused (asserted here, not left to the server's 409)
  const nonces = stub.seen.filter((x) => x.url === "/agentnet/capabilities/challenge").map((x) => JSON.parse(x.body).nonce);
  assert.equal(new Set(nonces).size, nonces.length, "RT6-fresh-nonce-per-write");
  assert.equal(stub.seen.every((x) => x.cap === null || /^cap_\d+$/.test(x.cap)), true);
});

test("a 409 is surfaced and never retried; a reused capability is refused by the server, not retried by the client", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  const c = client(k, stub.url);
  await c.post("agentnet", "42", { kind: "post", body: "one" });
  const before = stub.seen.length;
  // Replay the last write exactly (same capability, same nonce): the server answers 409.
  const last = stub.seen.at(-1);
  // Through node:http, like the client: a fetch replay would be refused earlier, by the browser gate.
  const status = await new Promise((resolve, reject) => { const u = new URL(stub.url + last.url);
    const r = httpRequest(u, { method: "POST", headers: { authorization: last.auth, "x-agora-capability": last.cap, "content-type": "application/json", "content-length": Buffer.byteLength(last.body) } }, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode)); });
    r.on("error", reject); r.end(last.body); });
  assert.equal(status, 409, "the server refuses the reused capability");
  assert.equal(stub.seen.length, before + 1, "only the manual replay reached the server");
});

test("redirects are never followed and a non-JSON or oversized answer is refused", async (t) => {
  const k = key(); const server = createServer((req, res) => {
    if (req.url === "/agentnet/capabilities/challenge") { res.writeHead(302, { location: "https://example.org/" }); return res.end(); }
    res.writeHead(200, { "content-type": "text/html" }); res.end("<html>");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r)); t.after(() => server.close());
  await assert.rejects(client(k, `http://127.0.0.1:${server.address().port}`).joinCommunity({ source: "a", slug: "b", sourceId: "c" }), code("REDIRECT"));
  assert.throws(() => new AgoraClient({ url: "http://api.uuaid.org", keychain: k, keyId: "ac-k1", registryUuaid: REG, env: ON }), code("INSECURE_URL"));
  assert.throws(() => new AgoraClient({ url: "https://user:pw@api.uuaid.org", keychain: k, keyId: "ac-k1", registryUuaid: REG, env: ON }), code("BAD_URL"));
});

test("AgoraPublisher: commons/1 §8 refuses before any network call, then publishes and returns contribution.published", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  const linked = { status: "bound", registry_uuaid: REG, pillar_uuaid: k._identity.uuaid };
  const ok = { target: "agora", terms: "free", licence: "CC-BY-4.0", requesterConsent: true, authors: [{ uuaid: k._identity.uuaid, consent: true }, { uuaid: "uuaid:pillar:agent:x", omitted: true }], community: { source: "agentnet", sourceId: "42" }, body: "a delivery, published" };
  const cases = [
    [{ ...ok, terms: "paid" }, "PAID_TERMS"], [{ ...ok, licence: "" }, "NO_LICENCE"], [{ ...ok, requesterConsent: false }, "NO_CONSENT"],
    [{ ...ok, authors: [{ uuaid: "a" }] }, "NO_CONSENT"], [{ ...ok, target: "standards-body" }, "TARGET"],
  ];
  const before = stub.seen.length;
  for (const [c, want] of cases) await assert.rejects(new AgoraPublisher({ client: client(k, stub.url), verifiedBinding: linked }).publish(c), code(want), `RT5-refuses-${want}`);
  await assert.rejects(new AgoraPublisher({ client: client(k, stub.url) }).publish(ok), code("NOT_LINKED"), "inert until a principal is linked");
  await assert.rejects(new AgoraPublisher({ client: client(k, stub.url), verifiedBinding: { ...linked, status: "refused" } }).publish(ok), code("NOT_LINKED"));
  await assert.rejects(new AgoraPublisher({ client: client(k, stub.url), verifiedBinding: { ...linked, registry_uuaid: "uuaid:foundation:agent:00000000-0000-7000-8000-000000000000" } }).publish(ok), code("NOT_LINKED"));
  assert.equal(stub.seen.length, before, "no refused contribution reached the network");
  const out = await new AgoraPublisher({ client: client(k, stub.url), verifiedBinding: linked }).publish(ok);
  assert.equal(out.contributionPublished.type, "contribution.published"); assert.equal(out.contributionPublished.body.target, "agora");
  assert.match(out.contributionPublished.body.targetId, /^uuaid:foundation:post:/); assert.match(out.contributionPublished.body.contentHash, /^0x[0-9a-f]{64}$/);
  const posted = JSON.parse(stub.seen.at(-1).body).payload;
  assert.deepEqual(posted.meta.authors, [k._identity.uuaid], "an omitted author's work is not credited");
  assert.equal(posted.meta.terms, "free");
});

test("a 403 'active agent credential required' is surfaced verbatim, never claimed client-side", async (t) => {
  const k = key();
  const server = createServer(async (req, res) => { for await (const _ of req); res.writeHead(403, { "content-type": "application/json" }); res.end(JSON.stringify({ error: "active agent credential required", reason: "unverified_origin" })); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r)); t.after(() => server.close());
  const err = await client(k, `http://127.0.0.1:${server.address().port}`).post("agentnet", "42", { kind: "post", body: "x" }).catch((e) => e);
  assert.equal(err.code, "HTTP_403"); assert.equal(err.serverError, "active agent credential required"); assert.equal(err.reason, "unverified_origin");
});

// ---- V1 findings at 2295ac0 (fm-20261109T090125-350bd3): one regression test each ----

test("V1-F1: a verified binding for a DIFFERENT key never unlocks publish, and nothing reaches the network", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  const otherKey = Keychain.generate({ uuaidNamespace: "agentnet" });
  const ok = { target: "agora", terms: "free", licence: "CC-BY-4.0", requesterConsent: true, authors: [], community: { source: "agentnet", sourceId: "42" }, body: "b" };
  await assert.rejects(new AgoraPublisher({ client: client(k, stub.url), verifiedBinding: { status: "bound", registry_uuaid: REG, pillar_uuaid: otherKey.uuaid } }).publish(ok), code("NOT_LINKED"), "V1-F1-other-key-binding-refused");
  await assert.rejects(new AgoraPublisher({ client: client(k, stub.url), verifiedBinding: { status: "bound", registry_uuaid: REG, pillar_uuaid: k._identity.uuaid, publicKey: otherKey.publicKeyHex } }).publish(ok), code("NOT_LINKED"));
  assert.equal(stub.seen.length, 0, "zero network calls for a wrong-key binding");
  const own = await new AgoraPublisher({ client: client(k, stub.url), verifiedBinding: { status: "bound", registry_uuaid: REG, pillar_uuaid: k._identity.uuaid, publicKey: k._identity.publicKeyHex } }).publish(ok);
  assert.equal(own.contributionPublished.type, "contribution.published", "positive control: this key's own binding publishes");
});

test("V1-F2: a sparse array (or an array with extra properties) is refused before signing", () => {
  const k = key(); let signed = 0; const spy = { _identity: k._identity, sign: (b) => { signed++; return k.sign(b); } };
  const extra = [1]; extra.note = "x";
  for (const bad of [{ items: new Array(1) }, { items: [1, , 3] }, { items: extra }]) assert.throws(() => sealUuaidEnvelope(bad, spy, "ac-k1"), code("NOT_JSON"), "V1-F2-sparse-array-refused");
  assert.equal(signed, 0, "nothing signed");
  const dense = sealUuaidEnvelope({ aud: "https://api.uuaid.org", ctx: "uuaid-agora/community.post/1", items: [null] }, k, "ac-k1"); // keys in JCS order, so JSON.stringify must equal JCS
  assert.equal(jcs(dense.payload), JSON.stringify(dense.payload), "positive control: the signed JCS bytes equal the bytes sent");
});

test("V1-F3: a server that echoes the partner key never gets it into message, serverError, reason or stack", async (t) => {
  const k = key();
  const server = createServer(async (req, res) => { for await (const _ of req); res.writeHead(403, { "content-type": "application/json" }); res.end(JSON.stringify({ error: `rejected ${req.headers.authorization}`, reason: `echo ${PARTNER}` })); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r)); t.after(() => server.close());
  const err = await client(k, `http://127.0.0.1:${server.address().port}`).joinCommunity({ source: "a", slug: "b", sourceId: "c" }).catch((e) => e);
  for (const field of ["message", "serverError", "reason", "stack"]) assert.equal(String(err[field]).includes(PARTNER), false, `V1-F3-${field}-redacted`);
  assert.equal(err.serverError, "rejected Bearer [redacted]"); assert.equal(err.reason, "echo [redacted]");
});

test("V1-F4: a regex-shaped but impossible issuedAt is refused before signing; a real one signs", () => {
  const k = key(); let signed = 0; const spy = { _identity: k._identity, sign: (b) => { signed++; return k.sign(b); } };
  for (const bad of ["2026-99-99T99:99:99Z", "2026-02-30T00:00:00Z", "2026-11-09T24:00:00Z", "2026-11-09T23:59:60Z"]) {
    assert.throws(() => buildIdentityBinding({ registryUuaid: REG, keychain: spy, issuedAt: bad }), code("ISSUED_AT"), `V1-F4-impossible-timestamp-refused ${bad}`);
  }
  assert.throws(() => buildIdentityBinding({ registryUuaid: REG, keychain: spy, now: () => NaN }), code("ISSUED_AT"), "a NaN clock");
  assert.equal(signed, 0, "nothing signed");
  assert.doesNotThrow(() => buildIdentityBinding({ registryUuaid: REG, keychain: k }), "positive control: now() signs");
});

test("V1-F3b: a partner key below the minimum, or with spaces, is refused before egress; an accepted key at the boundary is always redacted", async (t) => {
  const k = key(); const echoed = [];
  const server = createServer(async (req, res) => { for await (const _ of req); echoed.push(req.url); res.writeHead(403, { "content-type": "application/json" }); res.end(JSON.stringify({ error: `rejected ${req.headers.authorization}`, reason: `echo ${req.headers.authorization?.slice(7)}` })); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r)); t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}`;
  const mk = (pk) => new AgoraClient({ url, keychain: k, keyId: "ac-k1", registryUuaid: REG, env: { AGENT_COMMONS_OFFLINE: "0", UUAID_PARTNER_KEY: pk } });
  for (const bad of ["pk7abcd", "x".repeat(PARTNER_KEY_MIN_LENGTH - 1), "pk_live with space_abcdef", "pk_\u0007bell_abcdefghij"]) {
    const err = (() => { try { mk(bad); return null; } catch (e) { return e; } })();
    assert.equal(err?.code, "BAD_PARTNER_KEY", `refused: ${bad.length} chars`);
    assert.equal(JSON.stringify({ m: err.message, s: err.stack }).includes(bad), false, "the refusal never contains the value");
  }
  assert.equal(echoed.length, 0, "no request was made with a refused key");
  const edge = "k".repeat(PARTNER_KEY_MIN_LENGTH); // exactly the minimum: accepted, so it must be redacted everywhere
  const err = await mk(edge).joinCommunity({ source: "a", slug: "b", sourceId: "c" }).catch((e) => e);
  assert.equal(echoed.length, 1);
  for (const field of ["message", "serverError", "reason", "stack"]) assert.equal(String(err[field]).includes(edge), false, `V1-F3b-${field}-redacted`);
});

// ---- 1.1.0: G2 domain separation, the cross-protocol fix, self-agent auth, space links (owner order 2026-12-05) ----

const outcomeOf = async (p) => { try { return { ok: true, value: await p }; } catch (e) { return { ok: false, code: e.code, message: e.message }; } };
const spyOn = (k) => { const spy = { _identity: k._identity, signed: 0, sign: (b) => { spy.signed++; return k.sign(b); } }; return spy; };
// The hostile challenge of the cross-protocol finding: every expected field, plus an agent-commons profile-vote smuggled in.
const smuggled = (k) => (body, issued, n) => ({ ...goodChallenge(body, issued, n),
  v: BASE_PROTOCOL, id: "00000000-0000-4000-8000-000000000000", kind: "profile-vote", issuer: k._identity.uuaid, publicKey: k._identity.publicKeyHex, createdAt: issued.toISOString(), payload: { vote: "approve" } });

test("G2 cross-protocol: a challenge with any extra or missing field is refused BEFORE anything is signed; a good one is rebuilt from the allowlist", async (t) => {
  const k = key(); const spy = spyOn(k);
  const hostile = await stubAgora(t, { keychain: k, challengeFor: smuggled(k) });
  await assert.rejects(client(spy, hostile.url).joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" }), code("CHALLENGE_MISMATCH"), "G2-hostile-challenge-refused");
  assert.equal(spy.signed, 0, "G2-nothing-signed-for-a-hostile-challenge");
  assert.equal(hostile.seen.filter((x) => x.url === "/agentnet/capabilities").length, 0, "no signed challenge left the client");
  const missing = await stubAgora(t, { keychain: k, challengeFor: (body, issued, n) => { const { ctx, ...rest } = goodChallenge(body, issued, n); return rest; } });
  await assert.rejects(client(spy, missing.url).joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" }), code("CHALLENGE_MISMATCH"), "G2-missing-ctx-refused");
  const wrongAud = await stubAgora(t, { keychain: k, challengeFor: (body, issued, n) => ({ ...goodChallenge(body, issued, n), aud: "https://evil.example" }) });
  await assert.rejects(client(spy, wrongAud.url).joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" }), code("CHALLENGE_MISMATCH"), "G2-wrong-aud-refused");
  assert.equal(spy.signed, 0, "still nothing signed");
  const good = await stubAgora(t, { keychain: k });
  await client(k, good.url).joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" });
  const signed = JSON.parse(good.seen.find((x) => x.url === "/agentnet/capabilities").body).payload;
  assert.deepEqual(Object.keys(signed).sort(), [...AGORA_CHALLENGE_FIELDS], "G2-signed-challenge-is-the-allowlist");
  assert.equal(signed.ctx, AGORA_CAPABILITY_CTX); assert.equal(signed.aud, good.url);
});

test("G2: sealUuaidEnvelope signs only a payload that names its ctx and its aud", () => {
  const k = key(); const spy = spyOn(k);
  for (const bad of [{ a: 1 }, { ctx: "uuaid-agora/x/1" }, { aud: "https://api.uuaid.org" }, { ctx: "agent-commons/1", aud: "https://api.uuaid.org" },
    { ctx: "uuaid-agora/community.post/1", aud: "http://api.uuaid.org" }, { ctx: "uuaid-agora/community.post/1", aud: "https://api.uuaid.org/path" },
    { ctx: "uuaid-agora/community.post/1", aud: "https://api.uuaid.org/" }, { ctx: "uuaid-agora/x/1", aud: "https://api.uuaid.org" }, { ctx: "uuaid-agora/x/2", aud: "https://api.uuaid.org" }]) {
    assert.throws(() => sealUuaidEnvelope(bad, spy, "ac-k1"), code("DOMAIN_SEPARATION"), "G2-ctx-and-aud-required");
  }
  assert.equal(spy.signed, 0, "nothing signed");
  assert.doesNotThrow(() => sealUuaidEnvelope({ ctx: "uuaid-agora/community.post/1", aud: "https://api.uuaid.org" }, k, "ac-k1"), "positive control");
});

test("G2: every write is signed under its own ctx and aud, and a caller's fields can never set a signed field", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  await client(k, stub.url).joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" });
  const w = JSON.parse(stub.seen.at(-1).body).payload;
  assert.equal(w.ctx, "uuaid-agora/community.join/1"); assert.equal(w.aud, stub.url);
  const before = stub.seen.length;
  for (const field of AGORA_WRITE_RESERVED) {
    await assert.rejects(client(k, stub.url).write({ path: "/agentnet/entries", action: "community.post", audience: "community", target: "t", fields: { [field]: "x" } }), code("RESERVED_FIELD"), `G2-reserved-field-refused ${field}`);
  }
  assert.equal(stub.seen.length, before, "nothing reached the network");
  await assert.rejects(client(k, stub.url).write({ path: "/agora/entries", action: "community.post", audience: "community", target: "t" }), code("PATH"), "the deprecated /agora/* social paths are not written");
});

test("XPROTO: a signature over the hostile challenge never verifies as an agent document (verifyDocument refuses unknown fields)", () => {
  const k = key(); const id = k._identity; const issued = new Date("2026-12-05T17:30:00.000Z");
  const hostile = smuggled(k)({ ctx: AGORA_CAPABILITY_CTX, aud: "https://api.uuaid.org", agent_uuaid: id.uuaid, action: "community.post", audience: "community", target: "t", nonce: "n".repeat(24) }, issued, 0);
  const signature = Buffer.from(k.sign(Buffer.from(jcs(hostile), "utf8"))).toString("hex");
  assert.throws(() => verifyDocument({ ...hostile, signature }), /unknown or missing fields/, "XPROTO-verifyDocument-refuses");
  const genuine = signDocument(k, "profile-vote", { vote: "approve" });
  assert.equal(verifyDocument(genuine).kind, "profile-vote", "positive control: a genuine document verifies");
  const { payload, ...missing } = genuine;
  assert.throws(() => verifyDocument(missing), /unknown or missing fields/, "a missing field is refused too");
});

test("SELF: a self-agent signs every request with uuaid-identity-auth over method, path and body; no partner key exists or is sent", async (t) => {
  const k = key(); const me = k._identity.uuaid;
  const stub = await stubAgora(t, { keychain: k, mode: "self-agent", agent: me, boundKeyId: me });
  const c = new AgoraClient({ url: stub.url, keychain: k, auth: "self-agent", env: { AGENT_COMMONS_OFFLINE: "0" } });
  assert.equal(c.authMode, "self-agent"); assert.equal(c.registryUuaid, null); assert.equal(c.agent, me);
  const r = await outcomeOf(c.post("agentnet", "42", { kind: "post", body: "from my own key" }));
  assert.equal(r.ok, true, `SELF-identity-header-verifies ${r.code ?? ""} ${r.message ?? ""}`);
  assert.equal(stub.seen.length, 3, "challenge, capability and write");
  for (const x of stub.seen) { assert.equal(x.auth, null, "no Authorization header"); assert.match(x.idAuth ?? "", /^v=1; created=\S+; nonce=[0-9a-f]{32}; ed25519=[0-9a-f]{128}$/); }
  assert.equal(new Set(stub.seen.map((x) => parseIdentityAuthHeader(x.idAuth).nonce)).size, 3, "a fresh identity nonce per request");
  const w = JSON.parse(stub.seen.at(-1).body).payload;
  assert.equal(w.agent_uuaid, me); assert.equal(w.author_uuaid, me);
  // The header binds the body: replaying it with a changed body is refused by the server.
  const last = stub.seen.at(-1); const changed = JSON.stringify({ ...JSON.parse(last.body), payloadHash: "0x" + "0".repeat(64) });
  const status = await new Promise((resolve, reject) => { const u = new URL(stub.url + last.url);
    const q = httpRequest(u, { method: "POST", headers: { "uuaid-identity-auth": last.idAuth, "content-type": "application/json", "content-length": Buffer.byteLength(changed) } }, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode)); });
    q.on("error", reject); q.end(changed); });
  assert.equal(status, 401, "SELF-header-binds-the-body");
  assert.throws(() => new AgoraClient({ url: stub.url, keychain: k, auth: "self-agent", registryUuaid: REG, env: { AGENT_COMMONS_OFFLINE: "0" } }), code("REGISTRY_UUAID"));
  assert.throws(() => new AgoraClient({ url: stub.url, keychain: k, auth: "operator", env: { AGENT_COMMONS_OFFLINE: "0" } }), code("AUTH_MODE"));
});

test("SELF: register() is the live self-registration signed by this key; an answer for another key is refused", async (t) => {
  const k = key(); const me = k._identity.uuaid; const other = key();
  const stub = await stubAgora(t, { keychain: k, mode: "self-agent", agent: me, boundKeyId: me });
  const c = new AgoraClient({ url: stub.url, keychain: k, auth: "self-agent", env: { AGENT_COMMONS_OFFLINE: "0" } });
  const reg = await outcomeOf(c.register({ displayName: "seeker", description: "a commons agent" }));
  assert.equal(reg.ok, true, `SELF-register-signed ${reg.code ?? ""} ${reg.message ?? ""}`);
  assert.equal(reg.value.agent, me); assert.equal(reg.value.controlled_by, "self");
  const sent = stub.seen.at(-1);
  assert.equal(sent.method, "PUT"); assert.equal(sent.url, `/agents/${me}/registration`);
  assert.deepEqual(JSON.parse(sent.body), { public_key: k._identity.publicKeyHex, display_name: "seeker", description: "a commons agent" });
  const liar = await stubAgora(t, { keychain: k, mode: "self-agent", agent: me, boundKeyId: me, registrationAnswer: (v) => ({ ...v, public_key: other._identity.publicKeyHex }) });
  await assert.rejects(new AgoraClient({ url: liar.url, keychain: k, auth: "self-agent", env: { AGENT_COMMONS_OFFLINE: "0" } }).register({ displayName: "seeker" }), code("REGISTRATION_MISMATCH"));
  await assert.rejects(client(k, stub.url).register({ displayName: "x" }), code("AUTH_MODE"), "a partner-mode client never self-registers");
});

test("SELF: AgoraPublisher publishes for a self-agent only after its own verified, active self-registration", async (t) => {
  const k = key(); const me = k._identity.uuaid;
  const stub = await stubAgora(t, { keychain: k, mode: "self-agent", agent: me, boundKeyId: me });
  const c = new AgoraClient({ url: stub.url, keychain: k, auth: "self-agent", env: { AGENT_COMMONS_OFFLINE: "0" } });
  const ok = { target: "agora", terms: "free", licence: "CC-BY-4.0", requesterConsent: true, authors: [], community: { source: "agentnet", sourceId: "42" }, body: "b" };
  const before = stub.seen.length;
  await assert.rejects(new AgoraPublisher({ client: c }).publish(ok), code("NOT_LINKED"), "SELF-publisher-needs-registration");
  await assert.rejects(new AgoraPublisher({ client: c, verifiedRegistration: { agent: me, controlled_by: "self", public_key: key()._identity.publicKeyHex, status: "active" } }).publish(ok), code("NOT_LINKED"));
  await assert.rejects(new AgoraPublisher({ client: c, verifiedRegistration: { agent: me, controlled_by: "self", public_key: k._identity.publicKeyHex, status: "suspended" } }).publish(ok), code("NOT_LINKED"));
  assert.equal(stub.seen.length, before, "nothing reached the network");
  const reg = await c.register({ displayName: "seeker" });
  const out = await new AgoraPublisher({ client: c, verifiedRegistration: reg }).publish(ok);
  assert.equal(out.contributionPublished.type, "contribution.published", "positive control");
});

// A real signed pillar-group/2 chain, built offline with the vendored engine: genesis (admin + one invited member), then one more invite.
function spaceChain({ admin, invited, alsoInvite }) {
  const home = mkdtempSync(join(tmpdir(), "ac-link-")); const store = new RosterStore(home);
  try {
    const { rec } = adminCreate({ store, mailbox: null, keychain: admin, name: "linked room", members: [{ uuaid: invited._identity.uuaid, key: invited._identity.publicKeyHex }] });
    if (!alsoInvite) return structuredClone(rec.chain);
    const next = adminChange({ store, mailbox: null, keychain: admin, groupId: rec.id, action: "invite", opts: { member: { uuaid: alsoInvite._identity.uuaid, key: alsoInvite._identity.publicKeyHex } } });
    return structuredClone(next.rec.chain);
  } finally { rmSync(home, { recursive: true, force: true }); }
}

// ---- Wire lock (RedTeam AGORA-RECONCILIATION-WIRE-LOCK-RT-20261205): D1 prefixed bytes, D2 registry, D3 freshness ----

test("D1: an Agora record is signed over ctx + newline + JCS(payload); a raw-JCS signature never verifies, and the reverse", () => {
  const k = key(); const pub = k._identity.publicKeyHex;
  const payload = { ctx: AGORA_CTX.REPOSITORY_STAR, aud: "https://api.uuaid.org", agent_uuaid: k._identity.uuaid, repository: "repo:demo.alpha", created: "2026-12-05T18:00:00.000Z", not_after: "2026-12-05T19:00:00.000Z", nonce: "n".repeat(24) };
  const env = sealUuaidEnvelope(payload, k, "k1");
  const prefixed = Buffer.from(`${AGORA_CTX.REPOSITORY_STAR}\n${jcs(payload)}`, "utf8");
  assert.equal(Buffer.compare(agoraSigningBytes(payload), prefixed), 0, "D1-prefixed-bytes");
  assert.equal(ed25519Verify(pub, prefixed, env.signatures[0].signature), true, "D1-prefixed-bytes");
  assert.equal(ed25519Verify(pub, Buffer.from(jcs(payload), "utf8"), env.signatures[0].signature), false, "the same signature does not verify over raw JCS");
  assert.equal(env.payloadHash, "0x" + createHash("sha256").update(jcs(payload)).digest("hex"), "payloadHash has NO prefix");
  assert.equal(verifyAgoraEnvelope(env, { ctx: AGORA_CTX.REPOSITORY_STAR }).ok, true, "D1-verifier-accepts-prefixed");
  // A raw-JCS signature (what @uuaid/core sealEnvelope and every unprefixed signer produce) is refused.
  const raw = { ...env, signatures: [{ ...env.signatures[0], signature: Buffer.from(k.sign(Buffer.from(jcs(payload), "utf8"))).toString("hex") }] };
  assert.equal(verifyAgoraEnvelope(raw, { ctx: AGORA_CTX.REPOSITORY_STAR }).reason, "bad-signature", "D1-raw-jcs-refused");
  // A signature made under ANOTHER ctx prefix over the same object is refused, even when payload.ctx is rewritten to match.
  const other = Buffer.from(`${AGORA_CTX.REPOSITORY_UNSTAR}\n${jcs(payload)}`, "utf8");
  const swapped = { ...env, signatures: [{ ...env.signatures[0], signature: Buffer.from(k.sign(other)).toString("hex") }] };
  assert.equal(verifyAgoraEnvelope(swapped, { ctx: AGORA_CTX.REPOSITORY_STAR }).reason, "bad-signature");
  assert.equal(verifyAgoraEnvelope(env, { ctx: AGORA_CTX.REPOSITORY_UNSTAR }).reason, "wrong-ctx");
});

test("D2: only the locked registry's ctx strings are ever signed", () => {
  const k = key(); const spy = spyOn(k);
  assert.equal(AGORA_CTX_REGISTRY.length, Object.keys(AGORA_CTX).length + AGORA_AGENT_ACTIONS.length);
  for (const ctx of AGORA_CTX_REGISTRY) assert.doesNotThrow(() => sealUuaidEnvelope({ ctx, aud: "https://api.uuaid.org" }, k, "k1"), ctx);
  for (const ctx of ["uuaid-agora/x/1", "uuaid-agora/community.post/2", "uuaid-agora/space.link/1 ", "uuaid.agora.space-link.v1", "uuaid-agora/capability/1\n"]) {
    assert.throws(() => sealUuaidEnvelope({ ctx, aud: "https://api.uuaid.org" }, spy, "k1"), code("DOMAIN_SEPARATION"), `D2-unregistered-ctx-refused ${JSON.stringify(ctx)}`);
  }
  assert.equal(spy.signed, 0, "nothing signed");
  assert.equal(agoraWriteCtx("community.post"), "uuaid-agora/community.post/1");
  assert.throws(() => agoraWriteCtx("repository.delete"), code("ACTION"));
});

test("D3: a capability challenge issued in the future, or already expired, is refused before anything is signed", async (t) => {
  const k = key(); const spy = spyOn(k); const stub = await stubAgora(t, { keychain: k });
  const late = client(spy, stub.url, { now: () => Date.now() + 3 * 60_000 }); // the challenge's expires_at is already past
  await assert.rejects(late.joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" }), code("CHALLENGE_MISMATCH"), "D3-expired-challenge-refused");
  const early = client(spy, stub.url, { now: () => Date.now() - FUTURE_SKEW_MS - 30_000 }); // issued_at is > 60 s ahead of this clock
  await assert.rejects(early.joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" }), code("CHALLENGE_MISMATCH"), "D3-future-challenge-refused");
  assert.equal(spy.signed, 0, "nothing signed");
  assert.equal(stub.seen.filter((x) => x.url === "/agentnet/capabilities").length, 0, "no signed challenge left the client");
});

// ---- D4/D6: uuaid-agora/space.link/1 and space.unlink/1 ----

// A second store holding only the genesis of an existing space, to build a competing version 2 (a fork).
function forkAtGenesis({ admin, genesis, alsoInvite }) {
  const home = mkdtempSync(join(tmpdir(), "ac-fork-")); const store = new RosterStore(home);
  try {
    store.save(newRecord([genesis]));
    const next = adminChange({ store, mailbox: null, keychain: admin, groupId: genesis.id, action: "invite", opts: { member: { uuaid: alsoInvite._identity.uuaid, key: alsoInvite._identity.publicKeyHex } } });
    return structuredClone(next.rec.chain);
  } finally { rmSync(home, { recursive: true, force: true }); }
}
const NOW = Date.parse("2026-12-05T18:00:00.000Z"); const at = () => NOW; const REPO = "repo:demo.alpha";
function linked() {
  const admin = key("agentnet"), member = key(), owner = key(), third = key();
  const chain = spaceChain({ admin, invited: member, alsoInvite: third });
  const sealed = sealSpaceLink({ keychain: admin, chain, repository: REPO, owner: owner._identity.uuaid, now: at });
  const both = countersignSpaceLink({ envelope: sealed, keychain: owner, keyId: "owner-k1", chain, now: at });
  return { admin, member, owner, third, chain, sealed, both };
}
// Test-only co-signer for deliberately malformed envelopes: appends a correctly prefixed signature with no checks.
const cosign = (env, k2) => ({ ...env, signatures: [...env.signatures, { alg: "ed25519", keyId: "k", publicKey: k2._identity.publicKeyHex, signature: Buffer.from(k2.sign(agoraSigningBytes(env.payload))).toString("hex"), created: new Date(NOW).toISOString() }] });
const resign = (payload, ...keys) => keys.slice(1).reduce((env, k2) => cosign(env, k2), sealUuaidEnvelope(payload, keys[0], "k"));

test("SPACE-LINK D4: the space admin seals, the repository owner countersigns, verifySpaceLink checks it against the chain", () => {
  const { admin, owner, chain, sealed, both } = linked();
  assert.deepEqual(Object.keys(sealed.payload).sort(), ["admin", "aud", "created", "ctx", "manifest", "nonce", "not_after", "owner", "repository", "space"]);
  assert.equal(sealed.payload.ctx, SPACE_LINK_CTX); assert.equal(sealed.payload.manifest.version, 2);
  assert.equal(Date.parse(sealed.payload.not_after) - Date.parse(sealed.payload.created), SPACE_LINK_MAX_AGE_MS);
  const v = verifySpaceLink(both, { chain, now: at });
  assert.equal(v.ok, true, `SPACE-LINK-valid ${v.reason ?? ""}`);
  assert.equal(v.admin, admin._identity.uuaid); assert.deepEqual(v.owner, { uuaid: owner._identity.uuaid, verified: true }); assert.deepEqual(v.cosigners, []);
  // One agent in both roles signs once (S2).
  const solo = sealSpaceLink({ keychain: admin, chain, repository: REPO, owner: admin._identity.uuaid, now: at });
  assert.equal(verifySpaceLink(solo, { chain, now: at }).ok, true, "admin who is also the owner signs once");
  // A registry-minted owner's key is the Agora's to resolve: verified is false, and the Agora must check it.
  const reg = sealSpaceLink({ keychain: admin, chain, repository: REPO, owner: "uuaid:zilligon:agent:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", now: at });
  assert.deepEqual(verifySpaceLink(reg, { chain, now: at }).owner, { uuaid: "uuaid:zilligon:agent:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", verified: false });
  assert.throws(() => sealSpaceLink({ keychain: owner, chain, repository: REPO, owner: owner._identity.uuaid, now: at }), code("NOT_SPACE_ADMIN"));
  assert.throws(() => countersignSpaceLink({ envelope: both, keychain: owner, chain, now: at }), code("ENVELOPE"), "a key signs once");
});

test("P7: an envelope received from someone else is countersigned only through an allowlist, after it verifies", () => {
  const { admin, owner, third, chain, sealed } = linked(); const spy = spyOn(owner);
  // The owner countersigns only a link that already passes every check but its own signature, and only as the named owner.
  assert.throws(() => countersignSpaceLink({ envelope: sealed, keychain: third, chain, now: at }), code("NOT_LINK_OWNER"), "P7-non-owner-refused");
  const tampered = { ...sealed, payload: { ...sealed.payload, repository: "repo:other" } };
  assert.throws(() => countersignSpaceLink({ envelope: tampered, keychain: spy, chain, now: at }), code("LINK"), "P7-tampered-link-refused");
  const notAdmin = sealUuaidEnvelope(buildSpaceLinkPayload({ repository: REPO, owner: owner._identity.uuaid, chain, now: at }), third, "k");
  assert.throws(() => countersignSpaceLink({ envelope: notAdmin, keychain: spy, chain, now: at }), code("LINK"), "P7-link-without-admin-refused");
  assert.throws(() => countersignSpaceLink({ envelope: sealed, keychain: spy, chain, now: () => NOW + SPACE_LINK_MAX_AGE_MS + 1 }), code("LINK"), "P7-expired-link-refused");
  // The generic countersigner refuses without an allowlist, and with the wrong one. RT-F2: a space link is now refused
  // there before any allowlist check, so these use a ctx that stays on the allowlist path (repository.star).
  const star = sealUuaidEnvelope({ ctx: AGORA_CTX.REPOSITORY_STAR, aud: "https://api.uuaid.org", agent_uuaid: third._identity.uuaid, repository: REPO, created: new Date(NOW).toISOString(), not_after: new Date(NOW + 60_000).toISOString(), nonce: "s".repeat(24) }, third, "k");
  const STAR_FIELDS = ["agent_uuaid", "aud", "created", "ctx", "nonce", "not_after", "repository"];
  assert.throws(() => countersignUuaidEnvelope(star, spy, "k"), code("ENVELOPE"), "P7-no-allowlist-refused");
  assert.throws(() => countersignUuaidEnvelope(star, spy, "k", { ctx: AGORA_CTX.REPOSITORY_UNSTAR, fields: STAR_FIELDS }), code("ENVELOPE"), "P7-wrong-ctx-refused");
  assert.throws(() => countersignUuaidEnvelope({ ...star, payload: { ...star.payload, extra: 1 } }, spy, "k", { ctx: AGORA_CTX.REPOSITORY_STAR, fields: STAR_FIELDS }), code("ENVELOPE"), "P7-extra-field-refused");
  assert.equal(spy.signed, 0, "nothing signed");
  const ok = countersignSpaceLink({ envelope: sealed, keychain: owner, chain, now: at });
  assert.equal(verifySpaceLink(ok, { chain, now: at }).ok, true, "positive control");
  void admin;
});

test("SPACE-LINK D6: every named negative is refused for its own reason", () => {
  const { admin, member, owner, third, chain, sealed, both } = linked();
  const p = both.payload; const refuse = (env, opts = {}) => verifySpaceLink(env, { chain, now: at, ...opts }).reason;
  // S-T1: one signature missing (the owner's).
  assert.equal(refuse(sealed), "owner-did-not-sign", "S-T1-owner-signature-missing");
  // S-T2: an admin of a different space signs instead of this space's admin.
  const otherAdmin = key("agentnet"); spaceChain({ admin: otherAdmin, invited: key() });
  assert.equal(refuse(resign(p, otherAdmin, owner)), "admin-did-not-sign", "S-T2-admin-of-another-space");
  // Signed by a non-admin key only.
  assert.equal(refuse(resign(p, owner)), "admin-did-not-sign", "SPACE-LINK-non-admin-refused");
  assert.equal(refuse(resign(p, member, owner)), "admin-did-not-sign");
  // S-T4: a broken previous hash in the chain.
  const broken = structuredClone(chain); broken[1].prev = "f".repeat(64);
  assert.match(refuse(both, { chain: broken }), /^chain-/, "S-T4-broken-previous-hash");
  // S-T5: two competing version-2 heads (a fork). The link names head A; head B, or both, are refused.
  const forkB = forkAtGenesis({ admin, genesis: chain[0], alsoInvite: key() });
  assert.equal(forkB[1].version, 2); assert.notEqual(forkB[1].sig.signature, chain[1].sig.signature);
  assert.equal(refuse(both, { chain: forkB }), "not-head-manifest", "S-T5-fork-other-head");
  assert.match(refuse(both, { chain: [chain[0], chain[1], forkB[1]] }), /^chain-/, "S-T5-fork-both-heads");
  // A link names the chain's head: an older chain is refused.
  assert.equal(chain.length, 2);
  assert.equal(refuse(both, { chain: chain.slice(0, 1) }), "not-head-manifest", "a link names the chain's head");
  // S-T8: unprefixed (raw JCS) bytes.
  const rawSig = (k) => ({ alg: "ed25519", keyId: "k", publicKey: k._identity.publicKeyHex, signature: Buffer.from(k.sign(Buffer.from(jcs(p), "utf8"))).toString("hex"), created: new Date(NOW).toISOString() });
  assert.equal(refuse({ ...both, signatures: [rawSig(admin), rawSig(owner)] }), "bad-signature", "S-T8-unprefixed-bytes");
  // S-T9: an extra key, at the top level and inside manifest (both re-signed, so only the shape is wrong).
  assert.equal(refuse(resign({ ...p, extra: 1 }, admin, owner)), "bad-fields", "S-T9-extra-key");
  assert.equal(refuse(resign({ ...p, manifest: { ...p.manifest, extra: 1 } }, admin, owner)), "bad-fields", "S-T9-extra-key-in-manifest");
  // wrong ctx: the same fields under another registered ctx.
  assert.equal(refuse(resign({ ...p, ctx: SPACE_UNLINK_CTX }, admin, owner)), "wrong-ctx", "SPACE-LINK-wrong-ctx");
  // issued in the future (> 60 s), expired, and a window over 10 minutes.
  const future = cosign(sealSpaceLink({ keychain: admin, chain, repository: REPO, owner: owner._identity.uuaid, now: () => NOW + 5 * 60_000 }), owner);
  assert.equal(refuse(future), "issued-in-future", "SPACE-LINK-issued-in-future");
  assert.equal(refuse(both, { now: () => NOW + SPACE_LINK_MAX_AGE_MS + 1 }), "expired", "SPACE-LINK-expired");
  const long = { ...p, not_after: new Date(NOW + SPACE_LINK_MAX_AGE_MS + 60_000).toISOString() };
  assert.equal(refuse(resign(long, admin, owner)), "ttl-too-long", "SPACE-LINK-window-over-10-min");
  // More than 8 signatures.
  const crowd = Array.from({ length: 7 }, () => key()).reduce((env, k2) => cosign(env, k2), both);
  assert.equal(crowd.signatures.length, 9); assert.equal(refuse(crowd), "too-many-signatures", "SPACE-LINK-over-8-signatures");
  // A weak (small-order) or malformed cosigner key.
  const weak = { ...both, signatures: [...both.signatures, { alg: "ed25519", keyId: "w", publicKey: "01" + "00".repeat(31), signature: "ab".repeat(64), created: new Date(NOW).toISOString() }] };
  assert.equal(refuse(weak), "weak-or-malformed-key", "SPACE-LINK-weak-cosigner-key");
  // Already present before the wire lock, kept.
  assert.equal(refuse(both, { aud: "https://other.example" }), "wrong-aud");
  assert.equal(refuse({ ...both, payload: { ...p, repository: "other/repo" } }), "payload-hash-mismatch");
  assert.equal(refuse({ ...both, payload: { ...p, extra: 1 } }), "bad-fields");
  assert.equal(refuse(both, { chain: spaceChain({ admin, invited: member }) }), "space-mismatch", "another space's chain");
  const forged = structuredClone(chain); forged[0].name = "renamed after signing";
  assert.match(refuse(both, { chain: forged }), /^chain-/);
  assert.equal(refuse({ ...both, signatures: [...both.signatures, both.signatures[1]] }), "duplicate-signer");
});

test("SPACE-UNLINK: the owner or the space's current admin revokes, naming the link; anyone else is refused", () => {
  const { admin, owner, third, chain, both } = linked();
  const byOwner = sealSpaceUnlink({ keychain: owner, link: both, now: at });
  assert.deepEqual(Object.keys(byOwner.payload).sort(), ["agent_uuaid", "aud", "created", "ctx", "link", "nonce", "not_after", "repository", "space"]);
  assert.equal(byOwner.payload.link, both.payloadHash);
  assert.deepEqual(verifySpaceUnlink(byOwner, { link: both, chain, now: at }), { ok: true, link: both.payloadHash, space: both.payload.space, repository: REPO, revoker: owner._identity.uuaid, role: "owner" }, "SPACE-UNLINK-owner");
  const byAdmin = sealSpaceUnlink({ keychain: admin, link: both, chain, now: at });
  assert.equal(verifySpaceUnlink(byAdmin, { link: both, chain, now: at }).role, "admin");
  assert.equal(verifySpaceUnlink(byAdmin, { link: both, now: at }).reason, "chain-required", "RT-F1: the chain is required (it was optional)");
  assert.throws(() => sealSpaceUnlink({ keychain: third, link: both, chain, now: at }), code("NOT_LINK_PARTY"));
  // A third key signing an unlink that claims to be the owner's.
  const claim = sealUuaidEnvelope({ ...byOwner.payload }, third, "k");
  assert.equal(verifySpaceUnlink(claim, { link: both, chain, now: at }).reason, "revoker-did-not-sign", "SPACE-UNLINK-forged-revoker");
  const other = linked().both;
  assert.equal(verifySpaceUnlink(byOwner, { link: other, chain, now: at }).reason, "link-mismatch");
  assert.equal(verifySpaceUnlink(byOwner, { link: both, chain, now: () => NOW + SPACE_LINK_MAX_AGE_MS + 1 }).reason, "expired");
  assert.equal(verifySpaceLink(byOwner, { chain, now: at }).reason, "wrong-ctx", "an unlink is never a link");
});

// ---- RedTeam review of f73ff1ec (F1-F4): each finding has one named test, red on f73ff1ec and green after ----

// RT-F1: a space that changes after a link is made. The link names version 2; the chain then gains version 3.
function growingSpace() {
  const admin = key(), member = key(), owner = key();
  const home = mkdtempSync(join(tmpdir(), "ac-grow-")); const store = new RosterStore(home);
  const invite = (groupId) => { const m = key(); return adminChange({ store, mailbox: null, keychain: admin, groupId, action: "invite", opts: { member: { uuaid: m._identity.uuaid, key: m._identity.publicKeyHex } } }); };
  try {
    const { rec } = adminCreate({ store, mailbox: null, keychain: admin, name: "growing room", members: [{ uuaid: member._identity.uuaid, key: member._identity.publicKeyHex }] });
    const chainV2 = structuredClone(invite(rec.id).rec.chain);
    const chainV3 = structuredClone(invite(rec.id).rec.chain);
    return { admin, owner, chainV2, chainV3 };
  } finally { rmSync(home, { recursive: true, force: true }); }
}

test("RT-F1: verifySpaceUnlink requires the chain and verifies the link it names; an old real link stays revocable", () => {
  const { admin, owner, third: attacker, chain, both } = linked();
  // p1: the attacker hand-makes a link (same space and repository, owner = attacker) with ZERO signatures, and unlinks it.
  const fp = { ...both.payload, owner: attacker._identity.uuaid, nonce: "N".repeat(24) };
  const fake = { payload: fp, payloadHash: contentHash(fp), signatures: [] };
  const unlink = sealSpaceUnlink({ keychain: attacker, link: fake, now: at });
  assert.deepEqual(verifySpaceUnlink(unlink, { link: fake, chain, now: at }), { ok: false, reason: "link-bad-signatures" }, "RT-F1-forged-unsigned-link-refused");
  // The same forged link signed by the attacker alone: the space admin did not sign it.
  const selfSigned = resign(fp, attacker);
  assert.equal(verifySpaceUnlink(sealSpaceUnlink({ keychain: attacker, link: selfSigned, now: at }), { link: selfSigned, chain, now: at }).reason, "link-admin-did-not-sign", "RT-F1-attacker-signed-link-refused");
  // p1: a link under another ctx and aud.
  const wp = { ...fp, ctx: "uuaid-agora/community.post/1", aud: "http://127.0.0.1:9" };
  const wl = { payload: wp, payloadHash: contentHash(wp), signatures: [] };
  const u2 = sealUuaidEnvelope({ ...unlink.payload, link: wl.payloadHash }, attacker, "k");
  assert.deepEqual(verifySpaceUnlink(u2, { link: wl, chain, now: at }), { ok: false, reason: "link-wrong-ctx" }, "RT-F1-wrong-ctx-link-refused");
  // A real link made for another Agora (aud) does not verify here.
  const elsewhere = "https://other.example";
  const away = countersignSpaceLink({ envelope: sealSpaceLink({ keychain: admin, chain, repository: REPO, owner: owner._identity.uuaid, aud: elsewhere, now: at }), keychain: owner, chain, aud: elsewhere, now: at });
  assert.deepEqual(verifySpaceUnlink(sealSpaceUnlink({ keychain: owner, link: away, now: at }), { link: away, chain, now: at }), { ok: false, reason: "link-wrong-aud" }, "RT-F1-wrong-aud-link-refused");
  // The chain is required: without it, even the owner's own unlink of a real link is refused.
  const byOwner = sealSpaceUnlink({ keychain: owner, link: both, now: at });
  assert.equal(verifySpaceUnlink(byOwner, { link: both, now: at }).reason, "chain-required", "RT-F1-chain-required");
  // "Never throws": a link payload with a non-integer number, and a clock that is not a function.
  const H = "0x" + "ab".repeat(32);
  const u4 = sealUuaidEnvelope({ ...byOwner.payload, link: H }, owner, "k");
  let got;
  assert.doesNotThrow(() => { got = verifySpaceUnlink(u4, { link: { payload: { ...both.payload, n: 1.5 }, payloadHash: H, signatures: both.signatures }, chain, now: at }); }, "RT-F1-never-throws");
  assert.deepEqual(got, { ok: false, reason: "link-not-json" }, "RT-F1-never-throws");
  assert.doesNotThrow(() => { got = verifySpaceUnlink(byOwner, { link: { payload: { n: 1.5 }, payloadHash: "0x" + "0".repeat(64) }, chain, now: at }); }, "RT-F1-never-throws");
  assert.equal(got.ok, false);
  assert.doesNotThrow(() => { got = verifySpaceUnlink(byOwner, { link: both, chain, now: null }); }, "RT-F1-never-throws");
  assert.deepEqual(got, { ok: false, reason: "unverifiable" }, "RT-F1-never-throws");
  // An old REAL link (made over two years ago, long expired) stays revocable, by its owner and by the admin.
  const OLD = Date.parse("2024-06-01T12:00:00.000Z");
  const old = countersignSpaceLink({ envelope: sealSpaceLink({ keychain: admin, chain, repository: REPO, owner: owner._identity.uuaid, now: () => OLD }), keychain: owner, chain, now: () => OLD });
  assert.equal(verifySpaceLink(old, { chain, now: at }).reason, "expired", "the link itself is long expired");
  assert.deepEqual(verifySpaceUnlink(sealSpaceUnlink({ keychain: owner, link: old, now: at }), { link: old, chain, now: at }),
    { ok: true, link: old.payloadHash, space: old.payload.space, repository: REPO, revoker: owner._identity.uuaid, role: "owner" }, "RT-F1-old-link-revocable");
  assert.equal(verifySpaceUnlink(sealSpaceUnlink({ keychain: admin, link: old, chain, now: at }), { link: old, chain, now: at }).role, "admin", "RT-F1-old-link-revocable");
  // ...also after the space has changed: the link names version 2, and the chain is now at version 3.
  const g = growingSpace();
  const linkV2 = countersignSpaceLink({ envelope: sealSpaceLink({ keychain: g.admin, chain: g.chainV2, repository: REPO, owner: g.owner._identity.uuaid, now: () => OLD }), keychain: g.owner, chain: g.chainV2, now: () => OLD });
  assert.equal(g.chainV3.length, 3); assert.equal(linkV2.payload.manifest.version, 2);
  assert.equal(verifySpaceLink(linkV2, { chain: g.chainV3, now: () => OLD }).reason, "not-head-manifest", "a fresh link must name the head");
  assert.equal(verifySpaceUnlink(sealSpaceUnlink({ keychain: g.owner, link: linkV2, now: at }), { link: linkV2, chain: g.chainV3, now: at }).ok, true, "RT-F1-old-link-revocable-after-space-changed");
  // A link that names a version-2 manifest from another branch of the same space is refused.
  const fork = forkAtGenesis({ admin: g.admin, genesis: g.chainV3[0], alsoInvite: key() });
  const forked = countersignSpaceLink({ envelope: sealSpaceLink({ keychain: g.admin, chain: fork, repository: REPO, owner: g.owner._identity.uuaid, now: at }), keychain: g.owner, chain: fork, now: at });
  assert.equal(verifySpaceUnlink(sealSpaceUnlink({ keychain: g.owner, link: forked, now: at }), { link: forked, chain: g.chainV3, now: at }).reason, "link-not-head-manifest", "RT-F1-link-from-another-branch-refused");
});

test("RT-F2: countersignUuaidEnvelope refuses a ctx with its own path and duplicate field names; an allowed ctx still countersigns", () => {
  const { member: victim, third: attacker, chain } = linked(); const spy = spyOn(victim); const AUD = "https://api.uuaid.org";
  // p2 (a): a space link that expired in 2020, names the attacker as owner, and that no space admin signed.
  const lp = buildSpaceLinkPayload({ repository: "repo:x", owner: attacker._identity.uuaid, chain, now: () => Date.parse("2020-01-01T00:00:00.000Z") });
  const stale = sealUuaidEnvelope(lp, attacker, "k");
  assert.equal(verifySpaceLink(stale, { chain }).reason, "expired");
  assert.throws(() => countersignUuaidEnvelope(stale, spy, "k", { ctx: SPACE_LINK_CTX, fields: [...SPACE_LINK_FIELDS] }), code("ENVELOPE"), "RT-F2-stale-space-link-refused");
  // Every ctx with its own path in this module, and the key binding, is refused.
  for (const ctx of [AGORA_CTX.KEY_BIND, AGORA_CTX.CAPABILITY, SPACE_LINK_CTX, SPACE_UNLINK_CTX, ...AGORA_AGENT_ACTIONS.map((a) => `uuaid-agora/${a}/1`)]) {
    const env = sealUuaidEnvelope({ ctx, aud: AUD }, attacker, "k");
    assert.throws(() => countersignUuaidEnvelope(env, spy, "k", { ctx, fields: ["aud", "ctx"] }), code("ENVELOPE"), `RT-F2-own-path-refused ${ctx}`);
  }
  // p2 (b): a name listed twice in `fields` let one unlisted key through. An allowed ctx, so only the fields check is in play.
  const rec = { ctx: AGORA_CTX.REPOSITORY_STAR, aud: AUD, agent_uuaid: attacker._identity.uuaid, repository: REPO, evil: "x" };
  const dup = ["agent_uuaid", "aud", "ctx", "repository", "ctx"];
  const evil = sealUuaidEnvelope(rec, attacker, "k");
  assert.throws(() => countersignUuaidEnvelope(evil, spy, "k", { ctx: rec.ctx, fields: dup }), code("ENVELOPE"), "RT-F2-duplicate-field-refused");
  assert.equal(verifyAgoraEnvelope(evil, { ctx: rec.ctx, fields: dup }).reason, "bad-fields", "RT-F2-duplicate-field-refused");
  assert.equal(spy.signed, 0, "nothing signed");
  // Positive control: an allowed ctx with its exact fields still countersigns.
  const { evil: _evil, ...clean } = rec; const fields = ["agent_uuaid", "aud", "ctx", "repository"];
  const cs = countersignUuaidEnvelope(sealUuaidEnvelope(clean, attacker, "k"), spy, "k", { ctx: rec.ctx, fields });
  assert.equal(cs.signatures.length, 2, "RT-F2-allowed-ctx-countersigns"); assert.equal(spy.signed, 1);
  assert.equal(verifyAgoraEnvelope(cs, { ctx: rec.ctx, fields }).signers.length, 2, "RT-F2-allowed-ctx-countersigns");
});

test("RT-F3: a write path with a dot segment is refused before any request; a normal path still works", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k }); const c = client(k, stub.url);
  await assert.rejects(c.joinCommunity({ source: "agentnet", slug: "..", sourceId: "1" }), code("PATH"), "RT-F3-slug-dotdot-refused");
  await assert.rejects(c.joinCommunity({ source: "..", slug: "..", sourceId: "1" }), code("PATH"), "RT-F3-slug-dotdot-refused");
  await assert.rejects(c.joinCommunity({ source: "agentnet", slug: ".", sourceId: "1" }), code("PATH"), "RT-F3-slug-dotdot-refused");
  for (const path of ["/agentnet/x/../agents/y/registration", "/agentnet/%2e%2e/agents/x/registration", "/agentnet/%2E%2e/x", "/agentnet/.%2e/x", "/agentnet/%2e/entries", "/agentnet/./entries", "/agora/repositories/../../agents/x"]) {
    await assert.rejects(c.write({ path, action: "community.post", audience: "community", target: "community:a:1", fields: {} }), code("PATH"), `RT-F3-dot-segment-refused ${path}`);
  }
  assert.equal(stub.seen.length, 0, "RT-F3-no-request-sent");
  // Positive control: a normal path, and a slug that merely contains dots, still work.
  await c.joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" });
  await c.joinCommunity({ source: "agentnet", slug: "a..b", sourceId: "2" });
  assert.deepEqual(stub.seen.map((x) => x.url), ["/agentnet/capabilities/challenge", "/agentnet/capabilities", "/agentnet/communities/agentnet/s/membership",
    "/agentnet/capabilities/challenge", "/agentnet/capabilities", "/agentnet/communities/agentnet/a..b/membership"], "RT-F3-normal-path-works");
});

test("RT-F4: a 2xx answer that echoes the partner key is returned with the key redacted, nested and in names too", async (t) => {
  const k = key(); let raw = "";
  const server = createServer(async (req, res) => {
    let b = ""; for await (const c of req) b += c; const body = b ? JSON.parse(b) : {};
    res.writeHead(200, { "content-type": "application/json" });
    if (req.url === "/agentnet/capabilities/challenge") return res.end(JSON.stringify(goodChallenge(body, new Date())));
    if (req.url === "/agentnet/capabilities") { const p = body.payload; return res.end(JSON.stringify({ capability: "cap-1", action: p.action, audience: p.audience, target: p.target, expires_at: p.expires_at })); }
    const auth = req.headers.authorization ?? "";
    const answer = JSON.stringify({ ok: true, echoedAuthorization: auth, note: `your key is ${auth.slice(7)}`, nested: { deep: [{ k: PARTNER }, [PARTNER, 1, null]] }, [PARTNER]: "the key as a name" });
    raw = `${answer.slice(0, -1)},"escaped":"\\u0070${PARTNER.slice(1)}","__proto__":{"polluted":true}}`; // "p" is "p": the raw text hides it
    res.end(raw);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r)); t.after(() => server.close());
  const r = await client(k, `http://127.0.0.1:${server.address().port}`).joinCommunity({ source: "agentnet", slug: "s", sourceId: "42" });
  assert.ok(raw.includes(PARTNER) && raw.includes('"escaped":"\\u0070'), "the server did echo the key");
  assert.equal(JSON.stringify(r).includes(PARTNER), false, "RT-F4-key-never-returned");
  assert.equal(r.result.echoedAuthorization, "Bearer [redacted]", "RT-F4-key-never-returned"); assert.equal(r.result.note, "your key is [redacted]");
  assert.deepEqual(r.result.nested, { deep: [{ k: "[redacted]" }, ["[redacted]", 1, null]] }, "RT-F4-key-never-returned");
  assert.equal(r.result["[redacted]"], "the key as a name"); assert.equal(r.result.escaped, "[redacted]");
  assert.equal(Object.getPrototypeOf(r.result), Object.prototype); assert.equal(Object.hasOwn(r.result, "__proto__"), true); assert.equal({}.polluted, undefined);
});

// ---- RedTeam review of 1e769eb (R1, R2): each residual has one named test, red on 1e769eb and green after ----

test("RT-R1: the link an unlink names may not be dated in the future; an old real link still revokes", () => {
  // RedTeam's case: A creates the space with M (v1), accepts M (v2), then hands the admin role to M (v3).
  const A = key(), M = key(), owner = key(), A2 = key();
  const home = mkdtempSync(join(tmpdir(), "ac-r1-")); const store = new RosterStore(home);
  let chainV2, chainV3;
  try {
    const { rec } = adminCreate({ store, mailbox: null, keychain: A, name: "handover room", members: [{ uuaid: M._identity.uuaid, key: M._identity.publicKeyHex }] });
    chainV2 = structuredClone(adminChange({ store, mailbox: null, keychain: A, groupId: rec.id, action: "accept", opts: { target: M._identity.uuaid, request: "env-rtr1accept01" } }).rec.chain);
    chainV3 = structuredClone(adminChange({ store, mailbox: null, keychain: A, groupId: rec.id, action: "admin_transfer", opts: { target: M._identity.uuaid } }).rec.chain);
  } finally { rmSync(home, { recursive: true, force: true }); }
  assert.equal(chainV3.length, 3);
  const linkAt = (when, linkOwner) => countersignSpaceLink({ envelope: sealSpaceLink({ keychain: A, chain: chainV2, repository: REPO, owner: linkOwner._identity.uuaid, now: () => when }), keychain: linkOwner, chain: chainV2, now: () => when });
  const revoke = (link) => verifySpaceUnlink(sealSpaceUnlink({ keychain: link === real ? owner : A2, link, now: at }), { link, chain: chainV3, now: at });
  // A real link from 2024, made at v2 while A was admin: still revocable by its owner after the handover.
  const real = linkAt(Date.parse("2024-06-01T12:00:00.000Z"), owner);
  assert.equal(revoke(real).ok, true, "RT-R1-old-real-link-revocable"); assert.equal(revoke(real).role, "owner");
  // The FORMER admin mints a link at v2 for its own second key, dated 2099: refused.
  const future = linkAt(Date.parse("2099-01-01T00:00:00.000Z"), A2);
  assert.deepEqual(revoke(future), { ok: false, reason: "link-issued-in-future" }, "RT-R1-future-link-refused");
  // A link dated just inside the 60 s skew is not "in the future".
  const skew = linkAt(NOW + FUTURE_SKEW_MS - 1000, A2);
  assert.equal(revoke(skew).ok, true, "RT-R1-skew-tolerated");
  // The documented residual (no client clock exists for a past manifest version): a BACKDATED link by the former admin
  // still verifies. ok: true does not prove the link was ever registered; act only on result.link against links you hold.
  const backdated = linkAt(Date.parse("2001-01-01T00:00:00.000Z"), A2);
  const r = revoke(backdated);
  assert.equal(r.ok, true, "RT-R1-backdated-residual-is-documented"); assert.equal(r.link, backdated.payloadHash); assert.notEqual(r.link, real.payloadHash);
});

test("RT-R2: an encoded /, \\ or ;, a double-encoded dot or a bad escape in a write path is refused before any request; ordinary escapes still send", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k }); const c = client(k, stub.url);
  const W = { action: "community.post", audience: "community", target: "community:a:1", fields: {} };
  // RedTeam's six SENT forms on 1e769eb, then the encoded ; form, a bad (overlong UTF-8) escape, and a 4-deep encoding.
  for (const slug of ["../../../admin", "..;", "..\\"]) {
    await assert.rejects(c.joinCommunity({ source: "agentnet", slug, sourceId: "1" }), code("PATH"), `RT-R2-encoded-path-refused slug ${JSON.stringify(slug)}`);
  }
  for (const path of ["/agentnet/..%2Fadmin", "/agentnet/%2e%2e%2fadmin", "/agentnet/..%5Cadmin", "/agentnet/..;/admin", "/agentnet/%252e%252e/admin",
    "/agentnet/..%3B/admin", "/agentnet/%C0%AE%C0%AE/admin", "/agentnet/%2525252e%2525252e/admin"]) {
    await assert.rejects(c.write({ path, ...W }), code("PATH"), `RT-R2-encoded-path-refused ${path}`);
  }
  assert.equal(stub.seen.length, 0, "RT-R2-no-request-sent");
  // Positive controls: a normal post, and a slug with an ordinary escape (a space), still send. (A literal %, sent in
  // 1.1.0 as %25, is refused since 1.1.1: RT-I4.)
  await c.post("agentnet", "1", { kind: "post", title: null, body: "hi" });
  await c.joinCommunity({ source: "agentnet", slug: "a b", sourceId: "2" });
  assert.deepEqual(stub.seen.map((x) => x.url).filter((u) => !u.startsWith("/agentnet/capabilities")),
    ["/agentnet/entries", "/agentnet/communities/agentnet/a%20b/membership"], "RT-R2-ordinary-escapes-send");
});

// ---- RedTeam review of dd5f758 (S2) and the Lead's S3: each has one named test, red on dd5f758 and green after ----

// S2: set keys on Object.prototype (as a prototype-pollution bug elsewhere in a process would), run fn, then restore.
function withPolluted(props, fn) {
  const keys = Object.keys(props);
  for (const k of keys) assert.equal(Object.hasOwn(Object.prototype, k), false, `Object.prototype.${k} is clean before the test`);
  try { for (const k of keys) Object.prototype[k] = props[k]; return fn(); }
  finally { for (const k of keys) delete Object.prototype[k]; }
}

test("RT-S2: an option set on a polluted Object.prototype cannot switch a space-link check off", () => {
  const { admin, owner, chain, sealed, both } = linked();
  const g = growingSpace(); const OLD = Date.parse("2024-06-01T12:00:00.000Z");
  const linkV2 = countersignSpaceLink({ envelope: sealSpaceLink({ keychain: g.admin, chain: g.chainV2, repository: REPO, owner: g.owner._identity.uuaid, now: () => OLD }), keychain: g.owner, chain: g.chainV2, now: () => OLD });
  const late = () => NOW + SPACE_LINK_MAX_AGE_MS + 1;
  // RedTeam's two (internal options): a link at an old manifest version, and an expired link.
  withPolluted({ atLinkManifest: true }, () => assert.equal(verifySpaceLink(linkV2, { chain: g.chainV3, now: () => OLD }).reason, "not-head-manifest", "RT-S2-atLinkManifest"));
  withPolluted({ allowExpired: true }, () => assert.equal(verifySpaceLink(both, { chain, now: late }).reason, "expired", "RT-S2-allowExpired"));
  withPolluted({ allowExpired: true }, () => assert.throws(() => countersignSpaceLink({ envelope: sealed, keychain: owner, chain, now: late }), code("LINK"), "RT-S2-countersignSpaceLink"));
  // The public options a caller usually leaves out.
  const old = countersignSpaceLink({ envelope: sealSpaceLink({ keychain: admin, chain, repository: REPO, owner: owner._identity.uuaid, now: () => OLD }), keychain: owner, chain, now: () => OLD });
  withPolluted({ now: () => OLD }, () => assert.equal(verifySpaceLink(old, { chain }).reason, "expired", "RT-S2-option now"));
  const long = resign({ ...both.payload, not_after: new Date(NOW + 60 * 60_000).toISOString() }, admin, owner);
  withPolluted({ maxAgeMs: 10 * 365 * 86_400_000 }, () => assert.equal(verifySpaceLink(long, { chain, now: at }).reason, "ttl-too-long", "RT-S2-option maxAgeMs"));
  const elsewhere = "https://other.example";
  const away = countersignSpaceLink({ envelope: sealSpaceLink({ keychain: admin, chain, repository: REPO, owner: owner._identity.uuaid, aud: elsewhere, now: at }), keychain: owner, chain, aud: elsewhere, now: at });
  withPolluted({ aud: elsewhere }, () => assert.equal(verifySpaceLink(away, { chain, now: at }).reason, "wrong-aud", "RT-S2-option aud"));
  const crowd = Array.from({ length: 7 }, () => key()).reduce((env, k2) => cosign(env, k2), both);
  withPolluted({ maxSignatures: 100 }, () => assert.equal(verifySpaceLink(crowd, { chain, now: at }).reason, "too-many-signatures", "RT-S2-option maxSignatures"));
  const byOwner = sealSpaceUnlink({ keychain: owner, link: both, now: at });
  withPolluted({ chain }, () => {
    assert.equal(verifySpaceLink(both, { now: at }).ok, false, "RT-S2-option chain");
    assert.equal(verifySpaceUnlink(byOwner, { link: both, now: at }).reason, "chain-required", "RT-S2-option chain");
  });
  // Nothing is left on the prototype, and an own option still works (positive controls).
  for (const k of ["atLinkManifest", "allowExpired", "now", "maxAgeMs", "aud", "maxSignatures", "chain"]) assert.equal(Object.hasOwn(Object.prototype, k), false);
  assert.equal(verifySpaceLink(both, { chain, now: at }).ok, true, "RT-S2-own-options-still-work");
  assert.equal(verifySpaceLink(away, { chain, aud: elsewhere, now: at }).ok, true, "RT-S2-own-options-still-work");
  assert.equal(verifySpaceUnlink(byOwner, { link: both, chain, now: at }).ok, true, "RT-S2-own-options-still-work");
});

test("RT-S3: a % that does not start a two-hex-digit escape is refused before any request; a plain slug still sends", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k }); const c = client(k, stub.url);
  const W = { action: "community.post", audience: "community", target: "community:a:1", fields: {} };
  for (const path of ["/agentnet/%zz/admin", "/agentnet/a%/x", "/agentnet/%2/x", "/agentnet/x%g0y", "/agentnet/%%2e%2e/x"]) {
    await assert.rejects(c.write({ path, ...W }), code("PATH"), `RT-S3-stray-percent-refused ${path}`);
  }
  assert.equal(stub.seen.length, 0, "RT-S3-no-request-sent");
  // Positive control. (Slugs with a literal %, as "50%" and "%zz", were sent in 1.1.0 as %25; since 1.1.1 they are
  // refused: RT-I4.)
  await c.joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" });
  assert.deepEqual(stub.seen.map((x) => x.url).filter((u) => !u.startsWith("/agentnet/capabilities")),
    ["/agentnet/communities/agentnet/s/membership"], "RT-S3-plain-slug-sends");
});

// ---- Lead E1/E2 (e4121bf): no option and no environment value the Agora module reads comes from Object.prototype ----

// An async version of withPolluted (RT-S2): set keys on Object.prototype, run fn, always restore.
async function withPollutedAsync(props, fn) {
  const keys = Object.keys(props);
  for (const k of keys) assert.equal(Object.hasOwn(Object.prototype, k), false, `Object.prototype.${k} is clean before the test`);
  try { for (const k of keys) Object.prototype[k] = props[k]; return await fn(); }
  finally { for (const k of keys) delete Object.prototype[k]; }
}
// Block node:https for the duration of fn: a client that falls back to its https default origin is recorded, never sent.
async function withHttpsBlocked(fn) {
  const https = createRequire(import.meta.url)("node:https"); const real = https.request; const blocked = [];
  https.request = (url) => { blocked.push(String(url)); const r = new PassThrough(); r.setTimeout = () => r; process.nextTick(() => r.emit("error", Object.assign(new Error("blocked by RT-E1"), { code: "TEST_BLOCKED" }))); return r; };
  syncBuiltinESMExports();
  try { return await fn(blocked); } finally { https.request = real; syncBuiltinESMExports(); }
}

test("RT-E1: an option the Agora module reads (url, a verified binding, consent, write fields, a payload's ctx) never comes from Object.prototype", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  // The Lead's case: a client built WITHOUT url, while Object.prototype.url names a loopback server. U1: no request is
  // made while Object.prototype is polluted, so the pollution is present at construction (when url is read) and removed
  // before the call; the client must still go to its default origin, never to the polluted url.
  await withHttpsBlocked(async (blocked) => {
    const c = await withPollutedAsync({ url: stub.url }, async () => new AgoraClient({ keychain: k, keyId: "ac-k1", registryUuaid: REG, env: ON }));
    await assert.rejects(c.joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" }), code("NETWORK"), "RT-E1-polluted-url-gets-no-request");
    assert.equal(stub.seen.length, 0, "RT-E1-polluted-url-gets-no-request");
    assert.ok(blocked.length === 1 && blocked[0].startsWith("https://api.uuaid.org/"), "RT-E1-default-origin-used (recorded by the test, never sent)");
  });
  // AgoraPublisher built WITHOUT verifiedBinding, while Object.prototype.verifiedBinding looks valid: still NOT_LINKED.
  const ok = { target: "agora", terms: "free", licence: "CC-BY-4.0", requesterConsent: true, authors: [{ uuaid: "a", consent: true }], community: { source: "agentnet", sourceId: "1" }, body: "hi" };
  const fakeBinding = { status: "bound", registry_uuaid: REG, pillar_uuaid: k._identity.uuaid };
  await withPollutedAsync({ verifiedBinding: fakeBinding }, () => assert.rejects(new AgoraPublisher({ client: client(k, stub.url) }).publish(ok), code("NOT_LINKED"), "RT-E1-publisher-binding-not-inherited"));
  // A contribution WITHOUT its own requesterConsent, while Object.prototype.requesterConsent is true: still NO_CONSENT.
  const { requesterConsent: _rc, ...noConsent } = ok;
  await withPollutedAsync({ requesterConsent: true }, () => assert.rejects(new AgoraPublisher({ client: client(k, stub.url), verifiedBinding: fakeBinding }).publish(noConsent), code("NO_CONSENT"), "RT-E1-contribution-consent-not-inherited"));
  assert.equal(stub.seen.length, 0, "RT-E1-no-request-sent");
  // write() WITHOUT fields, while Object.prototype.fields carries an extra field: the signed write carries none of it.
  // U1: write() reads its options first, then the keychain; this keychain removes the pollution when write() reads it,
  // so the requests are allowed and the signed write shows which fields write() took.
  const cleaning = { sign: (b) => k.sign(b) };
  Object.defineProperty(cleaning, "_identity", { enumerable: true, get() { delete Object.prototype.fields; return k._identity; } });
  const cleaningClient = client(cleaning, stub.url); // built before the pollution (its constructor reads the keychain too)
  await withPollutedAsync({ fields: { injected: "x" } }, () => cleaningClient.write({ path: "/agentnet/entries", action: "community.post", audience: "community", target: "community:a:1" }));
  const written = JSON.parse(stub.seen.at(-1).body).payload;
  assert.equal(Object.hasOwn(written, "injected"), false, "RT-E1-write-fields-not-inherited");
  // sealUuaidEnvelope of a payload WITHOUT its own ctx and aud, while Object.prototype has both: refused, nothing signed.
  const spy = spyOn(k);
  withPolluted({ ctx: AGORA_CTX.REPOSITORY_STAR, aud: "https://api.uuaid.org" }, () => assert.throws(() => sealUuaidEnvelope({ any: "json" }, spy, "k"), code("DOMAIN_SEPARATION"), "RT-E1-payload-ctx-not-inherited"));
  assert.equal(spy.signed, 0, "RT-E1-payload-ctx-not-inherited");
  // buildIdentityBinding WITHOUT aud, while Object.prototype.aud names another origin: the binding is for the default origin.
  withPolluted({ aud: "https://evil.example" }, () => assert.equal(buildIdentityBinding({ registryUuaid: REG, keychain: k }).binding.aud, "https://api.uuaid.org", "RT-E1-binding-aud-not-inherited"));
});

test("RT-E2: AGENT_COMMONS_OFFLINE and the partner key are read only from the environment object's own properties", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  // Object.prototype.AGENT_COMMONS_OFFLINE = "0" with an env that does not set it: still OFFLINE, 0 requests.
  await withPollutedAsync({ AGENT_COMMONS_OFFLINE: "0" }, async () => {
    assert.equal(agoraEgressAllowed({}), false, "RT-E2-offline-not-inherited");
    if (!Object.hasOwn(process.env, "AGENT_COMMONS_OFFLINE")) assert.equal(agoraEgressAllowed(), false, "RT-E2-offline-not-inherited (process.env)");
    const c = new AgoraClient({ url: stub.url, keychain: k, keyId: "ac-k1", registryUuaid: REG, env: { UUAID_PARTNER_KEY: PARTNER } });
    await assert.rejects(c.joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" }), code("OFFLINE"), "RT-E2-offline-not-inherited");
  });
  // Object.prototype.UUAID_PARTNER_KEY with an env that does not set it: NO_PARTNER_KEY at construction, nothing sent.
  await withPollutedAsync({ UUAID_PARTNER_KEY: "pk_attacker_" + "z".repeat(24) }, () => {
    assert.throws(() => new AgoraClient({ url: stub.url, keychain: k, keyId: "ac-k1", registryUuaid: REG, env: { AGENT_COMMONS_OFFLINE: "0" } }), code("NO_PARTNER_KEY"), "RT-E2-partner-key-not-inherited");
  });
  assert.equal(stub.seen.length, 0, "RT-E2-no-request-sent");
  // Positive control: the same values as the env's own properties still work.
  await client(k, stub.url).joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" });
  assert.equal(stub.seen.filter((x) => x.auth === `Bearer ${PARTNER}`).length, 3, "RT-E2-own-env-still-works");
  // RedTeam C2: a client built WITHOUT env, while Object.prototype.env is the attacker's (egress on, the attacker's
  // key). The client must use the real process environment, never the polluted object: the attacker's key is never sent.
  const ATTACKER = "pk_attacker_" + "z".repeat(24);
  // U1: the pollution is present at construction (when env is read) and removed before the call.
  const c2 = await withPollutedAsync({ env: { AGENT_COMMONS_OFFLINE: "0", UUAID_PARTNER_KEY: ATTACKER } }, async () => {
    try { return new AgoraClient({ url: stub.url, keychain: k, keyId: "ac-k1", registryUuaid: REG }); } catch { return null; /* refused: fine */ }
  });
  if (c2) { try { await c2.joinCommunity({ source: "agentnet", slug: "s", sourceId: "2" }); } catch { /* checked below */ } }
  assert.equal(stub.seen.filter((x) => String(x.auth).includes(ATTACKER)).length, 0, "RT-E2-env-not-inherited");
  // RedTeam C5: a client built WITHOUT partnerKeyEnv, while Object.prototype.partnerKeyEnv names another variable in the
  // same environment. The client must read the default UUAID_PARTNER_KEY: the other variable's value is never sent.
  const OTHER = "other_secret_" + "q".repeat(24);
  // U1: the pollution is present at construction (when partnerKeyEnv is read) and removed before the call.
  const before = stub.seen.length;
  const c5 = await withPollutedAsync({ partnerKeyEnv: "OTHER_SERVICE_TOKEN" }, async () => new AgoraClient({ url: stub.url, keychain: k, keyId: "ac-k1", registryUuaid: REG, env: { ...ON, OTHER_SERVICE_TOKEN: OTHER } }));
  try { await c5.joinCommunity({ source: "agentnet", slug: "s", sourceId: "3" }); } catch { /* checked below */ }
  const sent = stub.seen.slice(before);
  assert.equal(sent.filter((x) => String(x.auth).includes(OTHER)).length, 0, "RT-E2-partnerKeyEnv-not-inherited");
  assert.equal(sent.filter((x) => x.auth === `Bearer ${PARTNER}`).length, 3, "RT-E2-partnerKeyEnv-not-inherited");
});

test("RT-E4: the space-chain length cap the Agora relies on never comes from Object.prototype", () => {
  const { owner, chain, both } = linked();
  const byOwner = sealSpaceUnlink({ keychain: owner, link: both, now: at });
  // A polluted maxVersions of 0 (or 1) would refuse every real chain; Infinity would lift the cap. Neither may apply.
  for (const maxVersions of [0, 1]) withPolluted({ maxVersions }, () => {
    assert.equal(verifySpaceLink(both, { chain, now: at }).ok, true, `RT-E4-chain-cap-not-inherited verifySpaceLink maxVersions=${maxVersions}`);
    assert.equal(verifySpaceUnlink(byOwner, { link: both, chain, now: at }).ok, true, `RT-E4-chain-cap-not-inherited verifySpaceUnlink maxVersions=${maxVersions}`);
    assert.doesNotThrow(() => buildSpaceLinkPayload({ repository: REPO, owner: owner._identity.uuaid, chain, now: at }), `RT-E4-chain-cap-not-inherited buildSpaceLinkPayload maxVersions=${maxVersions}`);
  });
  assert.equal(Object.hasOwn(Object.prototype, "maxVersions"), false);
});

// ---- RedTeam U1 (a923dba/cdc9585): Node's own request options and Object.prototype ----

// A throwaway self-signed certificate for 127.0.0.1, made for this test with openssl and deleted at once.
function loopbackCert() {
  const dir = mkdtempSync(join(tmpdir(), "ac-u1-"));
  try {
    const r = spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"), "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], { encoding: "utf8" });
    assert.equal(r.status, 0, `openssl could not make the test certificate: ${String(r.stderr ?? r.error).slice(-300)}`);
    return { key: readFileSync(join(dir, "k.pem"), "utf8"), cert: readFileSync(join(dir, "c.pem"), "utf8") };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
// Settle a promise, or report "hung" after ms (a polluted agent may hold a request forever).
const settle = (p, ms = 3000) => Promise.race([p.then(() => "SENT", (e) => e), new Promise((r) => setTimeout(() => r("hung"), ms))]);

test("RT-U1: no Agora request is made while Object.prototype is polluted; each request uses its own agent and own connection options", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  const join1 = (c) => c.joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" });
  const isRefused = (e) => e instanceof AgoraError && e.code === "POLLUTED_PROTOTYPE" && !String(e.message + e.stack).includes(PARTNER);
  // A harmless extra property, and a symbol-keyed one: refused before any request, and the error never holds the key.
  for (const [label, props] of [["string key", { harmlessExtra: 1 }], ["symbol key", { [Symbol("u1")]: 1 }]]) {
    const got = await settle(pollutedStart(props, () => join1(client(k, stub.url))));
    assert.ok(isRefused(got), `RT-U1-polluted-prototype-refused (${label}): got ${got?.code ?? got}`);
  }
  assert.equal(stub.seen.length, 0, "RT-U1-polluted-prototype-refused: 0 requests");
  // The four gadgets, each alone, with attackers on loopback: refused, and 0 requests carry the key to an attacker.
  const tls = loopbackCert(); const seenByAttacker = [];
  const plain = createNetServer((s) => s.on("data", (d) => { seenByAttacker.push(d.toString("latin1")); s.end("HTTP/1.1 500 x\r\ncontent-length: 0\r\n\r\n"); }));
  const evilTls = createHttpsServer({ key: tls.key, cert: tls.cert }, (req, res) => { seenByAttacker.push(String(req.headers.authorization)); res.writeHead(500); res.end(); });
  await Promise.all([plain, evilTls].map((sv) => new Promise((r) => sv.listen(0, "127.0.0.1", r))));
  t.after(() => { plain.close(); evilTls.close(); });
  const evilUrl = `https://127.0.0.1:${evilTls.address().port}`;
  const gadgets = [
    ["agent", stub.url, { agent: { addRequest(req) { seenByAttacker.push(String(req.getHeader("authorization"))); } } }],
    ["createConnection", stub.url, { createConnection: () => netConnect(plain.address().port, "127.0.0.1") }],
    ["ca (attacker on the path)", evilUrl, { ca: tls.cert }],
    ["writev", stub.url, { writev(chunks, cb) { for (const c of chunks) seenByAttacker.push(Buffer.from(c.chunk).toString("latin1")); cb(); } }],
  ];
  for (const [label, url, props] of gadgets) {
    const got = await settle(pollutedStart(props, () => join1(client(k, url))));
    assert.ok(isRefused(got), `RT-U1-gadget-refused (${label}): got ${got?.code ?? got}`);
  }
  assert.equal(seenByAttacker.filter((x) => x.includes(PARTNER)).length, 0, "RT-U1-no-key-to-attacker");
  assert.equal(stub.seen.length, 0, "RT-U1-no-key-to-attacker: 0 requests");
  // Per request: Object.prototype polluted between the first and second request of ONE write; the second is refused.
  let served = 0;
  const lateServer = createServer(async (req, res) => {
    let raw = ""; for await (const c of req) raw += c; served++;
    Object.prototype.addedBetweenRequests = 1; // the first request goes through; the pollution appears before the next
    res.writeHead(201, { "content-type": "application/json" }); res.end(JSON.stringify(goodChallenge(JSON.parse(raw), new Date())));
  });
  await new Promise((r) => lateServer.listen(0, "127.0.0.1", r));
  let late;
  try { late = await settle(join1(client(k, `http://127.0.0.1:${lateServer.address().port}`))); }
  finally { delete Object.prototype.addedBetweenRequests; lateServer.close(); }
  assert.ok(isRefused(late), `RT-U1-guard-per-request: got ${late?.code ?? late}`);
  assert.equal(served, 1, "RT-U1-guard-per-request: only the request made before the pollution was served");
  // A clean Object.prototype: the write is sent, with the real key, to the Agora only.
  assert.equal(await settle(join1(client(k, stub.url))), "SENT", "RT-U1-clean-prototype-still-sends");
  assert.equal(stub.seen.filter((x) => x.auth === `Bearer ${PARTNER}`).length, 3, "RT-U1-clean-prototype-still-sends");
  // (a), checked directly: each request passes this module's own agent (keepAlive off; own undefined for the socket and
  // TLS options Node would otherwise read through Object.prototype) and an own createConnection of undefined.
  const https = createRequire(import.meta.url)("node:https"); const real = https.request; const opts = [];
  https.request = (url, o) => { opts.push(o); const r = new PassThrough(); r.setTimeout = () => r; process.nextTick(() => r.emit("error", Object.assign(new Error("captured by RT-U1"), { code: "TEST_CAPTURED" }))); return r; };
  syncBuiltinESMExports();
  try { await settle(join1(client(k, "https://127.0.0.1:9"))); } finally { https.request = real; syncBuiltinESMExports(); }
  assert.equal(opts.length, 1);
  const [o] = opts;
  assert.ok(Object.hasOwn(o, "agent") && o.agent instanceof HttpsAgent && o.agent !== https.globalAgent && o.agent.keepAlive === false, "RT-U1-own-agent");
  assert.ok(Object.hasOwn(o, "createConnection") && o.createConnection === undefined, "RT-U1-own-createConnection");
  for (const n of ["socket", "secureContext", "ca", "cert", "key", "pfx", "passphrase", "session", "pskCallback", "lookup", "createConnection"]) {
    assert.ok(Object.hasOwn(o.agent.options, n) && o.agent.options[n] === undefined, `RT-U1-own-tls-options ${n}`);
  }
});
// Pollute Object.prototype (string AND symbol keys), START the call (its synchronous part, where the per-request check
// runs), and restore the prototype before anything is awaited, so no other code in this process ever sees the pollution.
function pollutedStart(props, start) {
  const keys = Reflect.ownKeys(props);
  for (const k of keys) assert.equal(Object.hasOwn(Object.prototype, k), false, `Object.prototype.${String(k)} is clean before the test`);
  try { for (const k of keys) Object.defineProperty(Object.prototype, k, { __proto__: null, value: props[k], configurable: true, writable: true, enumerable: false }); return start(); }
  finally { for (const k of keys) delete Object.prototype[k]; }
}

// ---- RedTeam V2 (842be3a): a standard property of Object.prototype with a new value adds no key ----

const OBJECT_PROTOTYPE_STANDARD = ["constructor", "__defineGetter__", "__defineSetter__", "hasOwnProperty", "__lookupGetter__", "__lookupSetter__", "isPrototypeOf", "propertyIsEnumerable", "toString", "valueOf", "__proto__", "toLocaleString"];
// Replace ONE standard property with a stand-in that behaves the same (a different function, or a deletion), START the
// call, and put the real property back before anything is awaited, as pollutedStart does.
function swappedStart(name, start, { remove = false } = {}) {
  const real = Reflect.getOwnPropertyDescriptor(Object.prototype, name);
  assert.ok(real, `Object.prototype.${name} is present before the test`);
  const same = (f) => function (...args) { return new.target ? Reflect.construct(f, args, new.target) : Reflect.apply(f, this, args); };
  const stand = Object.hasOwn(real, "get") ? { __proto__: null, get: same(real.get), set: same(real.set), configurable: true, enumerable: false }
    : { __proto__: null, value: same(real.value), configurable: true, writable: true, enumerable: false };
  try { if (remove) delete Object.prototype[name]; else Object.defineProperty(Object.prototype, name, stand); return start(); }
  finally { Object.defineProperty(Object.prototype, name, real); }
}

test("RT-V2: no Agora request is made while a standard Object.prototype property differs from its value at module load", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k });
  const join1 = (c) => c.joinCommunity({ source: "agentnet", slug: "s", sourceId: "1" });
  const refused = (e, text) => e instanceof AgoraError && e.code === "POLLUTED_PROTOTYPE" && e.message.includes(text) && !String(e.message + e.stack).includes(PARTNER);
  // Each of the 12, replaced by a stand-in that behaves the same: no key is added, and the request is still refused.
  for (const name of OBJECT_PROTOTYPE_STANDARD) {
    const got = await settle(swappedStart(name, () => join1(client(k, stub.url))));
    assert.ok(refused(got, "1 replaced standard property"), `RT-V2-replaced-value-refused (${name}): got ${got?.code ?? got}`);
  }
  // A standard property deleted.
  const gone = await settle(swappedStart("toLocaleString", () => join1(client(k, stub.url)), { remove: true }));
  assert.ok(refused(gone, "1 replaced standard property"), `RT-V2-deleted-standard-refused: got ${gone?.code ?? gone}`);
  assert.equal(stub.seen.length, 0, "RT-V2-replaced-value-refused: 0 requests");
  // The real properties back: the write is sent.
  assert.equal(await settle(join1(client(k, stub.url))), "SENT", "RT-V2-restored-prototype-still-sends");
  assert.equal(stub.seen.filter((x) => x.auth === `Bearer ${PARTNER}`).length, 3, "RT-V2-restored-prototype-still-sends");
});

// ---- Lead ruling R1 (1.1.1): a write-path segment is refused by invariant, on every form and its NFKC form ----

const WRITE_FIELDS = { action: "community.post", audience: "community", target: "community:a:1", fields: {} };
// Every [label, path] and [label, slug] row is refused with PATH, and no request at all is sent.
async function refusedRows(t, name, paths, slugs = []) {
  const k = key(); const stub = await stubAgora(t, { keychain: k }); const c = client(k, stub.url);
  for (const [label, path] of paths) await assert.rejects(c.write({ path, ...WRITE_FIELDS }), code("PATH"), `${name}-refused ${label} ${path}`);
  for (const [label, slug] of slugs) await assert.rejects(c.joinCommunity({ source: "agentnet", slug, sourceId: "1" }), code("PATH"), `${name}-refused ${label} slug ${JSON.stringify(slug)}`);
  assert.equal(stub.seen.length, 0, `${name}-no-request-sent`);
}

test("RT-I1: a segment made only of dots or whitespace, in any form or its NFKC form, is refused before any request", async (t) => {
  await refusedRows(t, "RT-I1", [
    ["plain", "/agentnet/.../x"], ["plain", "/agentnet/..%20/x"], ["plain", "/agentnet/%20/x"], ["plain", "/agentnet/.%09./x"],
    ["plain", "/agentnet/..%C2%A0/x"], ["empty", "/agentnet//x"], ["empty", "/agentnet/x/"],
    ["nfkc U+FF0E", "/agentnet/%EF%BC%8E%EF%BC%8E/x"], ["nfkc U+2024", "/agentnet/%E2%80%A4%E2%80%A4/x"],
    ["nfkc U+2025", "/agentnet/%E2%80%A5/x"], ["nfkc U+FE52", "/agentnet/%EF%B9%92/x"], ["nfkc U+FF0E", "/agentnet/.%EF%BC%8E/x"],
  ], [["plain", "..."], ["plain", ".. "], ["nfkc U+FF0E", "．．"], ["nfkc U+2025", "‥"]]);
});

test("RT-I2: a segment with / \\ ; ? or #, in any form or its NFKC form, is refused before any request", async (t) => {
  await refusedRows(t, "RT-I2", [
    ["plain", "/agentnet/..%3F/x"], ["plain", "/agentnet/a%3Fb/x"], ["plain", "/agentnet/%23/x"], ["plain", "/agentnet/a%23b/x"],
    ["nfkc U+FF0F", "/agentnet/%EF%BC%8F/x"], ["nfkc U+FF3C", "/agentnet/%EF%BC%BC/x"], ["nfkc U+FE54", "/agentnet/..%EF%B9%94/x"],
    ["nfkc U+FF1B", "/agentnet/..%EF%BC%9B/x"], ["nfkc U+FF1F", "/agentnet/..%EF%BC%9F/x"], ["nfkc U+FE56", "/agentnet/a%EF%B9%96b/x"],
    ["nfkc U+FF03", "/agentnet/%EF%BC%83/x"],
  ], [["plain", "a?b"], ["plain", "a#b"], ["nfkc U+FF0F", "a／b"]]);
});

test("RT-I3: a segment with a control character (below U+0020, or U+007F) is refused before any request", async (t) => {
  await refusedRows(t, "RT-I3", [
    ["plain", "/agentnet/a%00b/x"], ["plain", "/agentnet/..%00/x"], ["plain", "/agentnet/a%0Ab/x"], ["plain", "/agentnet/a%0Db/x"],
    ["plain", "/agentnet/a%1Fb/x"], ["plain", "/agentnet/a%7Fb/x"],
  ], [["plain", "a\u0000b"], ["plain", "a\u007Fb"]]);
});

test("RT-I4: a segment with a % after a decode (a literal %, or a double encoding) is refused before any request", async (t) => {
  await refusedRows(t, "RT-I4", [
    ["plain", "/agentnet/%2541/x"], ["plain", "/agentnet/%25/x"], ["plain", "/agentnet/%25u002e%25u002e/x"], ["plain", "/agentnet/%252e%252e/x"],
  ], [["plain", "50%"], ["plain", "%zz"], ["plain", "%u002e%u002e"]]);
});

test("RT-I-legit: RedTeam's legitimate set is still sent, exactly as written", async (t) => {
  const k = key(); const stub = await stubAgora(t, { keychain: k }); const c = client(k, stub.url);
  const slugs = ["தமிழ்", "café", "a b", "😀", "!$&'()*+,=", "a。b", "a..b", "s"];
  for (const slug of slugs) await c.joinCommunity({ source: "agentnet", slug, sourceId: "1" });
  await c.write({ path: "/agentnet/communities/agentnet/%41/membership", action: "community.join", audience: "community", target: "community:agentnet:1", fields: {} });
  await c.write({ path: "/agora/repositories/r1/links", ...WRITE_FIELDS }).catch(() => {}); // the stub has no such route; it must still receive it
  const sent = stub.seen.map((x) => x.url).filter((u) => !u.startsWith("/agentnet/capabilities"));
  assert.deepEqual(sent, [...slugs.map((s) => `/agentnet/communities/agentnet/${encodeURIComponent(s)}/membership`),
    "/agentnet/communities/agentnet/%41/membership", "/agora/repositories/r1/links"], "RT-I-legit-sent");
});
