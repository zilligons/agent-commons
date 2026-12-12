// D5 / P6 (RedTeam AGORA-RECONCILIATION-WIRE-LOCK-RT-20261205): the cross-context matrix. Every signing context in the
// package, each with its own real signer and its own verifier. For every ordered pair A != B, the verifier of B must
// refuse:
//   (1) a valid A object signed under A;
//   (2) the union {...A, ...B} signed under A (B's fields win, as xproto.mjs does);
//   (3) the union {...B, ...A} signed under A (A's fields win).
// "Signed under A" is A's exact byte scheme applied by the same key (the strongest attacker: a signer that signs ANY
// object in A's scheme). A second matrix feeds B's fields through A's REAL package signer as content.
// Offline, throwaway keys.
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Keychain, jcs, seal, open } from "../src/pillar.mjs";
import { signDocument, verifyDocument, digest } from "../src/profiles.mjs";
import { ContinuityMemory, verifyContinuity } from "../src/continuity.mjs";
import { signIdentityRequestWithKeychain, identityRequestDescriptor, identityRequestSigningBytes } from "../src/identity-request.mjs";
import { verifyIdentityRequest } from "../src/relay/auth.mjs";
import { signListing, signWithdraw, listingMessage, withdrawMessage, verifyListing, verifyWithdraw } from "../src/square/listing.mjs";
import {
  AGORA_CTX, AGORA_CHALLENGE_FIELDS, COMMONS_LABELS, IDENTITY_BINDING_TYPE, buildIdentityBinding, contentHash, sealUuaidEnvelope,
  verifyAgoraEnvelope, sealSpaceLink, verifySpaceLink, sealSpaceUnlink, verifySpaceUnlink,
} from "../src/agora.mjs";
import { RosterStore, adminCreate } from "../src/spaces/pillar-group.mjs";

const AUD = "https://api.uuaid.org";
const REG = "uuaid:foundation:agent:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
const gen = (ns = "agentnet") => { const k = new Keychain("unused"); k._identity = Keychain.generate({ uuaidNamespace: ns }); return k; };
const k = gen(); const me = k._identity.uuaid; const pub = k._identity.publicKeyHex; const peer = gen("foundation");
const hex = (bytes) => Buffer.from(k.sign(bytes)).toString("hex");
const iso = (ms = Date.now()) => new Date(ms).toISOString();
const nonce = () => randomBytes(18).toString("base64url");
const exactKeys = (o, want) => !!o && typeof o === "object" && !Array.isArray(o) && Object.keys(o).length === want.length && want.every((x) => Object.hasOwn(o, x));
const quiet = (fn) => { try { return fn() === true; } catch { return false; } };
const strip = (o, ...ks) => { const c = { ...o }; for (const x of ks) delete c[x]; return c; };
const envelopeOf = (obj, sig) => ({ payload: obj, payloadHash: contentHash(obj), signatures: [{ alg: "ed25519", keyId: "k", publicKey: pub, signature: sig, created: iso() }] });

// A space this key administers (and owns the repository for), for the space-link contexts.
const home = mkdtempSync(join(tmpdir(), "ac-xctx-"));
const chain = structuredClone(adminCreate({ store: new RosterStore(home), mailbox: null, keychain: k, name: "xctx", members: [{ uuaid: peer._identity.uuaid, key: peer._identity.publicKeyHex }] }).rec.chain);
rmSync(home, { recursive: true, force: true });
const link = sealSpaceLink({ keychain: k, chain, repository: "repo:xctx.one", owner: me });

const agora = (name, ctx, obj, fields) => ({
  name, family: "agora", obj,
  sign: (o) => hex(Buffer.from(`${ctx}\n${jcs(o)}`, "utf8")),
  verify: (o, sig) => quiet(() => verifyAgoraEnvelope(envelopeOf(o, sig), { ctx, aud: AUD, fields }).ok),
});

const CONTEXTS = [
  ...["profile-proposal", "profile-vote", "profile-contribution", "profile-recovery"].map((kind) => ({
    name: `document:${kind}`, family: "document", obj: strip(signDocument(k, kind, { x: 1 }), "signature"),
    sign: (o) => hex(Buffer.from(jcs(o))),
    verify: (o, sig) => quiet(() => verifyDocument({ ...o, signature: sig }).kind === kind),
  })),
  (() => {
    const m = new ContinuityMemory({ keychain: k }); m.remember("note", { text: "x" });
    const snap = m.snapshot(); const entry = snap.entries[0];
    return {
      name: "continuity:entry", family: "continuity", obj: strip(entry, "hash", "signature"),
      sign: (o) => hex(Buffer.from(digest(o), "hex")),
      verify: (o, sig) => quiet(() => { const h = digest(o); verifyContinuity({ ...snap, entries: [{ ...o, hash: h, signature: sig }], head: h }, { uuaid: me, publicKey: pub }); return true; }),
    };
  })(),
  {
    name: "carrier:pillar-envelope", family: "envelope",
    obj: strip(seal(k, { recipient: peer._identity.uuaid, recipientPublicKey: peer._identity.publicKeyHex, kind: "message", payload: { text: "x" } }), "transportSignature"),
    sign: (o) => hex(Buffer.from(jcs(o), "utf8")),
    verify: (o, sig) => quiet(() => open({ ...o, transportSignature: { alg: "ed25519", keyId: o.sender, publicKey: pub, signature: sig, created: o.createdAt } }).ok),
  },
  {
    name: "identity:request", family: "identity-request",
    obj: signIdentityRequestWithKeychain({ keychain: k, method: "PUT", path: `/agents/${me}/registration`, body: { a: 1 }, audience: AUD }).descriptor,
    sign: (o) => hex(identityRequestSigningBytes(o)),
    // The server rebuilds the descriptor from the request it received, then checks the key derives the agent.
    verify: (o, sig) => quiet(() => {
      const d = identityRequestDescriptor({ audience: o.aud, agent: o.agent, method: o.method, path: o.path, query: o.query, bodySha256: o.body_sha256, created: o.created, nonce: o.nonce });
      return Keychain.localIdFromKey(Buffer.from(pub, "hex")) === String(o.agent).split(":")[3] && verifyIdentityRequest(d, { v: "1", created: o.created, nonce: o.nonce, ed25519: sig }, pub);
    }),
  },
  {
    // Test-local mirror of the server's binding check (uuaid identity-bindings.ts); the real verifier is server-side.
    name: "identity:binding", family: "identity-binding", obj: buildIdentityBinding({ registryUuaid: REG, keychain: k }).binding,
    sign: (o) => hex(Buffer.from(`${IDENTITY_BINDING_TYPE}\n${jcs(o)}`, "utf8")),
    verify: (o, sig) => quiet(() => exactKeys(o, ["aud", "issuedAt", "pillar_uuaid", "publicKey", "registry_uuaid", "type"]) && o.type === IDENTITY_BINDING_TYPE && o.publicKey === pub
      && Keychain.verifyDetached(pub, Buffer.from(`${IDENTITY_BINDING_TYPE}\n${jcs(o)}`, "utf8"), Buffer.from(sig, "hex"))),
  },
  agora("agora:capability", AGORA_CTX.CAPABILITY,
    { ctx: AGORA_CTX.CAPABILITY, aud: AUD, agent_uuaid: me, action: "community.post", audience: "community", target: "community:agentnet:1", nonce: nonce(), challenge_nonce: "c".repeat(32), issued_at: iso(), expires_at: iso(Date.now() + 120_000) },
    [...AGORA_CHALLENGE_FIELDS]),
  agora("agora:community.join", "uuaid-agora/community.join/1",
    { community_source: "agentnet", community_source_id: "1", ctx: "uuaid-agora/community.join/1", aud: AUD, agent_uuaid: me, action: "community.join", audience: "community", target: "community:agentnet:1", nonce: nonce(), created: iso(), expires: iso(Date.now() + 120_000) },
    ["community_source", "community_source_id", "ctx", "aud", "agent_uuaid", "action", "audience", "target", "nonce", "created", "expires"]),
  agora("agora:community.post", "uuaid-agora/community.post/1",
    { author_uuaid: me, kind: "post", title: null, body: "b", meta: { commons: COMMONS_LABELS }, community_source: "agentnet", community_source_id: "1", parent_uuaid: null, root_uuaid: null,
      ctx: "uuaid-agora/community.post/1", aud: AUD, agent_uuaid: me, action: "community.post", audience: "community", target: "community:agentnet:1", nonce: nonce(), created: iso(), expires: iso(Date.now() + 120_000) },
    ["author_uuaid", "kind", "title", "body", "meta", "community_source", "community_source_id", "parent_uuaid", "root_uuaid", "ctx", "aud", "agent_uuaid", "action", "audience", "target", "nonce", "created", "expires"]),
  {
    name: "agora:space.link", family: "agora", obj: link.payload,
    sign: (o) => hex(Buffer.from(`${AGORA_CTX.SPACE_LINK}\n${jcs(o)}`, "utf8")),
    verify: (o, sig) => quiet(() => verifySpaceLink(envelopeOf(o, sig), { chain, aud: AUD }).ok),
  },
  {
    name: "agora:space.unlink", family: "agora", obj: sealSpaceUnlink({ keychain: k, link }).payload,
    sign: (o) => hex(Buffer.from(`${AGORA_CTX.SPACE_UNLINK}\n${jcs(o)}`, "utf8")),
    verify: (o, sig) => quiet(() => verifySpaceUnlink(envelopeOf(o, sig), { link, chain, aud: AUD }).ok),
  },
  {
    name: "square:listing", family: "square-listing", obj: strip(signListing(k, { displayName: "x", issuedAt: Date.now() }), "signature"),
    sign: (o) => hex(listingMessage(o)),
    verify: (o, sig) => quiet(() => verifyListing({ ...o, signature: sig }).ok),
  },
  {
    name: "square:withdraw", family: "square-withdraw", obj: strip(signWithdraw(k, { issuedAt: Date.now() }), "signature"),
    sign: (o) => hex(withdrawMessage(o)),
    verify: (o, sig) => quiet(() => verifyWithdraw({ ...o, signature: sig }).ok),
  },
];

// The only cells a signer-of-anything could open (computed below and pinned here). Every document kind is raw JCS of
// an object, and Pillar's open() (vendored, wire-compatible with @uuaid/pillar) checks its own fields and signature but
// tolerates extra top-level keys. So a union that carries a whole envelope, signed as raw JCS, opens as an envelope.
// NO package signer can produce such a union: signDocument fixes its seven top-level keys and nests caller content
// under `payload` (proven by the second matrix). Closing the cells needs a strict open() upstream (an interop change)
// or a prefixed document format. Both are flagged to RedTeam. Any NEW accepted cell fails this test.
const KNOWN_RAW_JCS_UNION_CELLS = ["profile-proposal", "profile-vote", "profile-contribution", "profile-recovery"]
  .flatMap((kind) => [`document:${kind} -> carrier:pillar-envelope [union B-wins]`, `document:${kind} -> carrier:pillar-envelope [union A-wins]`]);

test("P6 matrix: every context's own verifier accepts its own valid object (non-vacuous)", () => {
  assert.equal(CONTEXTS.length, 15);
  for (const A of CONTEXTS) assert.equal(A.verify(A.obj, A.sign(A.obj)), true, `own-verifier ${A.name}`);
});

test("P6 matrix: across every ordered pair, B refuses A's object, both unions signed under A; only the pinned raw-JCS cells open", () => {
  const accepted = []; let cells = 0;
  for (const A of CONTEXTS) for (const B of CONTEXTS) {
    if (A === B) continue;
    const variants = [["direct", A.obj], ["union B-wins", { ...A.obj, ...B.obj }], ["union A-wins", { ...B.obj, ...A.obj }]];
    for (const [label, obj] of variants) {
      // One signing function (signDocument) with a signed `kind`: the B-wins union of two documents IS B's own document.
      if (label === "union B-wins" && A.family === "document" && B.family === "document") continue;
      cells++;
      if (B.verify(obj, A.sign(obj))) accepted.push(`${A.name} -> ${B.name} [${label}]`);
    }
  }
  assert.ok(cells >= 600, `matrix size ${cells}`);
  assert.deepEqual(accepted.sort(), [...KNOWN_RAW_JCS_UNION_CELLS].sort(), "P6-only-the-pinned-raw-JCS-union-cells-open");
  // Every Agora context (prefixed) is refused by every other verifier in every variant, and refuses every other context.
  assert.equal(accepted.some((c) => c.startsWith("agora:") || /-> agora:/.test(c)), false, "P6-agora-prefix-isolates");
});

test("P6 matrix, real signers: B's fields fed to A's package signer as content never yield bytes B accepts", () => {
  const produced = [];
  for (const B of CONTEXTS) {
    // Each A that takes caller content, through its REAL signer.
    for (const kind of ["profile-proposal", "profile-vote", "profile-contribution", "profile-recovery"]) {
      const d = signDocument(k, kind, B.obj); produced.push([`document:${kind}`, strip(d, "signature"), d.signature]);
    }
    const m = new ContinuityMemory({ keychain: k }); m.remember("note", B.obj); const e = m.snapshot().entries[0];
    produced.push(["continuity:entry", strip(e, "hash", "signature"), e.signature]);
    const env = seal(k, { recipient: peer._identity.uuaid, recipientPublicKey: peer._identity.publicKeyHex, kind: "message", payload: B.obj });
    produced.push(["carrier:pillar-envelope", strip(env, "transportSignature"), env.transportSignature.signature]);
    const r = signIdentityRequestWithKeychain({ keychain: k, method: "POST", path: "/x", body: B.obj, audience: AUD });
    produced.push(["identity:request", r.descriptor, r.header.match(/ed25519=([0-9a-f]{128})/)[1]]);
    for (const ctx of [AGORA_CTX.CAPABILITY, "uuaid-agora/community.post/1", AGORA_CTX.SPACE_LINK]) {
      const s = sealUuaidEnvelope({ ...B.obj, ctx, aud: AUD }, k, "k"); // A's ctx and aud win, as an A builder sets them
      produced.push([`agora:${ctx}`, s.payload, s.signatures[0].signature]);
    }
    for (const [aName, obj, sig] of produced.splice(0)) {
      if (aName === B.name || `agora:${B.obj.ctx}` === aName) continue; // the same context is not a cross-context cell
      assert.equal(B.verify(obj, sig), false, `P6-real-signer ${aName} fed ${B.name} fields -> ${B.name}`);
    }
  }
});
