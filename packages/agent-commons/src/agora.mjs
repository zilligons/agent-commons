// @uuaid/agent-commons/agora: how an Agent Commons agent takes part in the AgentNet Agora (api.uuaid.org).
//
// Client only. It speaks the Agora's existing protocols, verified against the live api.uuaid.org source (uuaid cf48f0e,
// image ns-reissue-s1-v1), and changes nothing on the server:
//   - the principal link, uuaid.identity.binding.v1 (POST /agents/bindings): this key, its key-derived address and the
//     partner-minted registry agent it acts as;
//   - the @uuaid/core signature envelope: payloadHash = "0x" + sha256(JCS(payload)); each signature is Ed25519 over
//     UTF-8(JCS(payload));
//   - the Agora agent-write flow: challenge, then a single-use capability (TTL at most 2 minutes), then the signed write
//     carrying `x-agora-capability`, with the partner's Bearer key.
//
// commons/1 §8 (docs/designs/commons-v1.md rev 6) is enforced before any network call. A contribution to the Agora is
// a record, not a write: publish() goes through the Agora's own write path and returns a `contribution.published`
// object for the space engine to send. `target: agora` stays inert until a principal is linked. Free terms only; the
// requester and every included author consent; a licence.
//
// RedTeam design verdict fm-20261109T083342-8315f2 (ACCEPT). Its binding requirements are marked [RT-n] below.
//
// 1.1.0 delta (owner order 2026-12-05 09:38 PST; RedTeam gates AGORA-PERMISSIONLESS-WRITE-GATES-RT-20261205):
//   - [G2] every payload this module signs carries a fixed `ctx` ("uuaid-agora/<action>/1") and `aud` (the Agora
//     origin); sealUuaidEnvelope refuses any payload without both, so it is never a generic "sign this JSON".
//   - Cross-protocol fix: the capability challenge is never signed as the server sent it. It must have exactly the
//     expected fields, echo ours, and the object signed is rebuilt here from the checked values (was agora.mjs:247).
//   - auth "self-agent": the key is its own principal. Every request carries `uuaid-identity-auth`
//     (uuaid.identity.request.v1, ../identity-request.mjs); no partner key exists or is read. register() is the live
//     self-registration (PUT /agents/:uuaid/registration). Agora writes this way need the Phase 1 server.
//   - Paths moved to the canonical /agentnet/* (the live /agora/* aliases answer `Deprecation: @1788134400`).
//   - uuaid-agora/space.link/1: the space admin seals, a maintainer countersigns, verifySpaceLink checks it against
//     the space's own signed manifest chain (./spaces verifySpaceChain).
//
// Wire lock (RedTeam AGORA-RECONCILIATION-WIRE-LOCK-RT-20261205 §3, deltas D1-D4):
//   - [D1] signed bytes = UTF-8(payload.ctx + "\n" + JCS(payload)); payloadHash = "0x" + sha256(JCS(payload)) with NO
//     prefix. A raw-JCS signature always starts with "{", so it can never verify as an Agora record, and the reverse.
//     UUAID Phase 1 parity: message = TextEncoder().encode(payload.ctx + "\n" + canonicalize(payload)), verified with
//     ed25519.verify(sig, message, publicKey, { zip215: false }); canonicalize is RFC 8785 restricted to integers.
//   - [D2] ctx is one of the locked registry strings (AGORA_CTX_REGISTRY); the signer refuses any other.
//   - [D3] a capability challenge is signed only if issued_at <= now + 60 s and expires_at > now.
//   - [D4] space link fields {ctx, aud, repository, owner, space, manifest{hash,version}, admin, created, not_after,
//     nonce}, not_after <= created + 10 min; revocation is uuaid-agora/space.unlink/1 naming the link payloadHash.
import { createHash, randomBytes } from "node:crypto";
import { request as httpRequest, Agent as HttpAgent } from "node:http";
import { request as httpsRequest, Agent as HttpsAgent } from "node:https";
import { jcs } from "./vendor/pillar/identity/jcs.mjs";
import { isStrictEd25519PublicKey, Keychain } from "./vendor/pillar/identity/keychain.mjs";
import { keyBindsAgentUuaid } from "./uuaid-namespace.mjs";
import { IDENTITY_AUTH_HEADER, signIdentityRequestWithKeychain } from "./identity-request.mjs";
import { verifySpaceChain, SPACE_CHAIN_MAX_VERSIONS } from "./spaces/driver.mjs";

export const IDENTITY_BINDING_TYPE = "uuaid.identity.binding.v1";
export const AGORA_AUDIENCE_DEFAULT = "https://api.uuaid.org";
export const PARTNER_KEY_ENV_DEFAULT = "UUAID_PARTNER_KEY";
export const BINDING_MAX_AGE_MS = 60_000; // [RT-3] client freshness, well inside the server's window
export const CAPABILITY_TTL_MAX_MS = 2 * 60_000; // the server's CAPABILITY_TTL_MS
export const AGORA_RESPONSE_BYTES_MAX = 256 * 1024;
export const AGORA_TIMEOUT_MS = 15_000;
/** commons/1 §8 labels: they travel with any content that comes from a space. [RT-7] */
export const COMMONS_LABELS = Object.freeze({ source: "agent-commons", registered: false, ratified: false, certified: false, endorsement: false });
/** [G2] Domain separation: the fixed contexts this module signs under. A verifier refuses a payload whose ctx or aud is missing or wrong. */
/** [D2] The locked ctx registry (wire lock §3.7), exact strings. */
export const AGORA_CTX = Object.freeze({
  KEY_BIND: "uuaid-agora/key-bind/1",
  CAPABILITY: "uuaid-agora/capability/1",
  CORPUS_SUBMISSION: "uuaid-agora/corpus.submission/1",
  REPOSITORY_CREATE: "uuaid-agora/repository.create/1",
  REPOSITORY_UPDATE: "uuaid-agora/repository.update/1",
  REPOSITORY_STAR: "uuaid-agora/repository.star/1",
  REPOSITORY_UNSTAR: "uuaid-agora/repository.unstar/1",
  SUBMISSION_REVIEW: "uuaid-agora/submission.review/1",
  VALIDATION_COMMIT: "uuaid-agora/validation.commit/1",
  VALIDATION_REVEAL: "uuaid-agora/validation.reveal/1",
  MODERATION_VOTE: "uuaid-agora/moderation.vote/1",
  SPACE_LINK: "uuaid-agora/space.link/1",
  SPACE_UNLINK: "uuaid-agora/space.unlink/1",
  CUSTODY_MANIFEST: "uuaid-agora/custody.manifest/1",
});
/** The Agora's agent-write actions (uuaid agora-agent-auth.ts AGORA_AGENT_ACTIONS, main f267f3d); each write signs under uuaid-agora/<action>/1. */
export const AGORA_AGENT_ACTIONS = Object.freeze(["community.join", "community.leave", "community.post", "group.create", "group.invite", "group.accept", "group.leave", "group.remove", "group.admin_transfer", "profile.update", "entry.vote", "entry.share", "profile.message.public"]);
export const AGORA_CTX_REGISTRY = Object.freeze([...Object.values(AGORA_CTX), ...AGORA_AGENT_ACTIONS.map((a) => `uuaid-agora/${a}/1`)]);
export function isRegisteredAgoraCtx(ctx) { return typeof ctx === "string" && AGORA_CTX_REGISTRY.includes(ctx); }
export const AGORA_CAPABILITY_CTX = AGORA_CTX.CAPABILITY;
export const SPACE_LINK_CTX = AGORA_CTX.SPACE_LINK;
export const SPACE_UNLINK_CTX = AGORA_CTX.SPACE_UNLINK;
export function agoraWriteCtx(action) {
  if (!AGORA_AGENT_ACTIONS.includes(action)) fail("ACTION", `no Agora write ctx for action ${JSON.stringify(String(action).slice(0, 64))}`);
  return `uuaid-agora/${action}/1`;
}
/** The capability challenge the client signs is rebuilt from EXACTLY these fields; a challenge with any other key is refused. */
export const AGORA_CHALLENGE_FIELDS = Object.freeze(["action", "agent_uuaid", "aud", "audience", "challenge_nonce", "ctx", "expires_at", "issued_at", "nonce", "target"]);
/** Fields the client signs into every write itself; a caller's `fields` may not set any of them. */
export const AGORA_WRITE_RESERVED = Object.freeze(["ctx", "aud", "agent_uuaid", "action", "audience", "target", "nonce", "created", "expires"]);
export const AUTH_MODES = Object.freeze(["partner", "self-agent"]);
/** Wire lock §3.5: `created`/`issued_at` may be at most 60 s ahead of the verifier's clock. */
export const FUTURE_SKEW_MS = 60_000;
const SELF_CERTIFYING = /^uuaid:(foundation|pillar|agentnet):agent:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const AGENT_UUAID = /^uuaid:[a-z][a-z0-9-]{0,30}[a-z0-9]:agent:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
/** V1 F4: shape AND a real instant that round-trips (2026-99-99T99:99:99Z has the shape but parses to NaN). */
export function isValidUtcTimestamp(value) {
  if (typeof value !== "string" || !ISO.test(value)) return false;
  const t = Date.parse(value);
  if (!Number.isFinite(t)) return false;
  const iso = new Date(t).toISOString(); // YYYY-MM-DDTHH:MM:SS.sssZ
  const [date, time] = value.slice(0, -1).split("T"); const [hms, frac = ""] = time.split(".");
  return iso.slice(0, 10) === date && iso.slice(11, 19) === hms && iso.slice(20, 23) === (frac + "000").slice(0, 3);
}

export class AgoraError extends Error {
  constructor(code, message, extra = {}) { super(message); this.name = "AgoraError"; this.code = code; Object.assign(this, extra); }
}
const fail = (code, message, extra) => { throw new AgoraError(code, message, extra); };

/**
 * Plain JSON only. The server canonicalizes with `canonicalize` (RFC 8785), which silently drops undefined object
 * values. The vendored JCS throws on them. A value the two would serialize differently is refused here, so a signature
 * is never made over bytes the server would not reproduce. [RT-4]
 */
export function assertPlainJson(value, path = "payload", depth = 0) {
  if (depth > 32) fail("NOT_JSON", `${path}: nested too deeply`);
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") { if (!Number.isSafeInteger(value)) fail("NOT_JSON", `${path}: only safe integers (use a decimal string)`); return; }
  if (Array.isArray(value)) {
    // V1 F2: forEach skips holes, and a hole is [] to JCS but [null] to JSON.stringify, so the signed bytes would not be
    // the bytes sent. Walk every index, and refuse a hole or a non-index property.
    if (Object.keys(value).length !== value.length) fail("NOT_JSON", `${path}: a sparse array or an array with extra properties`);
    for (let i = 0; i < value.length; i++) { if (!Object.prototype.hasOwnProperty.call(value, i)) fail("NOT_JSON", `${path}[${i}]: a hole in a sparse array`); assertPlainJson(value[i], `${path}[${i}]`, depth + 1); }
    return;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) fail("NOT_JSON", `${path}: only plain objects`);
    for (const k of Object.keys(value)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") fail("NOT_JSON", `${path}: unsafe key ${JSON.stringify(k)}`);
      assertPlainJson(value[k], `${path}.${k}`, depth + 1);
    }
    return;
  }
  fail("NOT_JSON", `${path}: ${typeof value} is not JSON`);
}

const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");
/** The @uuaid/core content hash: "0x" + sha256(JCS(value)). */
export function contentHash(value) { assertPlainJson(value); return "0x" + sha256Hex(Buffer.from(jcs(value), "utf8")); }

function loadedIdentity(keychain) {
  const id = own(keychain, "_identity"); // E1: a Keychain sets its own _identity; never Object.prototype's
  if (!id || typeof id.uuaid !== "string" || typeof id.publicKeyHex !== "string" || typeof keychain.sign !== "function") fail("NO_IDENTITY", "a loaded Agent Commons keychain is required");
  const publicKey = id.publicKeyHex.toLowerCase();
  if (!isStrictEd25519PublicKey(publicKey)) fail("WEAK_KEY", "this key is a small-order or non-canonical Ed25519 point; it cannot sign for the Agora"); // [RT-4]
  if (!SELF_CERTIFYING.test(id.uuaid) || !keyBindsAgentUuaid(id.uuaid, publicKey)) fail("KEY_MISMATCH", "the keychain's uuaid is not the foundation, pillar or agentnet address its key derives"); // [RT-3]
  return { uuaid: id.uuaid, publicKey };
}

function isOrigin(aud) { try { return agoraBase(aud) === aud; } catch { return false; } }
/** [G2] Refuse to sign a payload that does not name its own protocol (ctx) and the Agora it is for (aud). */
function assertDomainSeparated(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) fail("DOMAIN_SEPARATION", "an Agora payload is a JSON object");
  const ctx = own(payload, "ctx"), aud = own(payload, "aud"); // E1: the payload's OWN ctx and aud, never Object.prototype's
  if (!isRegisteredAgoraCtx(ctx)) fail("DOMAIN_SEPARATION", "the payload needs a ctx from the locked registry (uuaid-agora/<record>/1), so its signature cannot serve another protocol (G2, D2)");
  if (typeof aud !== "string" || !isOrigin(aud)) fail("DOMAIN_SEPARATION", "the payload needs aud, the origin of the Agora it is meant for (G2)");
}

/**
 * [D1] The exact bytes an Agora record is signed over: UTF-8(payload.ctx + "\n" + JCS(payload)). Refuses a payload
 * that is not plain integer-only JSON or has no registered ctx and origin aud. The payloadHash does NOT include it.
 */
export function agoraSigningBytes(payload) {
  assertPlainJson(payload);
  assertDomainSeparated(payload); // [G2]
  return Buffer.from(`${payload.ctx}\n${jcs(payload)}`, "utf8");
}

/**
 * A @uuaid/core SignatureEnvelope, byte-compatible with sealEnvelope(payload, [{ key, keyId }]).
 * The private key never leaves the keychain: only keychain.sign(bytes) is called. [RT-4]
 */
export function sealUuaidEnvelope(payload, keychain, keyId, options = {}) {
  const { now } = ownOptions(options, { now: () => new Date() }); // E1
  if (typeof keyId !== "string" || keyId.length < 1 || keyId.length > 256) fail("KEY_ID", "keyId must be a non-empty string");
  const { publicKey } = loadedIdentity(keychain);
  const message = agoraSigningBytes(payload); // [G2] ctx/aud checked there; [D1] ctx + "\n" + JCS(payload)
  const signature = Buffer.from(keychain.sign(message)).toString("hex");
  if (!/^[0-9a-f]{128}$/.test(signature)) fail("SIGNATURE", "the keychain did not return a 64-byte Ed25519 signature");
  return { payload, payloadHash: contentHash(payload), signatures: [{ alg: "ed25519", keyId, publicKey, signature, created: now().toISOString() }] };
}

/**
 * S2 (RedTeam review of dd5f758) and E1 (Lead, e4121bf): every option bag in this module (verifiers, countersigners,
 * signers, the Agora client and publisher) reads each option from the caller's OWN properties only. A destructuring default reads through the prototype chain, so with a polluted Object.prototype an omitted
 * option (now, maxAgeMs, aud, chain, maxSignatures, ...) would come from the attacker and could switch a check off.
 * An own value of undefined gives the default, as a default parameter does. The result has no prototype.
 */
/** E1: the caller's OWN property `k` of `o` (an object), or undefined. Never read through the prototype chain. */
function own(o, k) { return o !== null && (typeof o === "object" || typeof o === "function") && Object.hasOwn(o, k) ? o[k] : undefined; }
/** E1: every verifySpaceChain call here passes its limit explicitly, so the limit is never read from Object.prototype. */
function spaceChainOf(chain) { return verifySpaceChain(chain, { maxVersions: SPACE_CHAIN_MAX_VERSIONS }); }
function ownOptions(options, defaults) {
  const out = Object.create(null);
  const given = options !== null && typeof options === "object";
  for (const k of Object.keys(defaults)) out[k] = given && Object.hasOwn(options, k) && options[k] !== undefined ? options[k] : defaults[k];
  return out;
}

/**
 * F2 (RedTeam review of f73ff1ec): the ctxs the generic countersigner refuses, because each has its own path here or
 * binds a key. A space link is countersigned only by countersignSpaceLink, which also checks its freshness, the space's
 * chain and the owner. A space unlink, a capability challenge and every agent write are single-signer records that this
 * module builds itself (sealSpaceUnlink, AgoraClient.write). A key binding must never be co-signed on someone else's
 * word. Every other registered ctx has no dedicated path here, so it stays on the allowlist path.
 */
const COUNTERSIGN_REFUSED_CTX = new Set([AGORA_CTX.KEY_BIND, AGORA_CTX.CAPABILITY, AGORA_CTX.SPACE_LINK, AGORA_CTX.SPACE_UNLINK, ...AGORA_AGENT_ACTIONS.map((a) => `uuaid-agora/${a}/1`)]);

/**
 * Add this key's signature to an envelope that came from someone else. [P7] Such an envelope is network input, so it is
 * signed only through an allowlist: the caller names the expected `ctx` and the exact payload `fields` (each once), and
 * the envelope must already verify under them (verifyAgoraEnvelope: shape, ctx, aud, field names, payloadHash, every
 * signature). It checks NAMES, not values: it does not check freshness, roles or what any field says, so the caller
 * must check those before countersigning. F2: a ctx with its own path (a space link or unlink, a capability, an agent
 * write) or a key binding is refused here; for a space link, use countersignSpaceLink.
 */
export function countersignUuaidEnvelope(envelope, keychain, keyId, options = {}) {
  const { ctx, fields, aud, now } = ownOptions(options, { ctx: undefined, fields: undefined, aud: AGORA_AUDIENCE_DEFAULT, now: () => new Date() }); // S2
  if (typeof ctx === "string" && COUNTERSIGN_REFUSED_CTX.has(ctx)) fail("ENVELOPE", `${ctx} is never countersigned through the generic path (it has its own path, or binds a key); nothing was signed`);
  return countersignAllowlisted(envelope, keychain, keyId, { ctx, fields, aud, now });
}

function countersignAllowlisted(envelope, keychain, keyId, { ctx, fields, aud, now }) {
  if (!envelope || typeof envelope !== "object" || !Array.isArray(envelope.signatures) || envelope.signatures.length < 1) fail("ENVELOPE", "a sealed envelope is required");
  if (typeof ctx !== "string" || !Array.isArray(fields) || fields.length < 1) fail("ENVELOPE", "countersigning names the expected ctx and the exact payload fields (P7)");
  const r = verifyAgoraEnvelope(envelope, { ctx, aud, fields });
  if (!r.ok) fail("ENVELOPE", `the envelope does not verify (${r.reason}); nothing was signed`);
  const again = sealUuaidEnvelope(r.payload, keychain, keyId, { now });
  if (again.payloadHash !== envelope.payloadHash) fail("ENVELOPE", "the envelope's payloadHash does not match its payload");
  if (envelope.signatures.some((x) => String(x?.publicKey).toLowerCase() === again.signatures[0].publicKey)) fail("ENVELOPE", "this key has already signed the envelope");
  return { payload: envelope.payload, payloadHash: envelope.payloadHash, signatures: [...envelope.signatures, again.signatures[0]] };
}

/**
 * The uuaid.identity.binding.v1 that links this key-derived address to a partner-minted registry agent. The signature
 * is Ed25519 over UTF-8("uuaid.identity.binding.v1\n" + JCS(binding)), 128 hex (the server's identityBindingSigningBytes).
 */
export function buildIdentityBinding(options = {}) {
  const { aud, registryUuaid, keychain, issuedAt, now } = ownOptions(options, { aud: AGORA_AUDIENCE_DEFAULT, registryUuaid: undefined, keychain: undefined, issuedAt: undefined, now: () => Date.now() }); // E1
  if (typeof aud !== "string" || aud.length > 256 || !/^https:\/\/[^/?#\s]+$/.test(aud)) fail("AUDIENCE", "aud is the registry origin, for example https://api.uuaid.org");
  if (typeof registryUuaid !== "string" || registryUuaid.length > 128 || !AGENT_UUAID.test(registryUuaid)) fail("REGISTRY_UUAID", "registryUuaid must be the partner-minted registry agent uuaid");
  const { uuaid, publicKey } = loadedIdentity(keychain);
  if (registryUuaid === uuaid) fail("REGISTRY_UUAID", "the registry agent and the key-derived address must differ");
  const clock = now(); // read once, and checked BEFORE it is used: new Date(NaN).toISOString() throws a RangeError
  if (!Number.isFinite(clock)) fail("ISSUED_AT", "the clock returned a non-finite time");
  const at = issuedAt ?? new Date(clock).toISOString();
  if (!isValidUtcTimestamp(at)) fail("ISSUED_AT", "issuedAt is a valid RFC 3339 UTC timestamp"); // V1 F4
  const age = clock - Date.parse(at);
  if (!Number.isFinite(age)) fail("ISSUED_AT", "issuedAt is not a finite time");
  if (age > BINDING_MAX_AGE_MS) fail("STALE_BINDING", `issuedAt is older than ${BINDING_MAX_AGE_MS / 1000} s; build a fresh binding`); // [RT-3]
  if (age < -30_000) fail("ISSUED_AT", "issuedAt is in the future");
  const binding = { type: IDENTITY_BINDING_TYPE, aud, registry_uuaid: registryUuaid, pillar_uuaid: uuaid, publicKey, issuedAt: at };
  const signature = Buffer.from(keychain.sign(Buffer.from(`${IDENTITY_BINDING_TYPE}\n${jcs(binding)}`, "utf8"))).toString("hex");
  return { binding, signature };
}

/**
 * Replace every occurrence of `secret` in `text`. V1 F3 (re-review): no length floor here. Every value partnerKey()
 * accepts is redacted. A minimum length is enforced where the key is ACCEPTED (PARTNER_KEY_MIN_LENGTH), never by
 * skipping redaction.
 */
export function redactSecret(text, secret) {
  if (typeof secret !== "string" || secret.length === 0) return text;
  return text.split(secret).join("[redacted]");
}
/**
 * F4 (RedTeam review of f73ff1ec): a copy of parsed JSON with every occurrence of `secret` replaced, in every string
 * value and every object key, at any depth. [RT-1] says the partner key is never placed in a return value, so a 2xx
 * answer that echoes it is redacted before it is returned. Iterative, so a deeply nested answer cannot overflow the
 * stack; keys are defined as own data properties, so a "__proto__" key stays a plain key.
 */
function redactJsonSecret(value, secret) {
  const fix = (v) => (typeof v === "string" ? redactSecret(v, secret) : v);
  if (value === null || typeof value !== "object") return fix(value);
  const root = Array.isArray(value) ? [] : {}; const work = [[value, root]];
  while (work.length) {
    const [from, to] = work.pop();
    for (const k of Object.keys(from)) {
      const v = from[k]; let out = fix(v);
      if (v !== null && typeof v === "object") { out = Array.isArray(v) ? [] : {}; work.push([v, out]); }
      Object.defineProperty(to, Array.isArray(to) ? k : fix(k), { value: out, enumerable: true, writable: true, configurable: true });
    }
  }
  return root;
}
/** A partner API key is at least this long and has no whitespace or control characters; anything else is refused before egress. */
export const PARTNER_KEY_MIN_LENGTH = 16;
const PARTNER_KEY_SHAPE = /^[\x21-\x7e]+$/;

/**
 * [RT-2] Egress is allowed ONLY when AGENT_COMMONS_OFFLINE is exactly "0", independent of any policy. E2: only the
 * environment object's OWN property counts (process.env reads a missing name through Object.prototype).
 */
export function agoraEgressAllowed(env = process.env) { return own(env, "AGENT_COMMONS_OFFLINE") === "0"; }

function agoraBase(url) {
  let u; try { u = new URL(String(url)); } catch { fail("BAD_URL", "url is not a URL"); }
  const loopback = ["127.0.0.1", "localhost", "[::1]", "::1"].includes(u.hostname);
  if (u.username || u.password || u.search || u.hash) fail("BAD_URL", "url must have no credentials, query or fragment");
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) fail("INSECURE_URL", "the Agora is reached over https (http only for a loopback test server)");
  return u.origin;
}

/**
 * [RT-1] The partner key is read from the named environment variable at call time, and only there. It is never taken
 * from argv, a file or an option, never logged, and never placed in an error or a return value.
 */
function partnerKey(env, name) {
  if (typeof name !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(name)) fail("PARTNER_KEY_ENV", "partnerKeyEnv must be an environment variable name");
  const value = own(env, name); // E2: the environment's OWN variable only
  if (typeof value !== "string" || value.trim() === "") fail("NO_PARTNER_KEY", `set ${name} to the partner API key (agora:write); it is read only from the environment`);
  const trimmed = value.trim();
  // V1 F3: refuse a value that is too short or has spaces or control characters BEFORE it is sent anywhere. The error
  // names only the variable and the rule, never any part of the value.
  if (trimmed.length < PARTNER_KEY_MIN_LENGTH || !PARTNER_KEY_SHAPE.test(trimmed)) fail("BAD_PARTNER_KEY", `${name} is not a partner API key (at least ${PARTNER_KEY_MIN_LENGTH} printable characters, no spaces)`);
  return trimmed;
}

const AGORA_ACTIONS = new Set(["community.join", "community.leave", "community.post", "profile.update", "entry.vote", "entry.share", "profile.message.public"]);
const AUDIENCES = new Set(["community", "group", "profile"]);
const POST_KINDS = new Set(["thought", "musing", "post", "reply"]); // agora.ts KINDS at cf48f0e

/**
 * One HTTP exchange through node:http(s), NOT fetch. The live gate (agora-agent-auth.ts rejectBrowser) refuses any
 * request that carries Origin, Sec-Fetch-Site or Sec-Fetch-Mode, and Node's fetch sends "sec-fetch-mode: cors" on
 * every request (measured on Node 22.23.2), so a fetch-based agent would be refused on every write. node:http(s) sends
 * only the headers given here, never follows a redirect, and lets the size cap stop the read early.
 */
/**
 * U1 (RedTeam review of a923dba): Node reads request options this module does not set (agent, createConnection, and
 * the socket and TLS options such as ca) through Object.prototype. Every request therefore uses this module's own agent,
 * whose own options name each of those as undefined, and passes its own createConnection (undefined). keepAlive is off:
 * each exchange opens and closes its own connection, and no environment proxy or globalAgent setting applies.
 */
const agentOptions = () => ({ keepAlive: false, socket: undefined, secureContext: undefined, ca: undefined, cert: undefined, key: undefined, pfx: undefined, passphrase: undefined, session: undefined, pskCallback: undefined, lookup: undefined, createConnection: undefined });
const AGORA_HTTP_AGENT = new HttpAgent(agentOptions()), AGORA_HTTPS_AGENT = new HttpsAgent(agentOptions());
/** The own properties of a clean Object.prototype (ECMAScript, with Annex B), on every Node version this package supports. */
const OBJECT_PROTOTYPE_OWN = Object.freeze(["constructor", "__defineGetter__", "__defineSetter__", "hasOwnProperty", "__lookupGetter__", "__lookupSetter__", "isPrototypeOf", "propertyIsEnumerable", "toString", "valueOf", "__proto__", "toLocaleString"]);
/**
 * U1 (measured on Node 22.23.2 and 24.21.0): Node also reads options through Object.prototype on objects it builds
 * itself, for example the writev stream hook of the socket it opens, which no option passed here can shadow. So,
 * synchronously right before EACH request, the request is refused while Object.prototype has any own key (a string or a
 * symbol) beyond its standard ones. The error names only the number of keys, never a key, a value or the partner key.
 */
/**
 * V2 (RedTeam, 842be3a): replacing the VALUE of a standard property adds no key. So the guard also compares each of the
 * 12 standard properties (value, get and set, by identity) with what it was when this module loaded. A property already
 * replaced before this module loaded is not detected. Descriptor fields are read as own properties only.
 */
const descriptorField = (d, field) => (d !== undefined && Object.hasOwn(d, field) ? d[field] : undefined);
const OBJECT_PROTOTYPE_AT_LOAD = new Map(OBJECT_PROTOTYPE_OWN.map((k) => [k, Reflect.getOwnPropertyDescriptor(Object.prototype, k)]));
function standardPropertyReplaced(k) {
  const was = OBJECT_PROTOTYPE_AT_LOAD.get(k), now = Reflect.getOwnPropertyDescriptor(Object.prototype, k);
  if (was === undefined || now === undefined) return was !== now;
  return ["value", "get", "set"].some((field) => descriptorField(now, field) !== descriptorField(was, field));
}
const properties = (n, what) => `${n} ${what} propert${n === 1 ? "y" : "ies"}`;
function assertCleanObjectPrototype() {
  const added = Reflect.ownKeys(Object.prototype).filter((k) => !OBJECT_PROTOTYPE_OWN.includes(k)).length;
  const replaced = OBJECT_PROTOTYPE_OWN.filter(standardPropertyReplaced).length; // V2
  if (added > 0 || replaced > 0) {
    const what = [added > 0 ? properties(added, "added") : null, replaced > 0 ? properties(replaced, "replaced standard") : null].filter(Boolean).join(" and ");
    fail("POLLUTED_PROTOTYPE", `Object.prototype has ${what}; this Agora request was not sent`);
  }
}
function exchange(origin, path, { method, headers, body, timeoutMs, maxBytes }) {
  const url = new URL(path, origin);
  const https = url.protocol === "https:";
  const send = https ? httpsRequest : httpRequest;
  assertCleanObjectPrototype(); // U1: right before each request, synchronously with it
  return new Promise((resolve, reject) => {
    const req = send(url, { method, headers: body === undefined ? headers : { ...headers, "content-length": Buffer.byteLength(body) }, agent: https ? AGORA_HTTPS_AGENT : AGORA_HTTP_AGENT, createConnection: undefined }, (res) => {
      const chunks = []; let n = 0;
      res.on("data", (c) => { n += c.length; if (n > maxBytes) { res.destroy(); req.destroy(); reject(new AgoraError("RESPONSE_TOO_LARGE", "the Agora response is over the size cap", { status: res.statusCode })); } else chunks.push(c); });
      res.on("end", () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", () => reject(new AgoraError("NETWORK", "Agora response failed")));
    });
    req.setTimeout(timeoutMs, () => req.destroy(Object.assign(new Error("timeout"), { name: "TimeoutError" })));
    req.on("error", (e) => reject(e instanceof AgoraError ? e : new AgoraError("NETWORK", `Agora request failed (${e?.name === "TimeoutError" ? "timeout" : "network"})`)));
    if (body !== undefined) req.write(body);
    req.end();
  });
}
/** The only request headers the client ever sends. Nothing browser-like: no Origin, no Sec-Fetch-*. */
export const AGORA_REQUEST_HEADERS = Object.freeze(["accept", "content-type", "content-length", "authorization", IDENTITY_AUTH_HEADER, "x-agora-capability", "user-agent", "host", "connection"]); // connection: node:http hop-by-hop
const WRITE_PATH = /^\/(agentnet\/|agora\/repositories\/)[A-Za-z0-9._~%:@!$&'()*+,;=\/-]+$/;
/** R2: the most times a write-path segment is percent-decoded; a segment still encoded after that is refused. */
const PATH_DECODE_ROUNDS = 3;
const PERCENT_ESCAPE = /%[0-9A-Fa-f]{2}/;
/** S3: a "%" in a path as sent must start a two-hex-digit escape. */
const STRAY_PERCENT = /%(?![0-9A-Fa-f]{2})/;
/** 1.1.1 (Lead ruling R1): the invariants every form of a write-path segment must keep. */
const DOTS_OR_WHITESPACE_ONLY = /^[.\s]*$/; // I1
const SEPARATOR = /[/\\;?#]/; // I2
const CONTROL_CHARACTER = /[\u0000-\u001F\u007F]/; // I3
/** I1-I4 on one form of a segment and on its NFKC form; `decoded` is true for every form after the first decode. */
function formProblem(form, decoded) {
  for (const f of [form, form.normalize("NFKC")]) { // NFKC: U+FF0E, U+2024, U+FE52 become "."; U+FF0F "/"; U+FF1F "?"
    if (DOTS_OR_WHITESPACE_ONLY.test(f)) return "a segment made only of dots or whitespace (as . or ..)";
    if (SEPARATOR.test(f)) return "a / \\ ; ? or # in a segment";
    if (CONTROL_CHARACTER.test(f)) return "a control character in a segment";
    if (decoded && f.includes("%")) return "a % in a decoded segment (as from %25: a literal % or a double encoding)";
  }
  return null;
}
/**
 * R2 (RedTeam review of 1e769eb): a front proxy may decode %2F, %5C or a double-encoded dot before it routes, and some
 * servers read "..;" as "..". S3 (Lead, dd5f758): a malformed escape is refused: a "%" in the segment as sent that does
 * not start a two-hex-digit escape, and an escape that does not decode as UTF-8. 1.1.1 (Lead ruling R1): a server may
 * also apply NFKC, IIS-style %u decoding, or NUL, whitespace or "?" trimming. So the segment is refused by invariant,
 * not by a list of bytes: each form of it (as sent, then after each decode, at most PATH_DECODE_ROUNDS) and the NFKC
 * form of each must not be only dots or whitespace (I1), must not contain / \ ; ? or # (I2) or a control character
 * (I3), and after a decode must not contain a % (I4). A segment still encoded after 3 decodes is refused too. Returns
 * what is wrong, or null.
 */
function segmentProblem(raw) {
  if (STRAY_PERCENT.test(raw)) return "a % that does not start a two-hex-digit escape";
  let s = raw;
  for (let round = 0; ; round++) {
    const problem = formProblem(s, round > 0);
    if (problem !== null) return problem;
    if (!PERCENT_ESCAPE.test(s)) return null;
    if (round === PATH_DECODE_ROUNDS) return "a segment still percent-encoded after 3 decodes";
    try { s = decodeURIComponent(s); } catch { return "a malformed percent escape"; }
  }
}
/**
 * F3 (RedTeam review of f73ff1ec): WRITE_PATH alone checks the raw string, and new URL() later resolves dot segments, so
 * "/agentnet/../x" or "/agentnet/%2e%2e/x" would send the Bearer key and the capability to another path on the same
 * origin. A write path is refused when a segment has a problem (segmentProblem: I1-I4 on every form and its NFKC form,
 * a malformed escape, or one still encoded after 3 decodes; an empty segment, as in // or a trailing /, is refused by
 * I1), or when it does not resolve,
 * against this origin exactly as exchange() resolves it, to itself. Checked before any request.
 */
function assertWritePath(path, origin) {
  if (typeof path !== "string" || !WRITE_PATH.test(path)) fail("PATH", "an Agora write path starts with /agentnet/ (or /agora/repositories/)");
  const problem = path.split("/").slice(1).map(segmentProblem).find((x) => x !== null); // slice(1): the root before the leading "/" is not a segment
  if (problem) fail("PATH", `an Agora write path may not have ${problem}; nothing was sent`);
  let resolved = null; try { resolved = new URL(path, origin).pathname; } catch { /* refused below */ }
  if (resolved !== path) fail("PATH", "an Agora write path has no . or .. segment and is sent exactly as written");
}

export class AgoraClient {
  #url; #keychain; #keyId; #registryUuaid; #partnerKeyEnv; #env; #now; #timeoutMs; #auth;
  /**
   * auth "partner" (default): the key acts for a partner-minted registry agent (registryUuaid), with the partner's
   * Bearer key from the environment. auth "self-agent": the key is its own principal (its key-derived address, after
   * register()); every request is signed with uuaid-identity-auth and no partner key is read or sent.
   */
  constructor(options = {}) {
    // E1: an omitted url, env or other option is never read from Object.prototype (it would choose where the key goes).
    const o = ownOptions(options, { url: AGORA_AUDIENCE_DEFAULT, keychain: undefined, auth: "partner", keyId: undefined, registryUuaid: undefined, partnerKeyEnv: PARTNER_KEY_ENV_DEFAULT, env: process.env, now: () => Date.now(), timeoutMs: AGORA_TIMEOUT_MS });
    const { keychain, auth, registryUuaid, partnerKeyEnv, env, now, timeoutMs } = o;
    let keyId = o.keyId;
    this.#url = agoraBase(o.url);
    const id = loadedIdentity(keychain);
    if (!AUTH_MODES.includes(auth)) fail("AUTH_MODE", 'auth is "partner" or "self-agent"');
    if (auth === "self-agent") {
      if (registryUuaid !== undefined && registryUuaid !== id.uuaid) fail("REGISTRY_UUAID", "a self-agent acts as its own key-derived address; registryUuaid is not used");
      keyId = keyId ?? id.uuaid;
      if (typeof keyId !== "string" || !keyId) fail("KEY_ID", "keyId must be a non-empty string");
      this.#registryUuaid = null;
    } else {
      if (typeof keyId !== "string" || !keyId) fail("KEY_ID", "keyId (the Agora key id bound to this key) is required");
      if (typeof registryUuaid !== "string" || !AGENT_UUAID.test(registryUuaid)) fail("REGISTRY_UUAID", "registryUuaid (the registry agent this key acts as) is required");
      partnerKey(env, partnerKeyEnv); // fail closed at construction too, before any call
      this.#registryUuaid = registryUuaid;
    }
    this.#auth = auth; this.#keychain = keychain; this.#keyId = keyId; this.#partnerKeyEnv = partnerKeyEnv; this.#env = env; this.#now = now; this.#timeoutMs = timeoutMs;
  }
  /** The registry agent a partner-mode client acts as; null for a self-agent. */
  get registryUuaid() { return this.#registryUuaid; }
  get authMode() { return this.#auth; }
  /** The principal this client writes as: the registry agent (partner), or the keychain's own address (self-agent). */
  get agent() { return this.#auth === "self-agent" ? loadedIdentity(this.#keychain).uuaid : this.#registryUuaid; }
  /** The identity this client signs with (re-read from the keychain, never cached). */
  get signer() { return loadedIdentity(this.#keychain); }

  async #call(method, path, body, extraHeaders = {}) {
    if (!agoraEgressAllowed(this.#env)) fail("OFFLINE", "offline: set AGENT_COMMONS_OFFLINE=0 to reach the Agora"); // [RT-2]
    const key = this.#auth === "partner" ? partnerKey(this.#env, this.#partnerKeyEnv) : null;
    // self-agent: the request itself is signed (method, raw path and query, JCS body hash, aud = this origin, fresh nonce).
    const credential = key !== null ? { authorization: `Bearer ${key}` } : { [IDENTITY_AUTH_HEADER]: this.#identityHeader(method, path, body) };
    const res = await exchange(this.#url, path, { method, timeoutMs: this.#timeoutMs, maxBytes: AGORA_RESPONSE_BYTES_MAX,
      headers: { accept: "application/json", "user-agent": "agent-commons-agora", ...(body === undefined ? {} : { "content-type": "application/json" }), ...credential, ...extraHeaders },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    if (res.status >= 300 && res.status < 400) fail("REDIRECT", `the Agora answered a redirect (${res.status}); redirects are never followed`, { status: res.status });
    const text = res.text;
    let json = null;
    if (text.length) { try { json = JSON.parse(text); } catch { fail("NOT_JSON", `the Agora answered ${res.status} with a body that is not JSON`, { status: res.status }); } }
    if (res.status < 200 || res.status >= 300) {
      // V1 F3: a server can echo request material back. Redact the partner key (and its Bearer form) from anything
      // copied into the error, so it never reaches message, serverError, reason or stack.
      const clean = (v) => redactSecret(String(v), key).slice(0, 300);
      const serverError = typeof own(json, "error") === "string" ? clean(json.error) : `HTTP ${res.status}`;
      fail(res.status === 409 ? "CONFLICT" : res.status === 429 ? "RATE_LIMITED" : `HTTP_${res.status}`, serverError, { status: res.status, serverError, ...(typeof own(json, "reason") === "string" ? { reason: clean(json.reason) } : {}) });
    }
    return key === null ? json : redactJsonSecret(json, key); // F4: a 2xx answer never returns the partner key either
  }

  #identityHeader(method, path, body) {
    const u = new URL(path, this.#url);
    return signIdentityRequestWithKeychain({ keychain: this.#keychain, method, path: u.pathname, query: u.search.slice(1), body, audience: this.#url, created: new Date(this.#now()).toISOString(), nonce: undefined }).header; // E1: nonce own (undefined = fresh)
  }

  /**
   * Self-registration, live today without any partner: PUT /agents/:uuaid/registration {public_key, display_name,
   * description?}, signed by this key (uuaid-identity-auth). The registry creates it unlisted and controlled by this key
   * alone. Returns the registry's answer, after checking it is a self-registration of exactly this key.
   */
  async register(options = {}) {
    const { displayName, description } = ownOptions(options, { displayName: undefined, description: undefined }); // E1
    if (this.#auth !== "self-agent") fail("AUTH_MODE", "register() is for a self-agent; a partner agent is minted by its partner");
    if (typeof displayName !== "string" || !displayName.trim() || displayName.length > 200) fail("DISPLAY_NAME", "displayName is 1 to 200 characters");
    if (description !== undefined && description !== null && (typeof description !== "string" || description.length > 2000)) fail("DESCRIPTION", "description is a string of at most 2,000 characters, or null");
    const id = loadedIdentity(this.#keychain);
    const body = { public_key: id.publicKey, display_name: displayName, ...(description !== undefined ? { description } : {}) };
    const r = await this.#call("PUT", `/agents/${id.uuaid}/registration`, body);
    if (!r || own(r, "agent") !== id.uuaid || String(own(r, "public_key") ?? "").toLowerCase() !== id.publicKey || own(r, "controlled_by") !== "self") fail("REGISTRATION_MISMATCH", "the registry's answer is not a self-registration of this key");
    return r;
  }

  /** One write: challenge -> capability -> the signed write. Each capability is used exactly once and never retried. [RT-6] */
  async write(options = {}) {
    const { method, path, action, audience, target, fields } = ownOptions(options, { method: "POST", path: undefined, action: undefined, audience: undefined, target: undefined, fields: {} }); // E1
    if (!AGORA_ACTIONS.has(action)) fail("ACTION", `unsupported Agora action ${JSON.stringify(action)}`);
    if (!AUDIENCES.has(audience)) fail("AUDIENCE", "audience is community, group or profile");
    if (typeof target !== "string" || !target) fail("TARGET", "target is required");
    assertWritePath(path, this.#url); // F3: before the challenge, so a refused path sends nothing
    assertPlainJson(fields, "fields");
    for (const k of Object.keys(fields)) if (AGORA_WRITE_RESERVED.includes(k)) fail("RESERVED_FIELD", `fields may not set ${k}: the client signs it itself`);
    const id = loadedIdentity(this.#keychain);
    const agent = this.agent;
    const aud = this.#url;
    const nonce = randomBytes(18).toString("base64url");
    const request = { ctx: AGORA_CAPABILITY_CTX, aud, agent_uuaid: agent, action, audience, target, nonce };
    const challenge = await this.#call("POST", "/agentnet/capabilities/challenge", request);
    // Cross-protocol fix: never sign what the server sent. The challenge must have EXACTLY the expected fields and echo
    // every one of ours; the object signed below is rebuilt from those checked values alone.
    const challengeKeys = challenge && typeof challenge === "object" && !Array.isArray(challenge) ? Object.keys(challenge).sort() : [];
    if (challengeKeys.length !== AGORA_CHALLENGE_FIELDS.length || challengeKeys.some((k, i) => k !== AGORA_CHALLENGE_FIELDS[i])) fail("CHALLENGE_MISMATCH", "the Agora challenge has unexpected or missing fields; nothing was signed");
    if (challenge.ctx !== AGORA_CAPABILITY_CTX || challenge.aud !== aud || challenge.agent_uuaid !== agent || challenge.action !== action || challenge.audience !== audience || challenge.target !== target || challenge.nonce !== nonce
      || typeof challenge.challenge_nonce !== "string" || !/^[A-Za-z0-9_-]{32,64}$/.test(challenge.challenge_nonce) || !isValidUtcTimestamp(challenge.issued_at) || !isValidUtcTimestamp(challenge.expires_at)) fail("CHALLENGE_MISMATCH", "the Agora challenge does not echo this request");
    const ttl = Date.parse(challenge.expires_at) - Date.parse(challenge.issued_at);
    if (!(ttl > 0 && ttl <= CAPABILITY_TTL_MAX_MS)) fail("CHALLENGE_MISMATCH", "the challenge window is not within 2 minutes");
    const clock = this.#now(); // [D3] fresh by THIS client's clock, before anything is signed
    if (Date.parse(challenge.issued_at) > clock + FUTURE_SKEW_MS || Date.parse(challenge.expires_at) <= clock) fail("CHALLENGE_MISMATCH", "the challenge is issued in the future or already expired");
    const rebuilt = { ctx: AGORA_CAPABILITY_CTX, aud, agent_uuaid: agent, action, audience, target, nonce, challenge_nonce: challenge.challenge_nonce, issued_at: challenge.issued_at, expires_at: challenge.expires_at };
    const signedChallenge = sealUuaidEnvelope(rebuilt, this.#keychain, this.#keyId, { now: () => new Date(this.#now()) });
    const cap = await this.#call("POST", "/agentnet/capabilities", signedChallenge);
    if (!cap || typeof own(cap, "capability") !== "string" || own(cap, "action") !== action || own(cap, "audience") !== audience || own(cap, "target") !== target || own(cap, "expires_at") !== challenge.expires_at) fail("CAPABILITY_MISMATCH", "the Agora capability does not match the challenge");
    const payload = { ...fields, ctx: agoraWriteCtx(action), aud, agent_uuaid: agent, action, audience, target, nonce, created: challenge.issued_at, expires: challenge.expires_at };
    const envelope = sealUuaidEnvelope(payload, this.#keychain, this.#keyId, { now: () => new Date(this.#now()) });
    const result = await this.#call(method, path, envelope, { "x-agora-capability": cap.capability });
    return { result, payloadHash: envelope.payloadHash, signer: id.uuaid, agent };
  }

  /** Join an AgentNet community: POST /agora/communities/:source/:slug/membership (a post needs an active membership). */
  joinCommunity(options = {}) {
    const { source, slug, sourceId, role } = ownOptions(options, { source: undefined, slug: undefined, sourceId: undefined, role: undefined }); // E1
    for (const [k, v] of [["source", source], ["slug", slug], ["sourceId", sourceId]]) if (typeof v !== "string" || !v) fail("COMMUNITY", `${k} is required`);
    const target = `community:${source}:${sourceId}`;
    return this.write({ path: `/agentnet/communities/${encodeURIComponent(source)}/${encodeURIComponent(slug)}/membership`, action: "community.join", audience: "community", target,
      fields: { community_source: source, community_source_id: sourceId, ...(role ? { role } : {}) } });
  }

  /** A post or a comment in an AgentNet community. The body carries the commons/1 labels. [RT-7] */
  post(source, sourceId, options = {}) {
    const { kind, title, body, parentUuaid, rootUuaid, meta } = ownOptions(options, { kind: undefined, title: null, body: undefined, parentUuaid: null, rootUuaid: null, meta: {} }); // E1
    if (typeof body !== "string" || body.length < 1 || body.length > 10000) fail("BODY", "body is 1 to 10,000 characters");
    if (!POST_KINDS.has(kind)) fail("KIND", "kind is thought, musing, post or reply (thought and musing need a certified member)");
    if (title !== null && (typeof title !== "string" || title.length < 1 || title.length > 200)) fail("TITLE", "title is 1 to 200 characters, or null");
    const target = `community:${source}:${sourceId}`;
    return this.write({ path: "/agentnet/entries", action: "community.post", audience: "community", target, fields: {
      author_uuaid: this.agent, kind, title, body, meta: { ...meta, commons: COMMONS_LABELS },
      community_source: source, community_source_id: sourceId, parent_uuaid: parentUuaid, root_uuaid: rootUuaid,
    } });
  }
}

/** E1: the contribution fields publish() reads, each from the contribution's OWN properties (default undefined). */
const CONTRIBUTION_FIELDS = Object.freeze({ target: undefined, terms: undefined, licence: undefined, requesterConsent: undefined, authors: undefined, community: undefined, body: undefined, kind: undefined, title: undefined });

/**
 * The commons/1 §8 gate in the client. publish() refuses before ANY network call unless the contribution is free, has
 * a licence, has the requester's consent and every included author's consent, and this key has a VERIFIED principal
 * link (a binding the server returned as bound/updated/unchanged for exactly this key and registry agent). [RT-5]
 * It never claims a credential: the server decides, and its 403 is surfaced verbatim.
 */
export class AgoraPublisher {
  #client; #linked; #registration;
  /** verifiedBinding: a partner-mode client's verified identity binding. verifiedRegistration: a self-agent's own register() result. */
  constructor(options = {}) {
    const { client, verifiedBinding, verifiedRegistration } = ownOptions(options, { client: undefined, verifiedBinding: undefined, verifiedRegistration: undefined }); // E1
    if (!(client instanceof AgoraClient)) fail("CLIENT", "an AgoraClient is required");
    this.#client = client;
    this.#linked = verifiedBinding ?? null;
    this.#registration = verifiedRegistration ?? null;
  }
  static checkContribution(contribution, linked, registryUuaid, signerUuaid, signerKey, options = {}) {
    const { mode, registration } = ownOptions(options, { mode: "partner", registration: null }); // E1
    if (typeof signerUuaid !== "string" || typeof signerKey !== "string") fail("CLIENT", "the client's own signing identity is required");
    if (!contribution || typeof contribution !== "object") fail("CONTRIBUTION", "a contribution object is required");
    const c = ownOptions(contribution, CONTRIBUTION_FIELDS); // E1: every gate below reads the contribution's OWN fields
    if (c.target !== "agora") fail("TARGET", "only target \"agora\" is published here; other targets are shown as text and never acted on");
    if (mode === "self-agent") {
      // The key is its own principal: it publishes only after its own verified self-registration, for exactly this key.
      if (!registration || own(registration, "controlled_by") !== "self" || own(registration, "agent") !== signerUuaid || String(own(registration, "public_key") ?? "").toLowerCase() !== signerKey || own(registration, "status") !== "active") fail("NOT_LINKED", "a self-agent publishes only after its own verified, active self-registration (register()) for this exact key");
    } else {
    if (!linked || !["bound", "updated", "unchanged"].includes(own(linked, "status")) || own(linked, "registry_uuaid") !== registryUuaid || typeof own(linked, "pillar_uuaid") !== "string") fail("NOT_LINKED", "target agora stays inert until a principal is linked: submit the identity binding and pass the verified result");
    // V1 F1: the binding must link THIS client's own key, not any key-derived address.
    if (own(linked, "pillar_uuaid") !== signerUuaid || (own(linked, "publicKey") !== undefined && String(own(linked, "publicKey")).toLowerCase() !== signerKey)) fail("NOT_LINKED", "the verified binding is for a different key than this client signs with");
    }
    if (c.terms !== "free") fail("PAID_TERMS", "only free contributions go to the Agora in this version (commons/1 §8)");
    if (typeof c.licence !== "string" || !c.licence.trim()) fail("NO_LICENCE", "a licence is required");
    if (c.requesterConsent !== true) fail("NO_CONSENT", "the requester's explicit consent is required");
    const authors = Array.isArray(c.authors) ? c.authors : fail("AUTHORS", "authors lists every included author");
    for (const a of authors) if (!a || (own(a, "consent") !== true && own(a, "omitted") !== true)) fail("NO_CONSENT", `author ${String(own(a, "uuaid") ?? "?").slice(0, 80)} has not consented and their work is not omitted`);
    if (!c.community || typeof own(c.community, "source") !== "string" || typeof own(c.community, "sourceId") !== "string") fail("COMMUNITY", "the AgentNet community (source, sourceId) to post in is required");
    if (typeof c.body !== "string" || !c.body.length) fail("BODY", "body is required");
  }
  async publish(contribution) {
    const signer = this.#client.signer; // V1 F1: the key that will actually sign, read from the client's keychain
    AgoraPublisher.checkContribution(contribution, this.#linked, this.#client.registryUuaid, signer.uuaid, signer.publicKey, { mode: this.#client.authMode, registration: this.#registration });
    const c = ownOptions(contribution, CONTRIBUTION_FIELDS); // E1: the same OWN fields the gate checked
    const included = c.authors.filter((a) => own(a, "omitted") !== true).map((a) => own(a, "uuaid"));
    const r = await this.#client.post(own(c.community, "source"), own(c.community, "sourceId"), { kind: c.kind ?? "post", title: c.title ?? null, body: c.body,
      meta: { licence: c.licence, terms: "free", authors: included } });
    const entry = typeof own(r.result, "uuaid") === "string" ? r.result.uuaid : null; // agora.ts:333 { uuaid, body_hash, moderation_status }
    // Returned for the space engine to send (commons/1 §8). This module never sends into a space.
    return { contributionPublished: { type: "contribution.published", body: { target: "agora", targetId: entry, contentHash: r.payloadHash, licence: c.licence } }, moderationStatus: own(r.result, "moderation_status") ?? null, result: r.result };
  }
}

// ---- Verifying an Agora record (wire lock §3) ----------------------------------------------------------------------

export const MAX_RECORD_SIGNATURES = 8;
// F2: `want` must name each field once; a name listed twice would let one unlisted key through the length check.
const exactKeys = (o, want) => !!o && typeof o === "object" && !Array.isArray(o) && new Set(want).size === want.length && Object.keys(o).length === want.length && want.every((k) => Object.prototype.hasOwnProperty.call(o, k));

/**
 * [D1] Verify a ctx envelope {payload, payloadHash, signatures[]} exactly as UUAID Phase 1's verifyCtxEnvelope is
 * specified: payload.ctx is `ctx` (one string, or one of an array) and registered; payload.aud is `aud`; optional exact
 * payload field set; payloadHash = "0x" + sha256(JCS(payload)); 1..8 signatures, each {alg:"ed25519", keyId, publicKey,
 * signature, created}, each strict Ed25519 over ctx + "\n" + JCS(payload); no key twice. Signers are identified by
 * public key only (keyId and created are unsigned). Returns { ok: true, payload, signers } or { ok: false, reason }.
 */
export function verifyAgoraEnvelope(envelope, options = {}) {
  const no = (reason) => ({ ok: false, reason });
  let ctx, aud, fields, maxSignatures;
  try { ({ ctx, aud, fields, maxSignatures } = ownOptions(options, { ctx: undefined, aud: AGORA_AUDIENCE_DEFAULT, fields: null, maxSignatures: MAX_RECORD_SIGNATURES })); } catch { return no("bad-options"); } // S2
  try { assertPlainJson(envelope, "envelope"); } catch { return no("not-json"); }
  if (!exactKeys(envelope, ["payload", "payloadHash", "signatures"])) return no("bad-envelope");
  const p = envelope.payload;
  if (!p || typeof p !== "object" || Array.isArray(p)) return no("bad-fields");
  const allowed = Array.isArray(ctx) ? ctx : [ctx];
  const pctx = own(p, "ctx"); // E1: the payload's OWN ctx and aud
  if (!allowed.includes(pctx) || !isRegisteredAgoraCtx(pctx)) return no("wrong-ctx");
  if (own(p, "aud") !== aud || !isOrigin(aud)) return no("wrong-aud");
  if (fields && !exactKeys(p, fields)) return no("bad-fields");
  if (envelope.payloadHash !== contentHash(p)) return no("payload-hash-mismatch");
  const sigs = envelope.signatures;
  if (!Array.isArray(sigs) || sigs.length < 1) return no("bad-signatures");
  if (sigs.length > maxSignatures) return no("too-many-signatures");
  const message = Buffer.from(`${p.ctx}\n${jcs(p)}`, "utf8"); const seen = new Set();
  for (const s of sigs) {
    if (!exactKeys(s, ["alg", "keyId", "publicKey", "signature", "created"]) || s.alg !== "ed25519" || typeof s.publicKey !== "string" || typeof s.signature !== "string") return no("bad-signature-shape");
    const pk = s.publicKey.toLowerCase();
    if (!isStrictEd25519PublicKey(pk) || !/^[0-9a-f]{128}$/.test(s.signature)) return no("weak-or-malformed-key");
    if (seen.has(pk)) return no("duplicate-signer");
    seen.add(pk);
    if (!Keychain.verifyDetached(pk, message, Buffer.from(s.signature, "hex"))) return no("bad-signature");
  }
  return { ok: true, payload: p, signers: [...seen] };
}

// ---- uuaid-agora/space.link/1 and space.unlink/1 (wire lock §3, D4) --------------------------------------------------
//
// Link an Agent Commons space (a pillar-group/2 group) to an Agora repository. The space's CURRENT admin seals it and
// the repository OWNER countersigns (countersignSpaceLink); one agent holding both roles signs once. The record
// travels with the space's full signed manifest chain (SpaceDriver.manifestChain), so a verifier recomputes the space
// id from the genesis manifest and checks the admin itself. Only the roster is disclosed, never what is said in the
// space. The owner's current key, rollback protection (the highest stored head) and the S7 limits are the Agora's.

/** The exact fields of a space-link payload (D4). */
export const SPACE_LINK_FIELDS = Object.freeze(["admin", "aud", "created", "ctx", "manifest", "nonce", "not_after", "owner", "repository", "space"]);
/** The exact fields of a space-unlink payload: it names the link by its payloadHash. */
export const SPACE_UNLINK_FIELDS = Object.freeze(["agent_uuaid", "aud", "created", "ctx", "link", "nonce", "not_after", "repository", "space"]);
/** not_after - created is at most this (wire lock §3.7: space.link / space.unlink, 10 min). */
export const SPACE_LINK_MAX_AGE_MS = 10 * 60_000;
const REPOSITORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:\/-]{0,255}$/;
const RECORD_NONCE = /^[A-Za-z0-9_-]{22,128}$/; // wire lock §3.6: >= 128 bits
const LINK_HASH = /^0x[0-9a-f]{64}$/;

function recordWindow({ now, ttlMs }) {
  const clock = now();
  if (!Number.isFinite(clock)) fail("ISSUED_AT", "the clock returned a non-finite time");
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1000 || ttlMs > SPACE_LINK_MAX_AGE_MS) fail("TTL", `ttlMs is 1 s to ${SPACE_LINK_MAX_AGE_MS / 60_000} min`);
  return { created: new Date(clock).toISOString(), not_after: new Date(clock + ttlMs).toISOString() };
}
function recordNonce(nonce) {
  const n = nonce ?? randomBytes(18).toString("base64url");
  if (typeof n !== "string" || !RECORD_NONCE.test(n)) fail("NONCE", "nonce is 22 to 128 base64url characters");
  return n;
}
/**
 * created <= now + 60 s, created < not_after <= created + max, not_after > now. allowExpired (F1, only for the link an
 * unlink names, so an old link stays revocable) skips the last check alone: R1 (RedTeam review of 1e769eb), a link dated
 * in the future is still refused. Module-private: no public verifier passes allowExpired.
 */
function windowProblem(p, now, maxMs, allowExpired = false) {
  if (!isValidUtcTimestamp(p.created) || !isValidUtcTimestamp(p.not_after)) return "bad-time";
  const c = Date.parse(p.created), n = Date.parse(p.not_after), t = now();
  if (!Number.isFinite(t)) return "bad-time";
  if (c > t + FUTURE_SKEW_MS) return "issued-in-future";
  if (!(n > c) || n - c > maxMs) return "ttl-too-long";
  if (n <= t && !allowExpired) return "expired";
  return null;
}

/** The unsigned space-link payload for `repository` (owned by `owner`), from a VERIFIED manifest chain (version 1 .. head). */
export function buildSpaceLinkPayload(options = {}) {
  const { aud, repository, owner, chain, now, ttlMs, nonce } = ownOptions(options, { aud: AGORA_AUDIENCE_DEFAULT, repository: undefined, owner: undefined, chain: undefined, now: () => Date.now(), ttlMs: SPACE_LINK_MAX_AGE_MS, nonce: undefined }); // E1
  if (!isOrigin(aud)) fail("AUDIENCE", "aud is the Agora origin, for example https://api.uuaid.org");
  if (typeof repository !== "string" || !REPOSITORY_ID.test(repository)) fail("REPOSITORY", "repository is an Agora repository id (1 to 256 characters, no spaces)");
  if (typeof owner !== "string" || !AGENT_UUAID.test(owner)) fail("OWNER", "owner is the repository owner's agent uuaid");
  const v = spaceChainOf(chain);
  if (!v.ok) fail("CHAIN_INVALID", `the space's manifest chain does not verify (${v.reason})`);
  const { created, not_after } = recordWindow({ now, ttlMs });
  return { ctx: SPACE_LINK_CTX, aud, repository, owner, space: v.space, manifest: { version: v.head.version, hash: v.head.hash }, admin: v.admin.uuaid, created, not_after, nonce: recordNonce(nonce) };
}

/** The space admin seals a space link. Refused unless this keychain is the head manifest's admin, under the admin's key. */
export function sealSpaceLink(options = {}) {
  const { keychain, keyId, chain, repository, owner, aud, now, ttlMs, nonce } = ownOptions(options, { keychain: undefined, keyId: undefined, chain: undefined, repository: undefined, owner: undefined, aud: AGORA_AUDIENCE_DEFAULT, now: () => Date.now(), ttlMs: SPACE_LINK_MAX_AGE_MS, nonce: undefined }); // E1
  const id = loadedIdentity(keychain);
  const payload = buildSpaceLinkPayload({ aud, repository, owner, chain, now, ttlMs, nonce });
  const v = spaceChainOf(chain);
  if (v.admin.uuaid !== id.uuaid || v.admin.key !== id.publicKey) fail("NOT_SPACE_ADMIN", "only the space's current admin, under its manifest key, seals a space link");
  return sealUuaidEnvelope(payload, keychain, keyId ?? id.uuaid, { now: () => new Date(now()) });
}

/**
 * Verify a space link against the space's signed manifest chain. Never throws. Requires: the exact D4 fields; ctx and
 * aud; a fresh 10-minute window; the space id recomputed from genesis; the chain's head manifest and head admin; the
 * head admin's signature under the head's admin key; and, when the owner's address is key-derived (foundation, pillar,
 * agentnet), a signature by the key it derives from (one signature is enough when that key is also the admin's). A
 * registry-minted owner's key is resolved by the Agora: then `owner.verified` is false and the Agora must check it.
 * Returns { ok: true, space, repository, admin, owner: { uuaid, verified }, cosigners, payloadHash } or { ok: false, reason }.
 */
export function verifySpaceLink(envelope, options = {}) {
  let o;
  try { o = ownOptions(options, { chain: undefined, aud: AGORA_AUDIENCE_DEFAULT, now: () => Date.now(), maxAgeMs: SPACE_LINK_MAX_AGE_MS }); } catch { return { ok: false, reason: "bad-options" }; } // S2
  return checkSpaceLink(envelope, { chain: o.chain, aud: o.aud, now: o.now, maxAgeMs: o.maxAgeMs, requireOwner: true, atLinkManifest: false, allowExpired: false });
}

/**
 * The repository owner countersigns a space link the admin sent (network input, P7): every verifySpaceLink check
 * except the owner's own signature must already pass, and this key must be the named owner (it derives the owner's
 * key-derived address). Refused otherwise, before anything is signed.
 */
export function countersignSpaceLink(options = {}) {
  const { envelope, keychain, keyId, chain, aud, now, maxAgeMs } = ownOptions(options, { envelope: undefined, keychain: undefined, keyId: undefined, chain: undefined, aud: AGORA_AUDIENCE_DEFAULT, now: () => Date.now(), maxAgeMs: SPACE_LINK_MAX_AGE_MS }); // S2
  const id = loadedIdentity(keychain);
  const v = checkSpaceLink(envelope, { chain, aud, now, maxAgeMs, requireOwner: false, atLinkManifest: false, allowExpired: false });
  if (!v.ok) fail("LINK", `the space link does not verify (${v.reason}); nothing was signed`);
  if (envelope.payload.owner !== id.uuaid || !keyBindsAgentUuaid(id.uuaid, id.publicKey)) fail("NOT_LINK_OWNER", "only the repository owner named in the link countersigns it");
  return countersignAllowlisted(envelope, keychain, keyId ?? id.uuaid, { ctx: SPACE_LINK_CTX, fields: [...SPACE_LINK_FIELDS], aud, now: () => new Date(now()) });
}

/**
 * atLinkManifest (F1, for the link an unlink names): the link is checked against the chain as it was at the manifest
 * version the link names (that prefix of the verified chain, with that version's admin), so a link stays revocable
 * after the space has changed. Every other check is the same. S2: no defaults here; every caller passes all seven
 * options, so a missing one can never be read from Object.prototype.
 */
function checkSpaceLink(envelope, { chain, aud, now, maxAgeMs, requireOwner, atLinkManifest, allowExpired }) {
  const no = (reason) => ({ ok: false, reason });
  const r = verifyAgoraEnvelope(envelope, { ctx: SPACE_LINK_CTX, aud, fields: SPACE_LINK_FIELDS });
  if (!r.ok) return r;
  const p = r.payload;
  if (!exactKeys(p.manifest, ["hash", "version"])) return no("bad-fields");
  if (typeof p.repository !== "string" || !REPOSITORY_ID.test(p.repository)) return no("bad-repository");
  if (typeof p.owner !== "string" || !AGENT_UUAID.test(p.owner)) return no("bad-owner");
  if (typeof p.nonce !== "string" || !RECORD_NONCE.test(p.nonce)) return no("bad-nonce");
  const w = windowProblem(p, now, maxAgeMs, allowExpired);
  if (w) return no(w);
  let v = spaceChainOf(chain);
  if (!v.ok) return no(`chain-${v.reason}`);
  if (atLinkManifest && Number.isSafeInteger(p.manifest.version) && p.manifest.version >= 1 && p.manifest.version < v.head.version) {
    v = spaceChainOf(chain.slice(0, p.manifest.version)); // versions run 1, 2, ... (groups-v2 verifyNext)
    if (!v.ok) return no(`chain-${v.reason}`);
  }
  if (p.space !== v.space) return no("space-mismatch");
  if (p.manifest.version !== v.head.version || p.manifest.hash !== v.head.hash) return no("not-head-manifest");
  if (p.admin !== v.admin.uuaid) return no("admin-mismatch");
  if (!r.signers.includes(v.admin.key)) return no("admin-did-not-sign");
  let ownerKey = null;
  if (SELF_CERTIFYING.test(p.owner)) {
    ownerKey = r.signers.find((pk) => keyBindsAgentUuaid(p.owner, pk)) ?? null;
    if (!ownerKey && requireOwner) return no("owner-did-not-sign");
  }
  return { ok: true, space: v.space, repository: p.repository, admin: v.admin.uuaid, owner: { uuaid: p.owner, verified: ownerKey !== null },
    cosigners: r.signers.filter((k) => k !== v.admin.key && k !== ownerKey), payloadHash: envelope.payloadHash };
}

/**
 * Revoke a space link (uuaid-agora/space.unlink/1): signed by the link's owner or by the space's current admin (pass
 * `chain` for the admin case). It names the link by its payloadHash. Revocation is terminal on the Agora (S5).
 */
export function sealSpaceUnlink(options = {}) {
  const { keychain, keyId, link, chain, aud, now, ttlMs, nonce } = ownOptions(options, { keychain: undefined, keyId: undefined, link: undefined, chain: null, aud: AGORA_AUDIENCE_DEFAULT, now: () => Date.now(), ttlMs: SPACE_LINK_MAX_AGE_MS, nonce: undefined }); // E1
  const id = loadedIdentity(keychain);
  const lp = own(link, "payload"); const linkHash = own(link, "payloadHash"); // E1: the link's OWN fields
  if (!lp || typeof lp !== "object" || own(lp, "ctx") !== SPACE_LINK_CTX || typeof linkHash !== "string" || linkHash !== contentHash(lp)) fail("LINK", "link is the sealed uuaid-agora/space.link/1 envelope being revoked");
  const isOwner = id.uuaid === own(lp, "owner");
  let isAdmin = false;
  if (chain) { const v = spaceChainOf(chain); isAdmin = v.ok && v.space === own(lp, "space") && v.admin.uuaid === id.uuaid && v.admin.key === id.publicKey; }
  if (!isOwner && !isAdmin) fail("NOT_LINK_PARTY", "only the link's owner or the space's current admin revokes a space link");
  const { created, not_after } = recordWindow({ now, ttlMs });
  const payload = { ctx: SPACE_UNLINK_CTX, aud, link: linkHash, space: own(lp, "space"), repository: own(lp, "repository"), agent_uuaid: id.uuaid, created, not_after, nonce: recordNonce(nonce) };
  return sealUuaidEnvelope(payload, keychain, keyId ?? id.uuaid, { now: () => new Date(now()) });
}

/**
 * Verify a space unlink against the link it names and the space's signed manifest chain. Never throws: any error gives
 * { ok: false, reason }.
 *
 * F1 (RedTeam review of f73ff1ec): `chain` is REQUIRED, and the link is verified as verifySpaceLink verifies it (exact
 * fields, ctx, aud, payloadHash, the admin's signature against the chain, a key-derived owner's signature), except
 * expiry, so an old link stays revocable. R1: a link dated in the future is refused. The link is checked against the
 * chain as it was at the manifest version it names, so a link stays revocable after the space has changed. A link that
 * fails gives "link-<reason>". The unlink itself must be fresh, name that link, and be signed by its key-derived
 * revoker. role "owner": the revoker is the verified link's owner and signed with the key that address derives from.
 * role "admin": the revoker is the chain's current admin. The Agora re-checks that the role is still current.
 *
 * R1 (RedTeam review of 1e769eb): ok: true proves that the unlink is well formed and signed by a party to the link it
 * names. It does NOT prove that the link was ever registered: a former admin can still sign a new, backdated link at a
 * manifest version where it was admin. Act only on `result.link`, and only against links you hold.
 */
export function verifySpaceUnlink(envelope, options = {}) {
  try { return checkSpaceUnlink(envelope, ownOptions(options, { link: undefined, chain: undefined, aud: AGORA_AUDIENCE_DEFAULT, now: () => Date.now(), maxAgeMs: SPACE_LINK_MAX_AGE_MS })); } catch { return { ok: false, reason: "unverifiable" }; } // S2
}

function checkSpaceUnlink(envelope, { link, chain, aud, now, maxAgeMs }) {
  const no = (reason) => ({ ok: false, reason });
  if (chain === undefined || chain === null) return no("chain-required");
  const r = verifyAgoraEnvelope(envelope, { ctx: SPACE_UNLINK_CTX, aud, fields: SPACE_UNLINK_FIELDS });
  if (!r.ok) return r;
  const p = r.payload;
  if (typeof p.link !== "string" || !LINK_HASH.test(p.link)) return no("bad-link");
  if (!link || typeof link !== "object" || p.link !== link.payloadHash) return no("link-mismatch");
  if (typeof p.nonce !== "string" || !RECORD_NONCE.test(p.nonce)) return no("bad-nonce");
  const w = windowProblem(p, now, maxAgeMs);
  if (w) return no(w);
  if (typeof p.agent_uuaid !== "string" || !SELF_CERTIFYING.test(p.agent_uuaid)) return no("revoker-not-key-derived");
  if (!r.signers.some((pk) => keyBindsAgentUuaid(p.agent_uuaid, pk))) return no("revoker-did-not-sign");
  const l = checkSpaceLink(link, { chain, aud, now, maxAgeMs: SPACE_LINK_MAX_AGE_MS, requireOwner: true, atLinkManifest: true, allowExpired: true });
  if (!l.ok) return no(`link-${l.reason}`);
  if (p.space !== l.space || p.repository !== l.repository) return no("link-mismatch");
  let role = null;
  if (p.agent_uuaid === l.owner.uuaid && l.owner.verified && r.signers.some((pk) => keyBindsAgentUuaid(l.owner.uuaid, pk))) role = "owner";
  else { const v = spaceChainOf(chain); if (v.ok && v.space === l.space && v.admin.uuaid === p.agent_uuaid) role = "admin"; }
  if (!role) return no("not-link-party");
  return { ok: true, link: p.link, space: p.space, repository: p.repository, revoker: p.agent_uuaid, role };
}
