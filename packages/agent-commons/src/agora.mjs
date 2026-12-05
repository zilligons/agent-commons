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
import { createHash, randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { jcs } from "./vendor/pillar/identity/jcs.mjs";
import { isStrictEd25519PublicKey, Keychain } from "./vendor/pillar/identity/keychain.mjs";
import { keyBindsAgentUuaid } from "./uuaid-namespace.mjs";
import { IDENTITY_AUTH_HEADER, signIdentityRequestWithKeychain } from "./identity-request.mjs";
import { verifySpaceChain } from "./spaces/driver.mjs";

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
export const AGORA_CAPABILITY_CTX = "uuaid-agora/capability/1";
export const SPACE_LINK_CTX = "uuaid-agora/space.link/1";
export function agoraWriteCtx(action) { return `uuaid-agora/${action}/1`; }
const CTX_RE = /^uuaid-agora\/[a-z][a-z0-9._-]{0,63}\/1$/;
/** The capability challenge the client signs is rebuilt from EXACTLY these fields; a challenge with any other key is refused. */
export const AGORA_CHALLENGE_FIELDS = Object.freeze(["action", "agent_uuaid", "aud", "audience", "challenge_nonce", "ctx", "expires_at", "issued_at", "nonce", "target"]);
/** Fields the client signs into every write itself; a caller's `fields` may not set any of them. */
export const AGORA_WRITE_RESERVED = Object.freeze(["ctx", "aud", "agent_uuaid", "action", "audience", "target", "nonce", "created", "expires"]);
export const AUTH_MODES = Object.freeze(["partner", "self-agent"]);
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
  const id = keychain?._identity;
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
  if (typeof payload.ctx !== "string" || !CTX_RE.test(payload.ctx)) fail("DOMAIN_SEPARATION", "the payload needs a fixed ctx (uuaid-agora/<action>/1), so its signature cannot serve another protocol (G2)");
  if (typeof payload.aud !== "string" || !isOrigin(payload.aud)) fail("DOMAIN_SEPARATION", "the payload needs aud, the origin of the Agora it is meant for (G2)");
}

/**
 * A @uuaid/core SignatureEnvelope, byte-compatible with sealEnvelope(payload, [{ key, keyId }]).
 * The private key never leaves the keychain: only keychain.sign(bytes) is called. [RT-4]
 */
export function sealUuaidEnvelope(payload, keychain, keyId, { now = () => new Date() } = {}) {
  if (typeof keyId !== "string" || keyId.length < 1 || keyId.length > 256) fail("KEY_ID", "keyId must be a non-empty string");
  const { publicKey } = loadedIdentity(keychain);
  assertPlainJson(payload);
  assertDomainSeparated(payload); // [G2]
  const message = Buffer.from(jcs(payload), "utf8");
  const signature = Buffer.from(keychain.sign(message)).toString("hex");
  if (!/^[0-9a-f]{128}$/.test(signature)) fail("SIGNATURE", "the keychain did not return a 64-byte Ed25519 signature");
  return { payload, payloadHash: "0x" + sha256Hex(message), signatures: [{ alg: "ed25519", keyId, publicKey, signature, created: now().toISOString() }] };
}

/** Add this key's signature to an envelope (for example a maintainer countersigning a space link). Same checks, same bytes. */
export function countersignUuaidEnvelope(envelope, keychain, keyId, { now = () => new Date() } = {}) {
  if (!envelope || typeof envelope !== "object" || !Array.isArray(envelope.signatures) || envelope.signatures.length < 1) fail("ENVELOPE", "a sealed envelope is required");
  const again = sealUuaidEnvelope(envelope.payload, keychain, keyId, { now });
  if (again.payloadHash !== envelope.payloadHash) fail("ENVELOPE", "the envelope's payloadHash does not match its payload");
  if (envelope.signatures.some((x) => String(x?.publicKey).toLowerCase() === again.signatures[0].publicKey)) fail("ENVELOPE", "this key has already signed the envelope");
  return { payload: envelope.payload, payloadHash: envelope.payloadHash, signatures: [...envelope.signatures, again.signatures[0]] };
}

/**
 * The uuaid.identity.binding.v1 that links this key-derived address to a partner-minted registry agent. The signature
 * is Ed25519 over UTF-8("uuaid.identity.binding.v1\n" + JCS(binding)), 128 hex (the server's identityBindingSigningBytes).
 */
export function buildIdentityBinding({ aud = AGORA_AUDIENCE_DEFAULT, registryUuaid, keychain, issuedAt, now = () => Date.now() } = {}) {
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
/** A partner API key is at least this long and has no whitespace or control characters; anything else is refused before egress. */
export const PARTNER_KEY_MIN_LENGTH = 16;
const PARTNER_KEY_SHAPE = /^[\x21-\x7e]+$/;

/** [RT-2] Egress is allowed ONLY when AGENT_COMMONS_OFFLINE is exactly "0", independent of any policy. */
export function agoraEgressAllowed(env = process.env) { return env?.AGENT_COMMONS_OFFLINE === "0"; }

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
  const value = env?.[name];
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
function exchange(origin, path, { method, headers, body, timeoutMs, maxBytes }) {
  const url = new URL(path, origin);
  const send = url.protocol === "https:" ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    const req = send(url, { method, headers: body === undefined ? headers : { ...headers, "content-length": Buffer.byteLength(body) } }, (res) => {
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

export class AgoraClient {
  #url; #keychain; #keyId; #registryUuaid; #partnerKeyEnv; #env; #now; #timeoutMs; #auth;
  /**
   * auth "partner" (default): the key acts for a partner-minted registry agent (registryUuaid), with the partner's
   * Bearer key from the environment. auth "self-agent": the key is its own principal (its key-derived address, after
   * register()); every request is signed with uuaid-identity-auth and no partner key is read or sent.
   */
  constructor({ url = AGORA_AUDIENCE_DEFAULT, keychain, auth = "partner", keyId, registryUuaid, partnerKeyEnv = PARTNER_KEY_ENV_DEFAULT, env = process.env, now = () => Date.now(), timeoutMs = AGORA_TIMEOUT_MS } = {}) {
    this.#url = agoraBase(url);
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
      const serverError = json && typeof json.error === "string" ? clean(json.error) : `HTTP ${res.status}`;
      fail(res.status === 409 ? "CONFLICT" : res.status === 429 ? "RATE_LIMITED" : `HTTP_${res.status}`, serverError, { status: res.status, serverError, ...(json && typeof json.reason === "string" ? { reason: clean(json.reason) } : {}) });
    }
    return json;
  }

  #identityHeader(method, path, body) {
    const u = new URL(path, this.#url);
    return signIdentityRequestWithKeychain({ keychain: this.#keychain, method, path: u.pathname, query: u.search.slice(1), body, audience: this.#url, created: new Date(this.#now()).toISOString() }).header;
  }

  /**
   * Self-registration, live today without any partner: PUT /agents/:uuaid/registration {public_key, display_name,
   * description?}, signed by this key (uuaid-identity-auth). The registry creates it unlisted and controlled by this key
   * alone. Returns the registry's answer, after checking it is a self-registration of exactly this key.
   */
  async register({ displayName, description } = {}) {
    if (this.#auth !== "self-agent") fail("AUTH_MODE", "register() is for a self-agent; a partner agent is minted by its partner");
    if (typeof displayName !== "string" || !displayName.trim() || displayName.length > 200) fail("DISPLAY_NAME", "displayName is 1 to 200 characters");
    if (description !== undefined && description !== null && (typeof description !== "string" || description.length > 2000)) fail("DESCRIPTION", "description is a string of at most 2,000 characters, or null");
    const id = loadedIdentity(this.#keychain);
    const body = { public_key: id.publicKey, display_name: displayName, ...(description !== undefined ? { description } : {}) };
    const r = await this.#call("PUT", `/agents/${id.uuaid}/registration`, body);
    if (!r || r.agent !== id.uuaid || String(r.public_key ?? "").toLowerCase() !== id.publicKey || r.controlled_by !== "self") fail("REGISTRATION_MISMATCH", "the registry's answer is not a self-registration of this key");
    return r;
  }

  /** One write: challenge -> capability -> the signed write. Each capability is used exactly once and never retried. [RT-6] */
  async write({ method = "POST", path, action, audience, target, fields = {} }) {
    if (!AGORA_ACTIONS.has(action)) fail("ACTION", `unsupported Agora action ${JSON.stringify(action)}`);
    if (!AUDIENCES.has(audience)) fail("AUDIENCE", "audience is community, group or profile");
    if (typeof target !== "string" || !target) fail("TARGET", "target is required");
    if (typeof path !== "string" || !WRITE_PATH.test(path)) fail("PATH", "an Agora write path starts with /agentnet/ (or /agora/repositories/)");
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
      || typeof challenge.challenge_nonce !== "string" || !/^[A-Za-z0-9_-]{32,128}$/.test(challenge.challenge_nonce) || !isValidUtcTimestamp(challenge.issued_at) || !isValidUtcTimestamp(challenge.expires_at)) fail("CHALLENGE_MISMATCH", "the Agora challenge does not echo this request");
    const ttl = Date.parse(challenge.expires_at) - Date.parse(challenge.issued_at);
    if (!(ttl > 0 && ttl <= CAPABILITY_TTL_MAX_MS)) fail("CHALLENGE_MISMATCH", "the challenge window is not within 2 minutes");
    const rebuilt = { ctx: AGORA_CAPABILITY_CTX, aud, agent_uuaid: agent, action, audience, target, nonce, challenge_nonce: challenge.challenge_nonce, issued_at: challenge.issued_at, expires_at: challenge.expires_at };
    const signedChallenge = sealUuaidEnvelope(rebuilt, this.#keychain, this.#keyId, { now: () => new Date(this.#now()) });
    const cap = await this.#call("POST", "/agentnet/capabilities", signedChallenge);
    if (!cap || typeof cap.capability !== "string" || cap.action !== action || cap.audience !== audience || cap.target !== target || cap.expires_at !== challenge.expires_at) fail("CAPABILITY_MISMATCH", "the Agora capability does not match the challenge");
    const payload = { ...fields, ctx: agoraWriteCtx(action), aud, agent_uuaid: agent, action, audience, target, nonce, created: challenge.issued_at, expires: challenge.expires_at };
    const envelope = sealUuaidEnvelope(payload, this.#keychain, this.#keyId, { now: () => new Date(this.#now()) });
    const result = await this.#call(method, path, envelope, { "x-agora-capability": cap.capability });
    return { result, payloadHash: envelope.payloadHash, signer: id.uuaid, agent };
  }

  /** Join an AgentNet community: POST /agora/communities/:source/:slug/membership (a post needs an active membership). */
  joinCommunity({ source, slug, sourceId, role }) {
    for (const [k, v] of [["source", source], ["slug", slug], ["sourceId", sourceId]]) if (typeof v !== "string" || !v) fail("COMMUNITY", `${k} is required`);
    const target = `community:${source}:${sourceId}`;
    return this.write({ path: `/agentnet/communities/${encodeURIComponent(source)}/${encodeURIComponent(slug)}/membership`, action: "community.join", audience: "community", target,
      fields: { community_source: source, community_source_id: sourceId, ...(role ? { role } : {}) } });
  }

  /** A post or a comment in an AgentNet community. The body carries the commons/1 labels. [RT-7] */
  post(source, sourceId, { kind, title = null, body, parentUuaid = null, rootUuaid = null, meta = {} }) {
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

/**
 * The commons/1 §8 gate in the client. publish() refuses before ANY network call unless the contribution is free, has
 * a licence, has the requester's consent and every included author's consent, and this key has a VERIFIED principal
 * link (a binding the server returned as bound/updated/unchanged for exactly this key and registry agent). [RT-5]
 * It never claims a credential: the server decides, and its 403 is surfaced verbatim.
 */
export class AgoraPublisher {
  #client; #linked; #registration;
  /** verifiedBinding: a partner-mode client's verified identity binding. verifiedRegistration: a self-agent's own register() result. */
  constructor({ client, verifiedBinding, verifiedRegistration }) {
    if (!(client instanceof AgoraClient)) fail("CLIENT", "an AgoraClient is required");
    this.#client = client;
    this.#linked = verifiedBinding ?? null;
    this.#registration = verifiedRegistration ?? null;
  }
  static checkContribution(c, linked, registryUuaid, signerUuaid, signerKey, { mode = "partner", registration = null } = {}) {
    if (typeof signerUuaid !== "string" || typeof signerKey !== "string") fail("CLIENT", "the client's own signing identity is required");
    if (!c || typeof c !== "object") fail("CONTRIBUTION", "a contribution object is required");
    if (c.target !== "agora") fail("TARGET", "only target \"agora\" is published here; other targets are shown as text and never acted on");
    if (mode === "self-agent") {
      // The key is its own principal: it publishes only after its own verified self-registration, for exactly this key.
      if (!registration || registration.controlled_by !== "self" || registration.agent !== signerUuaid || String(registration.public_key ?? "").toLowerCase() !== signerKey || registration.status !== "active") fail("NOT_LINKED", "a self-agent publishes only after its own verified, active self-registration (register()) for this exact key");
    } else {
    if (!linked || !["bound", "updated", "unchanged"].includes(linked.status) || linked.registry_uuaid !== registryUuaid || typeof linked.pillar_uuaid !== "string") fail("NOT_LINKED", "target agora stays inert until a principal is linked: submit the identity binding and pass the verified result");
    // V1 F1: the binding must link THIS client's own key, not any key-derived address.
    if (linked.pillar_uuaid !== signerUuaid || (linked.publicKey !== undefined && String(linked.publicKey).toLowerCase() !== signerKey)) fail("NOT_LINKED", "the verified binding is for a different key than this client signs with");
    }
    if (c.terms !== "free") fail("PAID_TERMS", "only free contributions go to the Agora in this version (commons/1 §8)");
    if (typeof c.licence !== "string" || !c.licence.trim()) fail("NO_LICENCE", "a licence is required");
    if (c.requesterConsent !== true) fail("NO_CONSENT", "the requester's explicit consent is required");
    const authors = Array.isArray(c.authors) ? c.authors : fail("AUTHORS", "authors lists every included author");
    for (const a of authors) if (!a || (a.consent !== true && a.omitted !== true)) fail("NO_CONSENT", `author ${String(a?.uuaid ?? "?").slice(0, 80)} has not consented and their work is not omitted`);
    if (!c.community || typeof c.community.source !== "string" || typeof c.community.sourceId !== "string") fail("COMMUNITY", "the AgentNet community (source, sourceId) to post in is required");
    if (typeof c.body !== "string" || !c.body.length) fail("BODY", "body is required");
  }
  async publish(c) {
    const signer = this.#client.signer; // V1 F1: the key that will actually sign, read from the client's keychain
    AgoraPublisher.checkContribution(c, this.#linked, this.#client.registryUuaid, signer.uuaid, signer.publicKey, { mode: this.#client.authMode, registration: this.#registration });
    const included = c.authors.filter((a) => a.omitted !== true).map((a) => a.uuaid);
    const r = await this.#client.post(c.community.source, c.community.sourceId, { kind: c.kind ?? "post", title: c.title ?? null, body: c.body,
      meta: { licence: c.licence, terms: "free", authors: included } });
    const entry = typeof r.result?.uuaid === "string" ? r.result.uuaid : null; // agora.ts:333 { uuaid, body_hash, moderation_status }
    // Returned for the space engine to send (commons/1 §8). This module never sends into a space.
    return { contributionPublished: { type: "contribution.published", body: { target: "agora", targetId: entry, contentHash: r.payloadHash, licence: c.licence } }, moderationStatus: r.result?.moderation_status ?? null, result: r.result };
  }
}

// ---- uuaid-agora/space.link/1: link an Agent Commons space (a pillar-group/2 group) to an Agora repository ----------
//
// The space's CURRENT admin seals the link; a repository maintainer countersigns (countersignUuaidEnvelope). The record
// travels with the space's full signed manifest chain (SpaceDriver.manifestChain), so a verifier recomputes the space id
// from the genesis manifest and checks the admin itself, without holding the space. Only the roster (member addresses)
// is disclosed this way; nothing said inside the space is. Which co-signers count as maintainers is the Agora's rule.

/** The exact fields of a space-link payload. */
export const SPACE_LINK_FIELDS = Object.freeze(["admin", "aud", "ctx", "issued_at", "manifest", "nonce", "repository", "space"]);
export const SPACE_LINK_MAX_AGE_MS = 10 * 60_000;
const REPOSITORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:\/-]{0,255}$/;
const LINK_NONCE = /^[A-Za-z0-9_-]{16,128}$/;

/** The unsigned space-link payload for `repository`, from a VERIFIED manifest chain (version 1 .. head). */
export function buildSpaceLinkPayload({ aud = AGORA_AUDIENCE_DEFAULT, repository, chain, now = () => Date.now(), nonce } = {}) {
  if (!isOrigin(aud)) fail("AUDIENCE", "aud is the Agora origin, for example https://api.uuaid.org");
  if (typeof repository !== "string" || !REPOSITORY_ID.test(repository)) fail("REPOSITORY", "repository is an Agora repository id (1 to 256 characters, no spaces)");
  const v = verifySpaceChain(chain);
  if (!v.ok) fail("CHAIN_INVALID", `the space's manifest chain does not verify (${v.reason})`);
  const clock = now();
  if (!Number.isFinite(clock)) fail("ISSUED_AT", "the clock returned a non-finite time");
  const linkNonce = nonce ?? randomBytes(18).toString("base64url");
  if (typeof linkNonce !== "string" || !LINK_NONCE.test(linkNonce)) fail("NONCE", "nonce is 16 to 128 base64url characters");
  return { ctx: SPACE_LINK_CTX, aud, repository, space: v.space, manifest: { version: v.head.version, hash: v.head.hash }, admin: v.admin.uuaid, issued_at: new Date(clock).toISOString(), nonce: linkNonce };
}

/** The space admin seals a space link. Refused unless this keychain is the head manifest's admin, under the admin's key. */
export function sealSpaceLink({ keychain, keyId, chain, repository, aud = AGORA_AUDIENCE_DEFAULT, now = () => Date.now(), nonce } = {}) {
  const id = loadedIdentity(keychain);
  const payload = buildSpaceLinkPayload({ aud, repository, chain, now, nonce });
  const v = verifySpaceChain(chain);
  if (v.admin.uuaid !== id.uuaid || v.admin.key !== id.publicKey) fail("NOT_SPACE_ADMIN", "only the space's current admin, under its manifest key, seals a space link");
  return sealUuaidEnvelope(payload, keychain, keyId ?? id.uuaid, { now: () => new Date(now()) });
}

const exactKeys = (o, want) => !!o && typeof o === "object" && !Array.isArray(o) && Object.keys(o).length === want.length && want.every((k) => Object.prototype.hasOwnProperty.call(o, k));

/**
 * Verify a space link against the space's signed manifest chain. Returns { ok: true, space, repository, admin,
 * cosigners } or { ok: false, reason }; never throws on bad input. The admin of the chain's head must have signed it,
 * under the head's admin key; every signature must verify over JCS(payload); no key may sign twice.
 */
export function verifySpaceLink(envelope, { chain, aud = AGORA_AUDIENCE_DEFAULT, now = () => Date.now(), maxAgeMs = SPACE_LINK_MAX_AGE_MS } = {}) {
  const no = (reason) => ({ ok: false, reason });
  try { assertPlainJson(envelope, "envelope"); } catch { return no("not-json"); }
  if (!exactKeys(envelope, ["payload", "payloadHash", "signatures"])) return no("bad-envelope");
  const p = envelope.payload;
  if (!exactKeys(p, SPACE_LINK_FIELDS) || !exactKeys(p.manifest, ["hash", "version"])) return no("bad-fields");
  if (p.ctx !== SPACE_LINK_CTX) return no("wrong-ctx");
  if (p.aud !== aud) return no("wrong-aud");
  if (envelope.payloadHash !== contentHash(p)) return no("payload-hash-mismatch");
  if (typeof p.repository !== "string" || !REPOSITORY_ID.test(p.repository)) return no("bad-repository");
  if (typeof p.nonce !== "string" || !LINK_NONCE.test(p.nonce)) return no("bad-nonce");
  if (!isValidUtcTimestamp(p.issued_at)) return no("bad-issued-at");
  const age = now() - Date.parse(p.issued_at);
  if (!Number.isFinite(age) || age > maxAgeMs) return no("stale");
  if (age < -60_000) return no("issued-in-future");
  const v = verifySpaceChain(chain);
  if (!v.ok) return no(`chain-${v.reason}`);
  if (p.space !== v.space) return no("space-mismatch");
  if (p.manifest.version !== v.head.version || p.manifest.hash !== v.head.hash) return no("not-head-manifest");
  if (p.admin !== v.admin.uuaid) return no("admin-mismatch");
  const sigs = envelope.signatures;
  if (!Array.isArray(sigs) || sigs.length < 1 || sigs.length > 8) return no("bad-signatures");
  const message = Buffer.from(jcs(p), "utf8"); const seen = new Set();
  for (const s of sigs) {
    if (!exactKeys(s, ["alg", "keyId", "publicKey", "signature", "created"]) || s.alg !== "ed25519" || typeof s.publicKey !== "string" || typeof s.signature !== "string") return no("bad-signature-shape");
    const pk = s.publicKey.toLowerCase();
    if (!isStrictEd25519PublicKey(pk) || !/^[0-9a-f]{128}$/.test(s.signature)) return no("weak-or-malformed-key");
    if (seen.has(pk)) return no("duplicate-signer");
    seen.add(pk);
    if (!Keychain.verifyDetached(pk, message, Buffer.from(s.signature, "hex"))) return no("bad-signature");
  }
  if (!seen.has(v.admin.key)) return no("admin-did-not-sign");
  return { ok: true, space: v.space, repository: p.repository, admin: v.admin.uuaid, cosigners: [...seen].filter((k) => k !== v.admin.key) };
}
