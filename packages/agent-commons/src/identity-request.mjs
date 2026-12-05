// uuaid.identity.request.v1, the request-signing half: how a key-derived agent signs one HTTP request with its own key
// (header `uuaid-identity-auth`). Moved VERBATIM out of relay/auth.mjs (the port of uuaid identity-request.ts at cf48f0e,
// still field-for-field equal to uuaid main identity-request.ts:56-78), so a client such as ./agora can sign without
// loading the relay and its node:sqlite store. relay/auth.mjs re-exports every name below unchanged.
import { createHash, randomBytes } from "node:crypto";
import { jcs } from "./vendor/pillar/identity/jcs.mjs";


export const IDENTITY_AUTH_HEADER = "uuaid-identity-auth";
export const IDENTITY_REQUEST_TYPE = "uuaid.identity.request.v1";
/** The methods an identity key may sign. */
export const IDENTITY_REQUEST_METHODS = Object.freeze(["GET", "PUT", "POST", "DELETE", "PATCH"]);

/** The object the identity key signs. Never transmitted: the verifier rebuilds it. */
export function identityRequestDescriptor(i) {
  return {
    type: IDENTITY_REQUEST_TYPE,
    aud: i.audience,
    agent: i.agent,
    method: i.method.toUpperCase(),
    path: i.path,
    query: i.query ?? "",
    body_sha256: i.bodySha256,
    created: i.created,
    nonce: i.nonce,
  };
}

/** sha256 hex of JCS(body); null when there is no body. */
export function identityRequestBodyHash(body) {
  if (body === undefined || body === null) return null;
  return createHash("sha256").update(Buffer.from(jcs(body), "utf8")).digest("hex");
}

/** The exact bytes the identity key signs. */
export function identityRequestSigningBytes(d) {
  return Buffer.from(`${IDENTITY_REQUEST_TYPE}\n${jcs(d)}`, "utf8");
}

export function formatIdentityAuthHeader(h) {
  return `v=${h.v}; created=${h.created}; nonce=${h.nonce}; ed25519=${h.ed25519}`;
}

export const CREATED_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

/** Parse the header strictly: every field once, nothing else. Null on any defect. */
export function parseIdentityAuthHeader(value) {
  if (typeof value !== "string" || value.length > 512) return null;
  const fields = new Map();
  for (const part of value.split(";")) {
    const t = part.trim();
    const eq = t.indexOf("=");
    if (eq <= 0) return null;
    const k = t.slice(0, eq);
    if (fields.has(k)) return null;
    fields.set(k, t.slice(eq + 1));
  }
  const keys = ["v", "created", "nonce", "ed25519"];
  if (fields.size !== keys.length || !keys.every((k) => fields.has(k))) return null;
  const created = fields.get("created");
  if (fields.get("v") !== "1") return null;
  if (!CREATED_RE.test(created) || Number.isNaN(Date.parse(created))) return null;
  if (!/^[0-9a-f]{32,64}$/.test(fields.get("nonce"))) return null;
  if (!/^[0-9a-f]{128}$/.test(fields.get("ed25519"))) return null;
  return { v: "1", created, nonce: fields.get("nonce"), ed25519: fields.get("ed25519") };
}

/**
 * Sign one request with a LOADED keychain: only keychain.sign(bytes) is called, the seed never leaves it. `agent` is
 * the keychain's own key-derived address. `body` is the parsed JSON body the server will rebuild (undefined for none),
 * so the body hash is sha256(JCS(body)) exactly as the verifier computes it. Returns the header value and descriptor.
 */
export function signIdentityRequestWithKeychain({ keychain, method, path, query = "", body, audience, created, nonce }) {
  const id = keychain?._identity;
  if (!id || typeof id.uuaid !== "string" || typeof keychain.sign !== "function") throw new Error("identity request: a loaded keychain is required");
  if (typeof method !== "string" || !IDENTITY_REQUEST_METHODS.includes(method.toUpperCase())) throw new Error("identity request: unsupported method");
  if (typeof path !== "string" || !path.startsWith("/") || path.includes("?") || path.includes("#")) throw new Error("identity request: path is the raw path, without query or fragment");
  if (typeof query !== "string" || query.startsWith("?")) throw new Error("identity request: query is the raw query string, without the leading ?");
  if (typeof audience !== "string" || !audience) throw new Error("identity request: audience is the server origin");
  const c = created ?? new Date().toISOString();
  const n = nonce ?? randomBytes(16).toString("hex");
  if (!CREATED_RE.test(c) || Number.isNaN(Date.parse(c))) throw new Error("identity request: created is an RFC 3339 UTC timestamp");
  if (!/^[0-9a-f]{32,64}$/.test(n)) throw new Error("identity request: nonce is 32 to 64 lowercase hex");
  const descriptor = identityRequestDescriptor({ audience, agent: id.uuaid, method, path, query, bodySha256: identityRequestBodyHash(body), created: c, nonce: n });
  const ed25519 = Buffer.from(keychain.sign(identityRequestSigningBytes(descriptor))).toString("hex");
  if (!/^[0-9a-f]{128}$/.test(ed25519)) throw new Error("identity request: the keychain did not return a 64-byte Ed25519 signature");
  return { agent: id.uuaid, header: formatIdentityAuthHeader({ v: "1", created: c, nonce: n, ed25519 }), descriptor };
}
