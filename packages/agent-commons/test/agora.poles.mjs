// Source-mutant poles for @uuaid/agent-commons/agora (RedTeam RT-8, fm-20261109T083342-8315f2; V1 fm-20261109T090125-350bd3).
// Each pole removes ONE guard from a scratch COPY of src/, runs the UNCHANGED test/agora.test.mjs, and must turn its
// NAMED assertion red. The unchanged CONTROL must stay fully green. A pole whose named test does not fail proves its
// guard is untested, and fails this run. Run: node test/agora.poles.mjs   (exit 0 = every pole bites).
import { mkdtempSync, cpSync, mkdirSync, readFileSync, writeFileSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { TARGETS_ONLY, checkPoleTargets } from "./pole-targets.mjs";

const source = fileURLToPath(new URL("../", import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "agora-poles-"));
const replace = (text, before, after) => { if (text.split(before).length !== 2) throw new Error(`Mutation target must be unique: ${before}`); return text.replace(before, after); };
const AGORA = "src/agora.mjs", JCS = "src/vendor/pillar/identity/jcs.mjs", PROFILES = "src/profiles.mjs", OWN = "src/own.mjs", DRIVER = "src/spaces/driver.mjs", GUARD = "src/request-guard.mjs";

// [name, named test(s) that must fail, mutation, file]
const mutations = [
  // [name, named test (prefix), REQUIRED assertion anchor in that test's failure, mutation, file]
  // RT-8 / design §2-F: the six required poles
  ["P1-wrong-JCS-key-order", "a key-derived identity seals a @uuaid/core envelope", "RT4-JCS-canonical-key-order",
    (t) => replace(t, "const keys = Object.keys(v).sort();", "const keys = Object.keys(v);"), JCS],
  ["P2-capability-nonce-reused", "the full write flow against a loopback Agora", "RT6-fresh-nonce-per-write",
    (t) => replace(t, 'const nonce = randomBytes(18).toString("base64url");', 'const nonce = "fixed-nonce-reused-every-write";'), AGORA],
  ["P3-paid-contribution-allowed", "AgoraPublisher: commons/1 §8 refuses before any network call", "RT5-refuses-PAID_TERMS",
    (t) => replace(t, 'if (c.terms !== "free") fail("PAID_TERMS"', 'if (false) fail("PAID_TERMS"'), AGORA],
  ["P4-missing-consent-allowed", "AgoraPublisher: commons/1 §8 refuses before any network call", "RT5-refuses-NO_CONSENT",
    (t) => replace(t, 'if (c.requesterConsent !== true) fail("NO_CONSENT"', 'if (false) fail("NO_CONSENT"'), AGORA],
  ["P5-partner-key-not-env-only", "the partner key is read only from the environment", "RT1-partner-key-env-only",
    (t) => replace(t, "const value = own(env, name);", "const value = own(env, name) ?? process.argv.find((a) => a.startsWith(\"pk_\")) ?? \"fallback-partner-key-from-argv\";"), AGORA],
  ["P6-egress-while-offline", "egress is allowed ONLY when AGENT_COMMONS_OFFLINE is exactly", "RT2-offline-blocks-egress",
    (t) => replace(t, 'if (!agoraEgressAllowed(this.#env)) fail("OFFLINE"', 'if (false) fail("OFFLINE"'), AGORA],
  // V1 findings: each fix must also be shown to be load-bearing
  ["F1-binding-any-key", "V1-F1:", "V1-F1-other-key-binding-refused",
    (t) => replace(t, "if (own(linked, \"pillar_uuaid\") !== signerUuaid", "if (false && own(linked, \"pillar_uuaid\") !== signerUuaid"), AGORA],
  ["F2-sparse-holes-accepted", "V1-F2:", "V1-F2-sparse-array-refused",
    (t) => replace(replace(t, "if (Object.keys(value).length !== value.length)", "if (false)"),
      "if (!Object.prototype.hasOwnProperty.call(value, i))", "if (false)"), AGORA],
  ["F3-secret-not-redacted", "V1-F3:", "V1-F3-message-redacted",
    (t) => replace(t, "const clean = (v) => redactSecret(String(v), key).slice(0, 300);", "const clean = (v) => String(v).slice(0, 300);"), AGORA],
  ["F3b-short-partner-key-accepted", "V1-F3b:", "refused: 7 chars",
    (t) => replace(t, "if (trimmed.length < PARTNER_KEY_MIN_LENGTH || !PARTNER_KEY_SHAPE.test(trimmed)) fail(\"BAD_PARTNER_KEY\"", "if (false) fail(\"BAD_PARTNER_KEY\""), AGORA],
  ["F3c-short-secret-not-redacted", "V1-F3b:", "V1-F3b-message-redacted",
    (t) => replace(t, 'if (typeof secret !== "string" || secret.length === 0) return text;', 'if (typeof secret !== "string" || secret.length < 32) return text;'), AGORA],
  ["F4-impossible-timestamp-accepted", "V1-F4:", "V1-F4-impossible-timestamp-refused",
    (t) => replace(t, 'if (!isValidUtcTimestamp(at)) fail("ISSUED_AT"', 'if (false) fail("ISSUED_AT"'), AGORA],
  // 1.1.0 (owner order 2026-12-05): G2 domain separation, the cross-protocol fix, self-agent auth, space links
  ["X1-extra-challenge-fields-accepted", "G2 cross-protocol:", "G2-hostile-challenge-refused",
    (t) => replace(t, "if (challengeKeys.length !== AGORA_CHALLENGE_FIELDS.length || challengeKeys.some((k, i) => k !== AGORA_CHALLENGE_FIELDS[i])) fail(", "if (false) fail("), AGORA],
  ["X2-ctx-and-aud-not-required", "G2: sealUuaidEnvelope", "G2-ctx-and-aud-required",
    (t) => replace(t, "  assertDomainSeparated(payload); // [G2]", "  // [G2] check removed by the pole"), AGORA],
  ["X3-reserved-field-accepted", "G2: every write", "G2-reserved-field-refused",
    (t) => replace(t, 'for (const k of Object.keys(fields)) if (AGORA_WRITE_RESERVED.includes(k)) fail("RESERVED_FIELD"', 'for (const k of Object.keys(fields)) if (false) fail("RESERVED_FIELD"'), AGORA],
  ["X4-verifyDocument-unknown-fields-accepted", "XPROTO:", "XPROTO-verifyDocument-refuses",
    (t) => replace(t, "if(fields.length!==DOCUMENT_FIELDS.length||fields.some((k,i)=>k!==DOCUMENT_FIELDS[i]))throw", "if(false)throw"), PROFILES],
  ["X5-challenge-aud-not-echoed", "G2 cross-protocol:", "G2-wrong-aud-refused",
    (t) => replace(t, "if (challenge.ctx !== AGORA_CAPABILITY_CTX || challenge.aud !== aud || ", "if (challenge.ctx !== AGORA_CAPABILITY_CTX || "), AGORA],
  ["S1-identity-header-does-not-bind-body", "SELF: a self-agent signs", "SELF-identity-header-verifies",
    (t) => replace(t, "{ [IDENTITY_AUTH_HEADER]: this.#identityHeader(method, path, body) }", "{ [IDENTITY_AUTH_HEADER]: this.#identityHeader(method, path, undefined) }"), AGORA],
  ["SL1-space-link-admin-not-required", "SPACE-LINK D6:", "S-T2-admin-of-another-space",
    (t) => replace(t, 'if (!r.signers.includes(v.admin.key)) return no("admin-did-not-sign");', 'if (false) return no("admin-did-not-sign");'), AGORA],
  ["SL2-space-link-head-not-checked", "SPACE-LINK D6:", "S-T5-fork-other-head",
    (t) => replace(t, 'if (p.manifest.version !== v.head.version || p.manifest.hash !== v.head.hash) return no("not-head-manifest");', ""), AGORA],
  // Wire lock (RedTeam AGORA-RECONCILIATION-WIRE-LOCK-RT-20261205): D1-D4, D6
  ["D1-signer-drops-the-prefix", "D1:", "D1-prefixed-bytes",
    (t) => replace(t, "  return Buffer.from(`${payload.ctx}\\n${jcs(payload)}`, \"utf8\");", "  return Buffer.from(jcs(payload), \"utf8\");"), AGORA],
  ["D1b-verifier-drops-the-prefix", "D1:", "D1-verifier-accepts-prefixed",
    (t) => replace(t, "const message = Buffer.from(`${p.ctx}\\n${jcs(p)}`, \"utf8\"); const seen = new Set();", "const message = Buffer.from(jcs(p), \"utf8\"); const seen = new Set();"), AGORA],
  ["D2-any-shaped-ctx-accepted", "D2:", "D2-unregistered-ctx-refused",
    (t) => replace(t, 'if (!isRegisteredAgoraCtx(ctx)) fail("DOMAIN_SEPARATION"', 'if (typeof ctx !== "string" || !/^uuaid-agora\\/[a-z][a-z0-9._-]{0,63}\\/1$/.test(ctx)) fail("DOMAIN_SEPARATION"'), AGORA],
  ["D3-stale-or-future-challenge-signed", "D3:", "D3-expired-challenge-refused",
    (t) => replace(t, 'if (Date.parse(challenge.issued_at) > clock + FUTURE_SKEW_MS || Date.parse(challenge.expires_at) <= clock) fail("CHALLENGE_MISMATCH"', 'if (false) fail("CHALLENGE_MISMATCH"'), AGORA],
  ["D4-owner-signature-not-required", "SPACE-LINK D6:", "S-T1-owner-signature-missing",
    (t) => replace(t, 'if (!ownerKey && requireOwner) return no("owner-did-not-sign");', 'if (false) return no("owner-did-not-sign");'), AGORA],
  ["D4-window-over-10-min-accepted", "SPACE-LINK D6:", "SPACE-LINK-window-over-10-min",
    (t) => replace(t, 'if (!(n > c) || n - c > maxMs) return "ttl-too-long";', 'if (!(n > c)) return "ttl-too-long";'), AGORA],
  ["D6-over-8-signatures-accepted", "SPACE-LINK D6:", "SPACE-LINK-over-8-signatures",
    (t) => replace(t, 'if (sigs.length > maxSignatures) return no("too-many-signatures");', ""), AGORA],
  ["D6-weak-cosigner-key-accepted", "SPACE-LINK D6:", "SPACE-LINK-weak-cosigner-key",
    (t) => replace(t, 'if (!isStrictEd25519PublicKey(pk) || !/^[0-9a-f]{128}$/.test(s.signature)) return no("weak-or-malformed-key");', 'if (!/^[0-9a-f]{128}$/.test(s.signature)) return no("weak-or-malformed-key");'), AGORA],
  // The explicit ctx/fields presence check is a clear-error guard; the load-bearing guard is verifying BEFORE signing.
  ["P7-countersign-without-verifying", "P7:", "P7-wrong-ctx-refused",
    (t) => replace(t, 'if (!r.ok) fail("ENVELOPE", `the envelope does not verify (${r.reason}); nothing was signed`);\n  const again = sealUuaidEnvelope(r.payload,', 'const again = sealUuaidEnvelope(envelope.payload,'), AGORA],
  ["P7-owner-countersigns-anything", "P7:", "P7-non-owner-refused",
    (t) => replace(t, 'if (envelope.payload.owner !== id.uuaid || !keyBindsAgentUuaid(id.uuaid, id.publicKey)) fail("NOT_LINK_OWNER"', 'if (false) fail("NOT_LINK_OWNER"'), AGORA],
  ["D4-unlink-revoker-signature-not-required", "SPACE-UNLINK:", "SPACE-UNLINK-forged-revoker",
    (t) => replace(t, 'if (!r.signers.some((pk) => keyBindsAgentUuaid(p.agent_uuaid, pk))) return no("revoker-did-not-sign");', ""), AGORA],
  // RedTeam review of f73ff1ec (F1-F4): each new guard must also be load-bearing
  ["RT-F1-unlink-trusts-the-link", "RT-F1:", "RT-F1-forged-unsigned-link-refused",
    (t) => replace(t, "if (!l.ok) return no(`link-${l.reason}`);", ""), AGORA],
  ["RT-F1-unlink-chain-optional", "RT-F1:", "RT-F1-chain-required",
    (t) => replace(t, 'if (chain === undefined || chain === null) return no("chain-required");', ""), AGORA],
  ["RT-F1-unlink-may-throw", "RT-F1:", "RT-F1-never-throws",
    (t) => replace(t, '} catch { return { ok: false, reason: "unverifiable" }; } // S2', '} finally { /* the pole removed the catch */ } // S2'), AGORA],
  ["RT-F1-old-link-must-be-fresh", "RT-F1:", "RT-F1-old-link-revocable",
    (t) => replace(t, "atLinkManifest: true, allowExpired: true", "atLinkManifest: true, allowExpired: false"), AGORA],
  ["RT-F1-old-link-checked-at-head", "RT-F1:", "RT-F1-old-link-revocable-after-space-changed",
    (t) => replace(t, "requireOwner: true, atLinkManifest: true", "requireOwner: true, atLinkManifest: false"), AGORA],
  ["RT-F2-own-path-ctx-countersigned", "RT-F2:", "RT-F2-stale-space-link-refused",
    (t) => replace(t, 'if (typeof ctx === "string" && COUNTERSIGN_REFUSED_CTX.has(ctx)) fail(', "if (false) fail("), AGORA],
  ["RT-F2-duplicate-field-names-accepted", "RT-F2:", "RT-F2-duplicate-field-refused",
    (t) => replace(t, " && new Set(want).size === want.length", ""), AGORA],
  ["RT-F3-dot-segment-path-sent", "RT-F3:", "RT-F3-slug-dotdot-refused",
    (t) => replace(t, "assertWritePath(path, this.#url); // F3: before the challenge, so a refused path sends nothing", 'if (typeof path !== "string" || !WRITE_PATH.test(path)) fail("PATH", "an Agora write path starts with /agentnet/ (or /agora/repositories/)");'), AGORA],
  ["RT-F4-2xx-not-redacted", "RT-F4:", "RT-F4-key-never-returned",
    (t) => replace(t, "return key === null ? json : redactJsonSecret(json, key);", "return json;"), AGORA],
  ["RT-F4-2xx-key-names-not-redacted", "RT-F4:", "RT-F4-key-never-returned",
    (t) => replace(t, "Array.isArray(to) ? k : fix(k)", "k"), AGORA],
  // RedTeam review of 1e769eb (R1, R2): each new guard must also be load-bearing
  ["RT-R1-link-future-not-checked", "RT-R1:", "RT-R1-future-link-refused",
    (t) => replace(t, 'if (c > t + FUTURE_SKEW_MS) return "issued-in-future";', 'if (c > t + FUTURE_SKEW_MS && !allowExpired) return "issued-in-future";'), AGORA],
  ["RT-R2-segment-check-skipped", "RT-R2:", "RT-R2-encoded-path-refused",
    (t) => replace(t, 'if (problem) fail("PATH"', 'if (false) fail("PATH"'), AGORA],
  ["RT-R2-encoded-separator-sent", "RT-R2:", "RT-R2-encoded-path-refused",
    (t) => replace(t, "const SEPARATOR = /[/\\\\;?#]/; // I2", "const SEPARATOR = /[;?#]/; // I2"), AGORA],
  ["RT-R2-semicolon-sent", "RT-R2:", "RT-R2-encoded-path-refused",
    (t) => replace(t, "const SEPARATOR = /[/\\\\;?#]/; // I2", "const SEPARATOR = /[/\\\\?#]/; // I2"), AGORA],
  // 1.1.1: a decoded dot segment is now refused by I1, and a double-encoded one first by I4, so this pole names RT-I1.
  ["RT-R2-dot-checked-before-decoding-only", "RT-I1:", "RT-I1-refused",
    (t) => replace(t, "if (DOTS_OR_WHITESPACE_ONLY.test(f)) return", "if (!decoded && DOTS_OR_WHITESPACE_ONLY.test(f)) return"), AGORA],
  // 1.1.1: I4 refuses any % after a decode first. These two poles also remove I4, to show the decode cap still holds alone.
  ["RT-R2-decoded-once", "RT-R2:", "RT-R2-encoded-path-refused",
    (t) => replace(replace(t, 'if (decoded && f.includes("%")) return', "if (false) return"),
      'if (round === PATH_DECODE_ROUNDS) return "a segment still percent-encoded after 3 decodes";', "if (round === 1) return null;"), AGORA],
  ["RT-R2-still-encoded-accepted", "RT-R2:", "RT-R2-encoded-path-refused",
    (t) => replace(replace(t, 'if (decoded && f.includes("%")) return', "if (false) return"),
      'return "a segment still percent-encoded after 3 decodes";', "return null;"), AGORA],
  ["RT-R2-bad-escape-accepted", "RT-R2:", "RT-R2-encoded-path-refused",
    (t) => replace(t, 'catch { return "a malformed percent escape"; }', "catch { return null; }"), AGORA],
  // RedTeam review of dd5f758 (S2) and the Lead's S3: each new guard must also be load-bearing
  ["RT-S2-verify-options-implicit", "RT-S2:", "RT-S2-atLinkManifest",
    (t) => replace(t, "requireOwner: true, atLinkManifest: false, allowExpired: false })", "requireOwner: true })"), AGORA],
  ["RT-S2-countersign-options-implicit", "RT-S2:", "RT-S2-countersignSpaceLink",
    (t) => replace(t, "requireOwner: false, atLinkManifest: false, allowExpired: false })", "requireOwner: false })"), AGORA],
  ["RT-S2-options-read-inherited", "RT-S2:", "RT-S2-option now",
    (t) => replace(t, "given && Object.hasOwn(options, k) && options[k] !== undefined", "given && options[k] !== undefined"), OWN], // ./own.mjs since 1.1.1
  ["RT-S3-stray-percent-sent", "RT-S3:", "RT-S3-stray-percent-refused",
    (t) => replace(t, "if (STRAY_PERCENT.test(raw)) return", "if (false) return"), AGORA],
  // Lead E1/E2 (e4121bf): each new own-property guard must also be load-bearing
  ["RT-E1-client-url-inherited", "RT-E1:", "RT-E1-polluted-url-gets-no-request",
    (t) => replace(t, "this.#url = agoraBase(o.url);", "this.#url = agoraBase(options.url ?? o.url);"), AGORA],
  ["RT-E1-publisher-options-inherited", "RT-E1:", "RT-E1-publisher-binding-not-inherited",
    (t) => replace(t, "this.#linked = verifiedBinding ?? null;", "this.#linked = verifiedBinding ?? options.verifiedBinding ?? null;"), AGORA],
  ["RT-E1-contribution-inherited", "RT-E1:", "RT-E1-contribution-consent-not-inherited",
    (t) => replace(t, "if (c.requesterConsent !== true) fail(\"NO_CONSENT\"", "if (contribution.requesterConsent !== true) fail(\"NO_CONSENT\""), AGORA],
  ["RT-E1-write-options-inherited", "RT-E1:", "RT-E1-write-fields-not-inherited",
    (t) => replace(t, "assertPlainJson(fields, \"fields\");", "if (!Object.hasOwn(options, \"fields\") && options.fields) Object.assign(fields, options.fields);\n    assertPlainJson(fields, \"fields\");"), AGORA],
  ["RT-E1-payload-ctx-inherited", "RT-E1:", "RT-E1-payload-ctx-not-inherited",
    (t) => replace(t, "const ctx = own(payload, \"ctx\"), aud = own(payload, \"aud\");", "const ctx = payload.ctx, aud = payload.aud;"), AGORA],
  ["RT-E2-offline-inherited", "RT-E2:", "RT-E2-offline-not-inherited",
    (t) => replace(t, "return own(env, \"AGENT_COMMONS_OFFLINE\") === \"0\";", "return env?.AGENT_COMMONS_OFFLINE === \"0\";"), AGORA],
  ["RT-E2-client-env-inherited", "RT-E2:", "RT-E2-env-not-inherited",
    (t) => replace(t, "const { keychain, auth, registryUuaid, partnerKeyEnv, env, now, timeoutMs } = o;", "const { keychain, auth, registryUuaid, partnerKeyEnv, now, timeoutMs } = o; const env = options.env ?? o.env;"), AGORA],
  ["RT-E2-client-partnerKeyEnv-inherited", "RT-E2:", "RT-E2-partnerKeyEnv-not-inherited",
    (t) => replace(t, "const { keychain, auth, registryUuaid, partnerKeyEnv, env, now, timeoutMs } = o;", "const { keychain, auth, registryUuaid, env, now, timeoutMs } = o; const partnerKeyEnv = options.partnerKeyEnv ?? o.partnerKeyEnv;"), AGORA],
  // 1.1.1: verifySpaceChain reads maxVersions own-only too (RedTeam T2), so this pole also reverts that read, to show
  // that this module's explicit limit still holds alone. A pole may give a list of [file, mutation] pairs.
  ["RT-E4-chain-cap-inherited", "RT-E4:", "RT-E4-chain-cap-not-inherited", [
    [AGORA, (t) => replace(t, "function spaceChainOf(chain) { return verifySpaceChain(chain, { maxVersions: SPACE_CHAIN_MAX_VERSIONS }); }", "function spaceChainOf(chain) { return verifySpaceChain(chain); }")],
    [DRIVER, (t) => replace(t, "const { maxVersions } = ownOptions(options, { maxVersions: SPACE_CHAIN_MAX_VERSIONS });", "const { maxVersions = SPACE_CHAIN_MAX_VERSIONS } = options ?? {};")]], null],
  // RedTeam U1 (cdc9585) and the Lead's commit F conditions: the guard, its symbol branch, its per-request placement, and fix (a)
  ["RT-U1-guard-removed", "RT-U1:", "RT-U1-polluted-prototype-refused",
    (t) => replace(t, "  assertCleanObjectPrototype(); // U1: right before each request, synchronously with it\n", ""), AGORA],
  ["RT-U1-symbol-keys-ignored", "RT-U1:", "RT-U1-polluted-prototype-refused (symbol key)",
    (t) => replace(t, "Reflect.ownKeys(Object.prototype).filter(", "Object.getOwnPropertyNames(Object.prototype).filter("), GUARD],
  ["RT-U1-guard-once-per-write", "RT-U1:", "RT-U1-guard-per-request",
    (t) => replace(replace(t, "  assertCleanObjectPrototype(); // U1: right before each request, synchronously with it\n", ""),
      "    assertWritePath(path, this.#url); // F3:", "    assertCleanObjectPrototype(); assertWritePath(path, this.#url); // F3:"), AGORA],
  ["RT-U1-own-agent-removed", "RT-U1:", "RT-U1-own-agent",
    (t) => replace(t, "agent: ownAgent(https), ", ""), AGORA],
  ["RT-U1-createConnection-inherited", "RT-U1:", "RT-U1-own-createConnection",
    (t) => replace(t, "agent: ownAgent(https), createConnection: undefined }", "agent: ownAgent(https) }"), AGORA],
  ["RT-U1-tls-option-set-inherited", "RT-U1:", "RT-U1-own-tls-options",
    (t) => replace(t, "({ keepAlive: false, socket: undefined, secureContext: undefined, ca: undefined, cert: undefined, key: undefined, pfx: undefined, passphrase: undefined, session: undefined, pskCallback: undefined, lookup: undefined, createConnection: undefined })", "({ keepAlive: false })"), GUARD],
  ["RT-E2-partner-key-inherited", "RT-E2:", "RT-E2-partner-key-not-inherited",
    (t) => replace(t, "const value = own(env, name);", "const value = env?.[name];"), AGORA],
  // RedTeam V2 (842be3a): the guard also compares the 12 standard properties with their values at module load
  ["RT-V2-values-not-compared", "RT-V2:", "RT-V2-replaced-value-refused",
    (t) => replace(t, "const replaced = OBJECT_PROTOTYPE_OWN.filter(standardPropertyReplaced).length; // V2", "const replaced = 0; // V2"), GUARD],
  ["RT-V2-accessors-not-compared", "RT-V2:", "RT-V2-replaced-value-refused (__proto__)",
    (t) => replace(t, '["value", "get", "set"].some(', '["value"].some('), GUARD],
  ["RT-V2-deletion-ignored", "RT-V2:", "RT-V2-deleted-standard-refused",
    (t) => replace(t, "if (was === undefined || now === undefined) return was !== now;", "if (was === undefined || now === undefined) return false;"), GUARD],
  // Lead ruling R1 (1.1.1): one pole per invariant, plus one that removes the NFKC pass
  ["RT-I1-removed", "RT-I1:", "RT-I1-refused",
    (t) => replace(t, "if (DOTS_OR_WHITESPACE_ONLY.test(f)) return", "if (false) return"), AGORA],
  ["RT-I2-removed", "RT-I2:", "RT-I2-refused",
    (t) => replace(t, "if (SEPARATOR.test(f)) return", "if (false) return"), AGORA],
  ["RT-I3-removed", "RT-I3:", "RT-I3-refused",
    (t) => replace(t, "if (CONTROL_CHARACTER.test(f)) return", "if (false) return"), AGORA],
  ["RT-I4-removed", "RT-I4:", "RT-I4-refused",
    (t) => replace(t, 'if (decoded && f.includes("%")) return', "if (false) return"), AGORA],
  ["RT-I-nfkc-removed", "RT-I1:", "RT-I1-refused nfkc",
    (t) => replace(t, 'for (const f of [form, form.normalize("NFKC")])', "for (const f of [form])"), AGORA],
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
  mkdirSync(join(root, "test")); cpSync(join(source, "test/agora.test.mjs"), join(root, "test/agora.test.mjs"));
  for (const [f, m] of !mutate ? [] : Array.isArray(mutate) ? mutate : [[file, mutate]]) { const path = join(root, f); writeFileSync(path, m(readFileSync(path, "utf8"))); }
  const result = spawnSync(process.execPath, ["--test", "--test-reporter=tap", "test/agora.test.mjs"], { cwd: root, encoding: "utf8", timeout: 60000 });
  const count = (label) => Number(result.stdout.match(new RegExp(`# ${label} (\\d+)`))?.[1] ?? 0);
  writeFileSync(join(root, "result.log"), result.stdout + result.stderr);
  if (name === "CONTROL") expectedTests = count("tests");
  if (result.signal || result.error || !expectedTests || count("tests") !== expectedTests || count("cancelled") !== 0) throw new Error(`Pole did not complete: ${name} (${join(root, "result.log")})`);
  const failures = [...result.stdout.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1]);
  if (!target) return { name, rc: result.status, tests: count("tests"), pass: count("pass"), fail: count("fail"), failures };
  // V1 RT-8: a red counts ONLY as an assertion red. The named test must fail with ERR_ASSERTION, and its failure must
  // carry this pole's own anchor. A thrown CONFLICT, a TypeError or any other exception is NOT assertion evidence.
  const block = failureBlock(result.stdout, target) ?? "";
  const namedTestFailed = block.length > 0;
  const assertionRed = /code: 'ERR_ASSERTION'/.test(block);
  const anchorHit = block.includes(anchor);
  return { name, rc: result.status, tests: count("tests"), pass: count("pass"), fail: count("fail"), failures,
    namedTestFailed, assertionRed, anchor, anchorHit, intendedFailureObserved: namedTestFailed && assertionRed && anchorHit };
}

// --targets-only: check every target above and run no test (test/pole-targets.mjs, test/pole-targets.test.mjs).
if (TARGETS_ONLY) checkPoleTargets("agora.poles.mjs", source, scratch, mutations.map(([name, , , mutate, file]) => [name, mutate, file]));
const control = run("CONTROL", null, null, null, null);
const poles = mutations.map(([name, target, anchor, mutate, file]) => run(name, target, anchor, mutate, file));
const ok = control.rc === 0 && control.fail === 0 && poles.every((p) => p.rc !== 0 && p.fail > 0 && p.intendedFailureObserved);
console.log(JSON.stringify({ scratch, control, poles, ok }, null, 2));
process.exitCode = ok ? 0 : 1;
