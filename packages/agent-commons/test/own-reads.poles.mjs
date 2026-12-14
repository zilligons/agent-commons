// Source-mutant poles for test/own-reads.test.mjs (1.1.1 commit D; Lead rulings R2, R3; RedTeam T2).
// Each pole puts ONE read back to how 1.1.0 read it (through Object.prototype) in a scratch COPY of src/, runs the
// UNCHANGED test/own-reads.test.mjs, and must turn its NAMED assertion red. The unchanged CONTROL must stay fully green.
// The scratch dir is removed when every pole bites and kept (path printed) when one does not.
// Run: node test/own-reads.poles.mjs   (exit 0 = every pole bites).
import { mkdtempSync, cpSync, mkdirSync, readFileSync, writeFileSync, symlinkSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { TARGETS_ONLY, checkPoleTargets } from "./pole-targets.mjs";

const source = fileURLToPath(new URL("../", import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "own-reads-poles-"));
const replace = (text, before, after) => { if (text.split(before).length !== 2) throw new Error(`Mutation target must be unique: ${before}`); return text.replace(before, after); };
const OWN = "src/own.mjs", OFFLINE = "src/offline.mjs", CONFIG = "src/config.mjs", IMPORT = "src/keychain-import.mjs", TRUST = "src/trust.mjs",
  SQUARE = "src/square/client.mjs", PILLAR = "src/pillar.mjs", TRANSPORT = "src/transport.mjs", DRIVER = "src/spaces/driver.mjs", WILD = "src/cli/wild.mjs";
const TEST = "test/own-reads.test.mjs";

// [name, named test (prefix), REQUIRED assertion anchor in that test's failure, mutation, file]
const mutations = [
  // The shared helpers
  ["own-reads-prototype", "RT-D-driver:", "RT-D-driver-polluted-admission",
    (t) => replace(t, "&& Object.hasOwn(o, k) ? o[k] : undefined; }", "? o[k] : undefined; }"), OWN],
  ["ownOptions-reads-prototype", "RT-D-custody:", "RT-D-custody-polluted-allowFileProtection-refused",
    (t) => replace(t, "given && Object.hasOwn(options, k) && options[k] !== undefined", "given && options[k] !== undefined"), OWN],
  ["envValue-reads-prototype", "RT-D-custody:", "RT-D-custody-polluted-passphrase-refused",
    (t) => replace(t, "export function envValue(name, env = process.env) { return own(env, name); }", "export function envValue(name, env = process.env) { return env?.[name]; }"), OWN],
  // offline.mjs
  ["offline-flag-inherited", "RT-D-offline:", "RT-D-offline-env",
    (t) => replace(t, "const flag = envValue(OFFLINE_ENV, env);", "const flag = env?.[OFFLINE_ENV];"), OFFLINE],
  ["offline-mode-inherited", "RT-D-offline:", "RT-D-offline-policy-mode",
    (t) => replace(t, 'if (own(policy, "mode") === "global") return false;', 'if (policy?.mode === "global") return false;'), OFFLINE],
  // config.mjs and keychain-import.mjs (custody)
  ["config-passphrase-inherited", "RT-D-config:", "RT-D-config-polluted-passphrase-ignored",
    (t) => replace(t, 'const envPassphrase=envValue("AGENT_COMMONS_PASSPHRASE");', "const envPassphrase=process.env.AGENT_COMMONS_PASSPHRASE;"), CONFIG],
  ["config-options-inherited", "RT-D-config:", "RT-D-config-polluted-identity-ignored",
    (t) => replace(t, 'let {home,target,name,identity:importedIdentity}=ownOptions(options,{home:undefined,target:"local",name:"Agent Commons",identity:undefined});',
      'let {home,target="local",name="Agent Commons",identity:importedIdentity}=options??{};'), CONFIG],
  ["custody-passphrase-inherited", "RT-D-custody:", "RT-D-custody-polluted-passphrase-refused",
    (t) => replace(t, '!envValue("AGENT_COMMONS_PASSPHRASE");', "!process.env.AGENT_COMMONS_PASSPHRASE;"), IMPORT],
  ["custody-options-inherited", "RT-D-custody:", "RT-D-custody-polluted-allowFileProtection-refused",
    (t) => replace(t, 'const { home, target, name, sourceKeychainPath, passphraseEnv, allowFileProtection } = ownOptions(options, { home: undefined, target: "local", name: "Agent Commons", sourceKeychainPath: undefined, passphraseEnv: DEFAULT_IMPORT_PASSPHRASE_ENV, allowFileProtection: false });',
      'const { home, target = "local", name = "Agent Commons", sourceKeychainPath, passphraseEnv = DEFAULT_IMPORT_PASSPHRASE_ENV, allowFileProtection = false } = options ?? {};'), IMPORT],
  // trust.mjs
  ["trust-options-inherited", "RT-D-trust:", "RT-D-trust-polluted-fetchImpl",
    (t) => replace(t, "const {policy,client,fetchImpl,env}=ownOptions(options,{policy:{},client:undefined,fetchImpl:fetch,env:process.env});",
      "const {policy={},client,fetchImpl=fetch,env=process.env}=options??{};"), TRUST],
  ["trust-admission-inherited", "RT-D-trust:", "RT-D-trust-polluted-admission",
    (t) => replace(t, 'const agents=own(this.policy,"agents"),binding=own(agents,uuaid);', "const agents=this.policy.agents,binding=agents?.[uuaid];"), TRUST],
  // square/client.mjs
  ["square-env-option-inherited", "RT-D-square:", "RT-D-square-polluted-env-option",
    (t) => replace(t, "const { env } = ownOptions(options, { env: process.env });", "const { env = process.env } = options ?? {};"), SQUARE],
  ["square-options-inherited", "RT-D-square:", "RT-D-square-polluted-fetchImpl",
    (t) => replace(t, "const { env, fetchImpl, timeoutMs, now, responseBytes } = ownOptions(params, { env: process.env, fetchImpl: globalThis.fetch, timeoutMs: SQUARE_CLIENT_LIMITS.timeoutMs, now: () => Date.now(), responseBytes: SQUARE_CLIENT_LIMITS.responseBytes });",
      "const { env = process.env, fetchImpl = globalThis.fetch, timeoutMs = SQUARE_CLIENT_LIMITS.timeoutMs, now = () => Date.now(), responseBytes = SQUARE_CLIENT_LIMITS.responseBytes } = params ?? {};"), SQUARE],
  // pillar.mjs and transport.mjs
  ["pillar-vendor-options-inherited", "RT-D-transport:", "RT-D-pillar-polluted-carriers",
    (t) => replace(t, "    super(ownView(options));", "    super(options);"), PILLAR],
  ["pillar-env-inherited", "RT-D-transport:", "RT-D-pillar-polluted-env",
    (t) => replace(t, 'this._offlineEnv = own(options, "env") ?? process.env;', "this._offlineEnv = options.env ?? process.env;"), PILLAR],
  ["transport-client-inherited", "RT-D-transport:", "RT-D-transport-polluted-client",
    (t) => replace(t, 'const client = own(options, "client");', "const client = options.client;"), TRANSPORT],
  ["transport-instanceId-inherited", "RT-D-transport:", "RT-D-transport-polluted-instanceId",
    (t) => replace(t, 'const instanceId = own(options, "instanceId");', "const instanceId = options.instanceId;"), TRANSPORT],
  // spaces/driver.mjs
  ["driver-maxVersions-inherited", "RT-D-driver:", "RT-D-driver-polluted-maxVersions",
    (t) => replace(t, "const { maxVersions } = ownOptions(options, { maxVersions: SPACE_CHAIN_MAX_VERSIONS });", "const { maxVersions = SPACE_CHAIN_MAX_VERSIONS } = options ?? {};"), DRIVER],
  ["driver-admission-inherited", "RT-D-driver:", "RT-D-driver-polluted-admission",
    (t) => replace(t, 'const agent = own(own(policy, "agents"), to);', "const agent = policy.agents?.[to];"), DRIVER],
  ["driver-key-inherited", "RT-D-driver:", "RT-D-driver-polluted-key",
    (t) => replace(t, 'return own(own(own(this.runtime.policy, "agents"), uuaid), "publicKey") ?? null;', "return this.runtime.policy.agents?.[uuaid]?.publicKey ?? null;"), DRIVER],
  ["driver-delegation-inherited", "RT-D-driver:", "RT-D-driver-polluted-delegation",
    (t) => replace(t, "const { sender, transportKey, payload, delegation } = ownOptions(message, { sender: undefined, transportKey: undefined, payload: undefined, delegation: undefined });",
      "const { sender, transportKey, payload, delegation } = message;"), DRIVER],
  ["driver-member-key-inherited", "RT-D-space:", "RT-D-space-polluted-member-key",
    (t) => replace(t, 'const key = m[2] ?? own(own(own(this.runtime.policy, "agents"), m[1]), "publicKey");', "const key = m[2] ?? this.runtime.policy.agents?.[m[1]]?.publicKey;"), DRIVER],
  ["driver-create-options-inherited", "RT-D-space:", "RT-D-space-polluted-members",
    (t) => replace(t, "const { name, purpose, members } = ownOptions(options, { name: undefined, purpose: undefined, members: [] });", "const { name, purpose, members = [] } = options ?? {};"), DRIVER],
  // cli/wild.mjs: an environment read that does not use the shared helper
  ["wild-env-direct", "RT-D-env-one-helper:", "RT-D-env-one-helper",
    (t) => replace(t, 'sourcePassphrase: envValue(env) ?? "" });', 'sourcePassphrase: process.env[env] ?? "" });'), WILD],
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
  for (const d of ["src", "profiles"]) cpSync(join(source, d), join(root, d), { recursive: true });
  cpSync(join(source, "package.json"), join(root, "package.json"));
  symlinkSync(join(source, "node_modules"), join(root, "node_modules"), "dir"); // the real installed dependencies, unmutated
  mkdirSync(join(root, "test"));
  for (const f of [TEST, "test/tmp-cleanup.mjs"]) cpSync(join(source, f), join(root, f));
  if (mutate) { const path = join(root, file); writeFileSync(path, mutate(readFileSync(path, "utf8"))); }
  const result = spawnSync(process.execPath, ["--test", "--test-reporter=tap", TEST], { cwd: root, encoding: "utf8", timeout: 60000 });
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
if (TARGETS_ONLY) checkPoleTargets("own-reads.poles.mjs", source, scratch, mutations.map(([name, , , mutate, file]) => [name, mutate, file]));
const control = run("CONTROL", null, null, null, null);
const poles = mutations.map(([name, target, anchor, mutate, file]) => run(name, target, anchor, mutate, file));
const ok = control.rc === 0 && control.fail === 0 && poles.every((p) => p.rc !== 0 && p.fail > 0 && p.intendedFailureObserved);
if (ok) rmSync(scratch, { recursive: true, force: true });
console.log(JSON.stringify({ scratch: ok ? "(removed)" : scratch, control, poles, ok }, null, 2));
process.exitCode = ok ? 0 : 1;
