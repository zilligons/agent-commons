// Own-property reads (1.1.1, Lead rulings R2 and R3; the pattern is /agora's E1 from 1.1.0).
// A prototype-pollution bug anywhere in a process can set a key on Object.prototype. A plain read (options.x, env.X,
// policy.agents[id], or a destructuring default) of a key the caller did not set then returns the polluted value. These
// helpers read only an object's OWN properties, so a key that is not an own property is unset. Every environment read
// in this package goes through envValue.

/** The OWN property `k` of `o` (an object or a function), or undefined. Never read through the prototype chain. */
export function own(o, k) { return o !== null && (typeof o === "object" || typeof o === "function") && Object.hasOwn(o, k) ? o[k] : undefined; }

/**
 * Each key of `defaults`, from the caller's OWN properties of `options`, else the default. An own value of undefined
 * gives the default, as a default parameter does. The result has no prototype.
 */
export function ownOptions(options, defaults) {
  const out = Object.create(null);
  const given = options !== null && typeof options === "object";
  for (const k of Object.keys(defaults)) out[k] = given && Object.hasOwn(options, k) && options[k] !== undefined ? options[k] : defaults[k];
  return out;
}

/**
 * A copy of `o`'s OWN properties on an object with no prototype, for code this package does not change (the vendored
 * Pillar client) that destructures its options: from the copy it can read no key from Object.prototype.
 */
export function ownView(o) {
  const out = Object.create(null);
  if (o !== null && typeof o === "object") for (const k of Reflect.ownKeys(o)) out[k] = o[k];
  return out;
}

/**
 * An environment variable: the OWN property `name` of `env` (process.env by default), else undefined. Real environment
 * variables are own properties of process.env, so for them this equals process.env[name]. A name set only on
 * Object.prototype is unset (a plain process.env read of a missing name goes through Object.prototype).
 */
export function envValue(name, env = process.env) { return own(env, name); }
