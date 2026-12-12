// The request guard that /agora and /relay/client share (1.1.1, Lead ruling D2; RedTeam U1 and V2). One
// implementation: each caller turns a non-null prototypePollution() into its own error, synchronously right before
// each request, and passes ownAgent(https) as the request's agent with an own createConnection of undefined.
import { Agent as HttpAgent } from "node:http";
import { Agent as HttpsAgent } from "node:https";

/**
 * U1 (RedTeam review of a923dba): Node reads request options a caller does not set (agent, createConnection, and the
 * socket and TLS options such as ca) through Object.prototype. Every guarded request therefore uses this module's own
 * agent, whose own options name each of those as undefined, and passes its own createConnection (undefined). keepAlive
 * is off: each exchange opens and closes its own connection, and no environment proxy or globalAgent setting applies.
 */
const agentOptions = () => ({ keepAlive: false, socket: undefined, secureContext: undefined, ca: undefined, cert: undefined, key: undefined, pfx: undefined, passphrase: undefined, session: undefined, pskCallback: undefined, lookup: undefined, createConnection: undefined });
const OWN_HTTP_AGENT = new HttpAgent(agentOptions()), OWN_HTTPS_AGENT = new HttpsAgent(agentOptions());
/** This package's own agent for an http: (false) or https: (true) request. */
export const ownAgent = (https) => (https ? OWN_HTTPS_AGENT : OWN_HTTP_AGENT);

/** The own properties of a clean Object.prototype (ECMAScript, with Annex B), on every Node version this package supports. */
const OBJECT_PROTOTYPE_OWN = Object.freeze(["constructor", "__defineGetter__", "__defineSetter__", "hasOwnProperty", "__lookupGetter__", "__lookupSetter__", "isPrototypeOf", "propertyIsEnumerable", "toString", "valueOf", "__proto__", "toLocaleString"]);
/**
 * U1 (measured on Node 22.23.2 and 24.21.0): Node also reads options through Object.prototype on objects it builds
 * itself, for example the writev stream hook of the socket it opens, which no option a caller passes can shadow. So,
 * synchronously right before EACH request, the caller refuses the request while Object.prototype has any own key (a
 * string or a symbol) beyond its standard ones.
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

/**
 * null while Object.prototype is clean. Otherwise how many properties were added or replaced, for example
 * "2 added properties and 1 replaced standard property". It never names a key or a value.
 */
export function prototypePollution() {
  const added = Reflect.ownKeys(Object.prototype).filter((k) => !OBJECT_PROTOTYPE_OWN.includes(k)).length;
  const replaced = OBJECT_PROTOTYPE_OWN.filter(standardPropertyReplaced).length; // V2
  if (added === 0 && replaced === 0) return null;
  return [added > 0 ? properties(added, "added") : null, replaced > 0 ? properties(replaced, "replaced standard") : null].filter(Boolean).join(" and ");
}
