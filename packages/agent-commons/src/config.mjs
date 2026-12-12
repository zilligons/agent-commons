import { mkdirSync, readFileSync, writeFileSync, existsSync, chmodSync } from "node:fs";
import { join, resolve } from "node:path";
import { homedir } from "node:os";
import { randomBytes, createPublicKey, KeyObject } from "node:crypto";
import { Keychain } from "./pillar.mjs";
import { createProfile } from "./profiles.mjs";
import { CommonsStore } from "./store.mjs";
import { AgentCommons } from "./runtime.mjs";
import { mintNamespace, RUNTIME_UUAID_NAMESPACE, keyBindsAgentUuaid } from "./uuaid-namespace.mjs";
import { envValue, ownOptions } from "./own.mjs";

export const CAPABILITIES=["commons:message","commons:relay","commons:evolve","commons:contribute","commons:recover"];
export function homePath(path){return resolve(path??join(homedir(),".agent-commons"))}
export function saveConfig(home,config){writeFileSync(join(home,"config.json"),JSON.stringify(config,null,2),{mode:0o600});chmodSync(join(home,"config.json"),0o600)}
// An imported identity (src/keychain-import.mjs) is checked again here, before
// the home is touched: it must be a loaded Ed25519 agent key whose uuaid binds it
// in a self-certifying namespace. The message names no key material.
function assertImportedIdentity(identity){
  let derived=null;
  try{if(identity.privateKey instanceof KeyObject&&identity.privateKey.type==="private"&&identity.privateKey.asymmetricKeyType==="ed25519")derived=Buffer.from(createPublicKey(identity.privateKey).export({format:"jwk"}).x,"base64url").toString("hex")}catch{derived=null}
  if(derived===null||derived!==identity.publicKeyHex||!keyBindsAgentUuaid(identity.uuaid,identity.publicKeyHex))throw new Error("Imported identity must be a loaded Ed25519 agent key whose uuaid binds it (foundation, pillar or agentnet); the home was not created");
}
// 1.1.1 (Lead ruling R2): the options and AGENT_COMMONS_PASSPHRASE are read as OWN properties only. A polluted
// Object.prototype cannot choose the home, the target, the name, an imported identity, or the passphrase.
export function initialize(options){
  let {home,target,name,identity:importedIdentity}=ownOptions(options,{home:undefined,target:"local",name:"Agent Commons",identity:undefined});
  const imported=importedIdentity!==undefined&&importedIdentity!==null;
  if(imported)assertImportedIdentity(importedIdentity);
  home=homePath(home);mkdirSync(home,{recursive:true,mode:0o700});
  if(existsSync(join(home,"config.json"))||existsSync(join(home,"identity.json")))throw new Error("Home already initialized or contains an identity; existing identity was not overwritten");
  // Preserve old prerelease invocations, but all new target configuration uses
  // the production-domain spelling confirmed by the owner.
  if(target==="zilligons.com")target="zilligon.com";
  if(!["local","agentnet.chat","zilligon.com"].includes(target))throw new Error("Supported deployment targets: local, agentnet.chat, zilligon.com");
  const envPassphrase=envValue("AGENT_COMMONS_PASSPHRASE");
  const passphrase=envPassphrase??randomBytes(32).toString("base64url");
  if(!envPassphrase)writeFileSync(join(home,"local-secret"),passphrase,{mode:0o600});
  const keychain=new Keychain(join(home,"identity.json"));keychain.save(imported?importedIdentity:Keychain.generate({uuaidNamespace:mintNamespace(RUNTIME_UUAID_NAMESPACE)}),{passphrase});
  const identity=keychain.publicView();
  const config={version:1,name,target,role:"host",carriers:[],policy:{mode:"local",offline:true,registryUrl:"https://api.uuaid.org",authorityUrl:"https://authority.iaaso.org",standardPins:{},blocked:[],agents:{[identity.uuaid]:{kind:"agent",publicKey:identity.publicKeyHex,capabilities:CAPABILITIES}}}};
  saveConfig(home,config);
  const store=new CommonsStore(join(home,"commons.db"));
  const template=JSON.parse(readFileSync(new URL(`../profiles/${target==="local"?"local":target}.json`,import.meta.url),"utf8"));
  const profile=createProfile(template);
  const runtime=new AgentCommons({keychain,store,policy:config.policy});runtime.addProfile(profile);store.close();
  return {home,identity,target,profileId:profile.id,registryRegistration:"not-performed",certified:false,keyProtection:envPassphrase?"environment-passphrase":"file-permissions-with-colocated-local-secret",identitySource:imported?"imported":"generated"};
}
export function loadRuntime(home){
  home=homePath(home);
  const config=JSON.parse(readFileSync(join(home,"config.json"),"utf8"));
  const passphrase=envValue("AGENT_COMMONS_PASSPHRASE")??readFileSync(join(home,"local-secret"),"utf8");
  const keychain=new Keychain(join(home,"identity.json"));keychain.load({passphrase});
  const store=new CommonsStore(join(home,"commons.db"));
  return {home,config,keychain,store,runtime:new AgentCommons({keychain,store,policy:config.policy,carriers:config.carriers})};
}
