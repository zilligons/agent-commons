import { UuaidClient } from "@uuaid/sdk";
import { Keychain } from "./pillar.mjs";
import { keyIsBlocked, SELF_CERTIFYING_AGENT_UUAID } from "./uuaid-namespace.mjs";
import { isLoopbackUrl, isOffline } from "./offline.mjs";
import { own, ownOptions } from "./own.mjs";

export const REQUIRED_STANDARDS=["IAASO-1001","IAASO-2001","IAASO-3101","IAASO-3301"];
export class TrustError extends Error { constructor(code,message,options){super(message);this.code=code;this.transient=ownOptions(options,{transient:false}).transient} }
// Network/5xx/429/timeout failures of the trust backend are transient: callers must retry, never treat them as a verdict on the sender.
export function isTransientTrustFailure(error){if(error?.transient===true)return true;const status=error?.status??error?.statusCode;return error!=null&&!(error instanceof TrustError)&&(!Number.isInteger(status)||status>=500||status===408||status===429)}
async function backend(fn,code){try{return await fn()}catch(error){if(error instanceof TrustError)throw error;if(isTransientTrustFailure(error))throw new TrustError(code,`Trust backend unavailable: ${String(error?.message??error).slice(0,120)}`,{transient:true});throw error}}
export class RegistryTrust {
  #denied=false;
  static isCanonicalTrust(value){
    if(value===null||(typeof value!=="object"&&typeof value!=="function")||!(#denied in value))return false;
    let current=value,found=false;
    while(current!==null){
      if(current!==value&&current!==TRUST_PROTOTYPE&&current!==OBJECT_PROTOTYPE)return false;
      const descriptor=getOwnPropertyDescriptor(current,"authorize");
      if(!found&&descriptor){
        if(!("value" in descriptor)||descriptor.value!==CANONICAL_AUTHORIZE)return false;
        found=true;
      }
      current=getPrototypeOf(current);
    }
    return found;
  }
  denyPermanently(){this.#denied=true}
  // 1.1.1 (Lead rulings R2, R3): the options, and every policy field and admission entry, are read as OWN properties
  // only. A polluted Object.prototype cannot set the mode, a registry or authority URL, a pin, a block list, an
  // admission, the fetch function or the environment.
  constructor(options) {
    const {policy,client,fetchImpl,env}=ownOptions(options,{policy:{},client:undefined,fetchImpl:fetch,env:process.env});
    const mode=own(policy,"mode");
    if(mode!==undefined&&!["local","global"].includes(mode))throw new TrustError("INVALID_POLICY_MODE","Policy mode must be explicitly local or global");
    this.policy=policy;if(mode===undefined)this.policy.mode="local";this.env=env;
    // One gate. policy.mode "local" skips only registry verification in authorize() (trust.mjs:44); policy.agents, key binding, and capability checks run in both modes; standards() still fetched (measured 2026-10-04).
    this.fetch=async(url,init)=>{
      if(isOffline(this.env,this.policy)&&!isLoopbackUrl(String(url)))throw new TrustError("OFFLINE","Offline mode refused an outbound fetch; no request was sent");
      return fetchImpl(url,init);
    };
    this.client=client??new UuaidClient({baseUrl:own(policy,"registryUrl")??"https://api.uuaid.org",timeoutMs:10000,fetchImpl:this.fetch});
  }
  async standards(){
    const pins=own(this.policy,"standardPins")??{};
    if(REQUIRED_STANDARDS.some(code=>!/^[0-9a-f]{64}$/.test(own(pins,code)??"")))throw new TrustError("STANDARDS_UNPINNED","All required IAASO standard digests must be pinned before global admission");
    const url=own(this.policy,"authorityUrl")??"https://authority.iaaso.org";
    if(!url.startsWith("https://"))throw new TrustError("INSECURE_AUTHORITY","Global authority reads require HTTPS");
    const response=await backend(()=>this.fetch(`${url.replace(/\/$/,"")}/v1/standards`,{signal:AbortSignal.timeout(10000)}),"AUTHORITY_UNAVAILABLE");
    if(!response.ok)throw new TrustError("AUTHORITY_UNAVAILABLE","IAASO register could not be read",{transient:response.status>=500||response.status===429||response.status===408});
    const list=(await backend(()=>response.json(),"AUTHORITY_UNAVAILABLE")).standards;
    if(!Array.isArray(list))throw new TrustError("REGISTER_SHAPE","Invalid IAASO register response");
    for(const code of REQUIRED_STANDARDS){
      const record=list.find(r=>r.code===code);
      if(record?.stage!=="published"||record.content_hash!==own(pins,code))throw new TrustError("STANDARD_PIN_MISMATCH",`${code} is not published at the configured digest`);
    }
    return list;
  }
  // The local half of admission: identity shape, key binding, block list, and the
  // operator's binding and capability. Synchronous, so it reads the policy as it is now.
  #localAdmission(uuaid,publicKey,capability){
    if(!SELF_CERTIFYING_AGENT_UUAID.test(uuaid)||!/^[0-9a-f]{64}$/.test(publicKey))throw new TrustError("AGENT_ONLY","A cryptographically bound agent UUAID in a self-certifying namespace (foundation, pillar, agentnet) is required");
    if(Keychain.localIdFromKey(Buffer.from(publicKey,"hex"))!==uuaid.split(":")[3])throw new TrustError("KEY_BINDING","Agent UUAID is not owned by the presented key");
    if(keyIsBlocked(own(this.policy,"blocked"),uuaid))throw new TrustError("SUBJECT_BLOCKED","Subject is blocked (under this or another spelling of its key)");
    const agents=own(this.policy,"agents"),binding=own(agents,uuaid);
    // One key must be one voice: reject any policy that admits the same key under several UUAID spellings.
    if(binding&&Object.values(agents).filter(a=>own(a,"publicKey")===publicKey).length!==1)throw new TrustError("DUPLICATE_KEY","One public key is admitted under more than one UUAID; Sybil-ambiguous policy is denied");
    if(!binding||own(binding,"publicKey")!==publicKey||own(binding,"kind")!=="agent"||!own(binding,"capabilities")?.includes(capability))throw new TrustError("NOT_ADMITTED","Subject/key/capability has not been admitted by this deployment");
    return binding;
  }
  async authorize(uuaid,publicKey,capability="commons:message"){
    if(this.#denied)throw new TrustError("NOT_ADMITTED","Trust receiver has been permanently denied");
    const binding=this.#localAdmission(uuaid,publicKey,capability);
    if(own(this.policy,"mode")!=="global"){
      const result={tier:"local-policy-pinned",uuaid,capability,certified:false};
      if(this.#denied)throw new TrustError("NOT_ADMITTED","Trust receiver has been permanently denied");
      return result;
    }
    if(!(own(this.policy,"registryUrl")??"https://api.uuaid.org").startsWith("https://"))throw new TrustError("INSECURE_REGISTRY","Global registry verification requires HTTPS");
    await this.standards();
    const resolution=await backend(()=>this.client.resolve(uuaid),"REGISTRY_UNAVAILABLE");
    const agent=resolution?.agent??resolution?.subject??resolution;
    if(agent?.uuaid!==uuaid||agent.status!=="active")throw new TrustError("SUBJECT_INACTIVE","Registry subject is not explicitly active");
    if(!own(binding,"credentialId"))throw new TrustError("CREDENTIAL_REQUIRED","Global agent admission requires a pinned credential");
    const verdict=await backend(()=>this.client.verify(own(binding,"credentialId")),"REGISTRY_UNAVAILABLE");
    if(verdict.credential_id!==own(binding,"credentialId")||verdict.agent_uuaid!==uuaid||![verdict.valid,verdict.signatureValid,verdict.active,verdict.notExpired].every(v=>v===true))throw new TrustError("CREDENTIAL_INVALID","Credential signature, subject, active status, or expiry failed");
    // The registry calls above await, and the operator's policy may change meanwhile
    // (a block, a removal, a narrowed capability). Decide on the policy as it is now,
    // for the same credential the registry just verified.
    if(own(this.#localAdmission(uuaid,publicKey,capability),"credentialId")!==own(binding,"credentialId"))throw new TrustError("NOT_ADMITTED","Admission changed while the registry was consulted");
    // Capabilities are operator policy grants. A valid credential alone does not
    // imply an IAASO accreditation role or permission to ratify a standard.
    const result={tier:"registry-credential-and-policy",uuaid,capability,credentialId:own(binding,"credentialId"),certified:false};
    if(this.#denied)throw new TrustError("NOT_ADMITTED","Trust receiver has been permanently denied");
    return result;
  }
  async publishedProfilePin(code,profileHash){
    await this.standards();
    const response=await backend(()=>this.fetch(`${(own(this.policy,"authorityUrl")??"https://authority.iaaso.org").replace(/\/$/,"")}/v1/standards`,{signal:AbortSignal.timeout(10000)}),"AUTHORITY_UNAVAILABLE");
    if(!response.ok)throw new TrustError("AUTHORITY_UNAVAILABLE","Cannot inspect global profile authority",{transient:response.status>=500||response.status===429||response.status===408});
    const record=(await backend(()=>response.json(),"AUTHORITY_UNAVAILABLE")).standards?.find(s=>s.code===code);
    if(record?.stage!=="published"||record.content_hash!==profileHash)throw new TrustError("GLOBAL_NOT_RATIFIED","The exact global profile document is not published at this IAASO pin");
    return record;
  }
}
const TRUST_PROTOTYPE=RegistryTrust.prototype;
const OBJECT_PROTOTYPE=Object.prototype;
const CANONICAL_AUTHORIZE=RegistryTrust.prototype.authorize;
const getOwnPropertyDescriptor=Object.getOwnPropertyDescriptor;
const getPrototypeOf=Object.getPrototypeOf;
