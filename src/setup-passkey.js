import {createPasskeyProfile,sealProfile,openProfile,toBase64,isPasskeyProfile} from './profile-crypto.js';
import {storageCredentialsFor} from './storage-config.js';
import {VaultRuntime} from './vault-runtime.js';
import {validateProfilePayload} from './participant-state.js';
import {validateStorageCredentials} from './storage-config.js';
import {ensurePrivateBucket} from './bucket-setup.js';
import {createPasskey,passkeySecret} from './passkey.js';
import {protectedKeys,sealPassword,openPassword} from './protected-entry.js';
export class SetupPasskeyError extends Error{}
// A separate access key for QKMS (optional). Storage and QKMS can each have their own, so that neither key alone reaches both
// services. It is saved as the profile's `credentials` (what the QKMS participant uses) beside `storageCredentials`.
function serviceCredentials(value,storage){if(!value?.accessKey||!value?.secretKey)throw new SetupPasskeyError('Enter both the QKMS access key and its secret, or leave both blank.');try{return validateStorageCredentials({accessKey:value.accessKey,secretKey:value.secretKey,region:storage.region,bucket:storage.bucket})}catch{throw new SetupPasskeyError('Enter both the QKMS access key and its secret, or leave both blank.')}}
// Opens a candidate profile exactly as an unlock would, against memory only, so a profile that cannot be reopened is never saved.
async function reopenWithRuntime({record,secret,deviceId,signal}){
 let candidate=record;const memory={read:async()=>candidate,getDeviceId:async()=>deviceId,save:async(next,expected)=>{if(candidate.revision!==expected)throw Error('Verification profile changed');candidate=next}};
 const runtime=new VaultRuntime({store:memory,lease:async()=>()=>{}}),cancel=()=>runtime.lock();signal?.addEventListener('abort',cancel,{once:true});
 try{signal?.throwIfAborted();await runtime.command({action:'unlock',prf:toBase64(secret.prf)});return await memory.read()}finally{signal?.removeEventListener('abort',cancel);runtime.lock()}
}
// Reads every entry of a vault exactly as an unlock would, against memory only.
const quietRuntime=memory=>new VaultRuntime({store:memory,lease:async()=>()=>{},syncIntervalMs:2**30});
const memoryStore=(record,deviceId)=>{let candidate=record;return {read:async()=>candidate,getDeviceId:async()=>deviceId,save:async(next,expected)=>{if(candidate.revision!==expected)throw Error('Verification profile changed');candidate=next}}};
const sameEntries=(a,b)=>{const text=list=>JSON.stringify([...list].sort((x,y)=>x.id<y.id?-1:x.id>y.id?1:0));return text(a)===text(b)};
async function readWithRuntime({record,secret,deviceId,signal}){
 const runtime=quietRuntime(memoryStore(record,deviceId)),cancel=()=>runtime.lock();signal?.addEventListener('abort',cancel,{once:true});
 try{signal?.throwIfAborted();await runtime.command({action:'unlock',prf:toBase64(secret.prf)});return structuredClone(runtime.entries)}finally{signal?.removeEventListener('abort',cancel);runtime.lock()}
}
// Saves the entries as the first cloud copy of a new profile, then opens that profile again and compares. Returns the record to save.
async function writeWithRuntime({record,secret,entries,deviceId,signal}){
 const memory=memoryStore(record,deviceId);let runtime=quietRuntime(memory);const cancel=()=>runtime.lock();signal?.addEventListener('abort',cancel,{once:true});
 try{
  signal?.throwIfAborted();await runtime.command({action:'unlock',prf:toBase64(secret.prf)});
  if(runtime.entries.length)throw Error('The new profile is not empty');
  if(entries.length)await runtime.commit(structuredClone(entries));
  runtime.lock();signal?.throwIfAborted();runtime=quietRuntime(memory);await runtime.command({action:'unlock',prf:toBase64(secret.prf)});
  if(!sameEntries(runtime.entries,entries))throw Error('The rewritten vault does not match');
  return await memory.read();
 }finally{signal?.removeEventListener('abort',cancel);runtime.lock()}
}
// First-time setup: check cloud storage, create a passkey, then save a local-topology vault profile.
// The vault key is random and lives only inside the profile; the profile opens with the passkey or the
// recovery key returned here once. No key service is involved.
export class SetupPasskeyVault{
 // hostedKey (optional): creates a QKMS key shared with the hosted service and returns {keyId,participant}; see createHostedKey.
 constructor({store,lease,ensure=ensurePrivateBucket,passkey=createPasskey,hostedKey=null,secret=slots=>passkeySecret({slots}),verify=reopenWithRuntime,read=readWithRuntime,write=writeWithRuntime}){Object.assign(this,{store,lease,ensure,passkey,hostedKey,secret,verify,read,write})}
 async create({credentials,bucket,signal,qkms=false,keyType='rsa',qkmsCredentials=null,onProgress=()=>{},onLog=()=>{}}){
  const release=await this.lease();let made=null;
  try{
   signal?.throwIfAborted();
   if(await this.store.read())throw new SetupPasskeyError('A vault profile already exists on this device. It was not changed.');
   if(qkms&&typeof this.hostedKey!=='function')throw new SetupPasskeyError('The QKMS key layer is not available here. Turn it off to continue.');
   let storage;try{storage=validateStorageCredentials({accessKey:credentials?.accessKey,secretKey:credentials?.secretKey,region:credentials?.region,bucket})}catch{throw new SetupPasskeyError('Enter the bucket name, region, access key and secret.')}
   const service=qkms&&(qkmsCredentials?.accessKey||qkmsCredentials?.secretKey)?serviceCredentials(qkmsCredentials,storage):storage;
   onProgress('checking');await this.ensure({credentials:storage,bucket,signal,onProgress});signal?.throwIfAborted();
   onProgress('passkey');made=await this.passkey();signal?.throwIfAborted();
   // Optional second layer: a QKMS key split between the hosted service and this browser. It wraps what the local vault key already locked.
   let hosted=null;if(qkms){try{hosted=await this.hostedKey({credentials:service,signal,onProgress,onLog,keyType})}catch(e){throw new SetupPasskeyError((e?.message||'The QKMS key could not be created.')+' The passkey created for this attempt is unused; you can delete “QVault vault” in your password manager.')}}
   onProgress('saving');const {handle,recoveryKey}=await createPasskeyProfile(made);
   const localBytes=crypto.getRandomValues(new Uint8Array(32)),localKey=toBase64(localBytes);localBytes.fill(0);
   const topology=hosted?'hosted':'local';
   const payload=validateProfilePayload({version:1,topology,keyId:hosted?hosted.keyId:'local',credentials:service,...(service!==storage?{storageCredentials:storage}:{}),participants:hosted?[hosted.participant]:[],localKey,vault:null});
   const record=await sealProfile(payload,handle);
   // Both ways in must work before anything is saved.
   for(const secret of [{prf:made.prf},{recoveryKey}]){const check=validateProfilePayload((await openProfile(record,secret)).payload);if(check.localKey!==localKey||check.topology!==topology)throw Error('Encrypted profile verification failed.')}
   signal?.throwIfAborted();await this.store.save(record,null);
   onProgress('vault-created');return {recoveryKey,profileId:record.profileId};
  }finally{made?.prf?.fill(0);release()}
 }
 // Replace the cloud access details of a passkey vault. The passkey is asked first; the vault is reopened with the
 // new details before the saved profile is replaced. Blank access key and secret, bucket or region keep the saved value.
 async updateStorage({credentials,bucket,signal,onProgress=()=>{}}){
  const release=await this.lease();let secret=null;
  try{
   signal?.throwIfAborted();const record=await this.store.read();
   if(!record||!isPasskeyProfile(record))throw new SetupPasskeyError('There is no passkey vault on this device.');
   onProgress('passkey-confirm');secret=await this.secret(record.slots);signal?.throwIfAborted();
   let opened;try{opened=await openProfile(record,{prf:secret.prf})}catch{throw new SetupPasskeyError('This passkey does not open the saved vault. Nothing was changed.')}
   const payload=validateProfilePayload(opened.payload);if(payload.sync?.pending)throw new SetupPasskeyError('Finish pending vault changes before updating storage settings.');
   const old=storageCredentialsFor(payload);
   if(!!credentials?.accessKey!==!!credentials?.secretKey)throw new SetupPasskeyError('Enter both the new access key and secret, or leave both blank to keep the saved pair.');
   let next;try{next=validateStorageCredentials({accessKey:credentials.accessKey||old.accessKey,secretKey:credentials.secretKey||old.secretKey,region:credentials.region||old.region,bucket:bucket||old.bucket})}catch{throw new SetupPasskeyError('Enter a valid bucket name and region.')}
   if((payload.vault||payload.sync?.generation)&&(next.bucket!==old.bucket||next.region!==old.region))throw new SetupPasskeyError('This vault already has cloud data. Keep its existing bucket and region; changing them requires a separate data migration.');
   onProgress('checking');await this.ensure({credentials:next,bucket:next.bucket,signal,onProgress});signal?.throwIfAborted();
   // With a separate access key for QKMS only the storage details change; the QKMS access key stays.
   const updated=payload.storageCredentials?{...payload,credentials:{...payload.credentials,region:next.region,bucket:next.bucket},storageCredentials:next}:{...payload,credentials:next};
   let candidate=await sealProfile(validateProfilePayload(updated),opened.handle);
   onProgress('reopening');try{candidate=await this.verify({record:candidate,secret,deviceId:await this.store.getDeviceId(),signal})}catch{throw new SetupPasskeyError('The vault could not be reopened with these storage details. Your saved profile was not replaced. Check the access key and bucket, then try again.')}
   const check=validateProfilePayload((await openProfile(candidate,{prf:secret.prf})).payload);if(candidate.profileId!==record.profileId||check.keyId!==payload.keyId||check.localKey!==payload.localKey)throw Error('Verification changed the vault identity');
   signal?.throwIfAborted();onProgress('saving');await this.store.save(candidate,record.revision);
   onProgress('profile-saved');return {profileSaved:true};
  }finally{secret?.prf?.fill(0);release()}
 }
 // After a computer was lost or stolen. That computer knows the access key, the local vault key and the profile key, so all
 // three are replaced: a new profile (new id, new profile key, new recovery key, new local vault key) is created with a new
 // access key and filled with the current entries. Only the passkey that confirms here stays. A QKMS key layer is kept: without
 // a valid access key the lost computer cannot reach QKMS. Deleting the old access key at the provider is the user's step.
 // Other computers keep the old profile; they are set up again from a new backup file and the new recovery key.
 //
 // The same move also changes the second lock (secondLock 'bls' or 'rsa'): a new QKMS key is created and the vault is saved
 // again under it. That adds a second lock to a vault without one, or switches an RSA key to a BLS key. For this alone no new
 // access key is needed. qkmsCredentials gives QKMS its own access key; a vault that has one needs both replaced after a loss.
 async replaceKeys({credentials,qkmsCredentials=null,secondLock,signal,onProgress=()=>{},onLog=()=>{}}){
  const release=await this.lease();let secret=null;
  try{
   signal?.throwIfAborted();const record=await this.store.read();
   if(!record||!isPasskeyProfile(record))throw new SetupPasskeyError('There is no passkey vault on this device.');
   const changing=secondLock!==undefined&&secondLock!=='keep';
   if(changing&&!['bls','rsa'].includes(secondLock))throw new SetupPasskeyError('Unknown key type');
   if(changing&&typeof this.hostedKey!=='function')throw new SetupPasskeyError('The QKMS key layer is not available here.');
   const newStorage=!!(credentials?.accessKey||credentials?.secretKey),newService=!!(qkmsCredentials?.accessKey||qkmsCredentials?.secretKey);
   if(newStorage?!credentials.accessKey||!credentials.secretKey:!changing)throw new SetupPasskeyError('Enter the new access key and its secret.');
   if(newService&&(!qkmsCredentials.accessKey||!qkmsCredentials.secretKey))throw new SetupPasskeyError('Enter both the QKMS access key and its secret, or leave both blank.');
   onProgress('passkey-confirm');secret=await this.secret(record.slots);signal?.throwIfAborted();
   let opened;try{opened=await openProfile(record,{prf:secret.prf})}catch{throw new SetupPasskeyError('This passkey does not open the saved vault. Nothing was changed.')}
   const payload=validateProfilePayload(opened.payload);if(payload.sync?.pending)throw new SetupPasskeyError('Finish pending vault changes first. Nothing was changed.');
   const old=storageCredentialsFor(payload),split=!!payload.storageCredentials;
   if(newStorage&&credentials.accessKey===old.accessKey)throw new SetupPasskeyError('This is the access key the vault already uses. Create a new access key first, then enter it here.');
   if(newService&&split&&qkmsCredentials.accessKey===payload.credentials.accessKey)throw new SetupPasskeyError('This is the QKMS access key the vault already uses. Create a new one first, then enter it here.');
   if(newStorage&&split&&!newService)throw new SetupPasskeyError('This vault uses a separate access key for QKMS, and a lost computer knows that one too. Create a new one for QKMS as well and enter both. Nothing was changed.');
   let next=old;if(newStorage){try{next=validateStorageCredentials({accessKey:credentials.accessKey,secretKey:credentials.secretKey,region:old.region,bucket:old.bucket})}catch{throw new SetupPasskeyError('Enter the new access key and its secret.')}}
   const service=newService?serviceCredentials(qkmsCredentials,next):split?{...payload.credentials,region:next.region,bucket:next.bucket}:next;
   // Where the access details go in a profile: one pair for both services, or the QKMS pair beside the storage pair.
   const place=(base,separate)=>{const out={...base,credentials:separate?service:next};if(separate)out.storageCredentials=next;else delete out.storageCredentials;return out};
   const topology=changing?'hosted':payload.topology,separate=newService||split;
   const passkeys=record.slots.filter(s=>s.type==='passkey'),slot=passkeys.find(s=>s.credentialId===secret.credentialId)||(passkeys.length===1?passkeys[0]:null);
   if(!slot)throw new SetupPasskeyError('Could not tell which passkey confirmed. Nothing was changed.');
   onProgress('checking');await this.ensure({credentials:next,bucket:next.bucket,signal,onProgress});signal?.throwIfAborted();
   const deviceId=await this.store.getDeviceId();
   // Read the vault as it is, but already through the new access details.
   onProgress('reading');let entries;
   try{entries=await this.read({record:await sealProfile(validateProfilePayload(place(payload,separate&&payload.topology!=='local')),opened.handle),secret,deviceId,signal})}catch{signal?.throwIfAborted();throw new SetupPasskeyError('The vault could not be read with the new access key. Nothing was changed. Check the new access key and try again.')}
   // A new second lock: the QKMS key is created only now, when everything before it has worked.
   let hosted=null;if(changing){try{hosted=await this.hostedKey({credentials:service,signal,onProgress,onLog,keyType:secondLock})}catch(e){signal?.throwIfAborted();throw new SetupPasskeyError((e?.message||'The new QKMS key could not be created.')+' Nothing was changed.')}}
   const unused=hosted?' The new QKMS key ('+hosted.keyId+') is unused and can be deleted in QConsole.':'',keyId=hosted?hosted.keyId:payload.keyId;
   const {handle,recoveryKey}=await createPasskeyProfile({prf:secret.prf,credentialId:slot.credentialId,prfSalt:slot.prfSalt});
   const localBytes=crypto.getRandomValues(new Uint8Array(32)),localKey=toBase64(localBytes);localBytes.fill(0);
   let fresh;try{fresh=validateProfilePayload(place({version:1,...(topology?{topology}:{}),keyId,participants:hosted?[hosted.participant]:payload.participants,localKey,vault:null},separate&&topology!=='local'))}catch{throw new SetupPasskeyError('The new QKMS key cannot be used. Nothing was changed.'+unused)}
   let candidate=await sealProfile(fresh,handle);
   // Protected entries are sealed to a key pair that belongs to the profile, so under the new profile they are sealed again.
   if(entries.some(e=>e.sealed||e.previous?.sealed)){let from=null,to=null;try{from=await protectedKeys(record,{prf:secret.prf});to=await protectedKeys(candidate,{prf:secret.prf});const move=async(sealed,id)=>sealPassword(to.publicKey,await openPassword(from,sealed,id),id);
     entries=await Promise.all(entries.map(async e=>({...e,...(e.sealed?{sealed:await move(e.sealed,e.id)}:{}),...(e.previous?.sealed?{previous:{...e.previous,sealed:await move(e.previous.sealed,e.id)}}:{})})))}catch{throw new SetupPasskeyError('A protected entry could not be moved to the new keys. Nothing was changed.'+unused)}finally{from?.privateKey.fill(0);to?.privateKey.fill(0)}}
   onProgress('rewriting');
   try{candidate=await this.write({record:candidate,secret,entries,deviceId,signal})}catch{signal?.throwIfAborted();throw new SetupPasskeyError('The vault could not be saved under the new keys. Nothing was changed on this computer.'+unused)}
   // Both ways in must open the new profile, and it must be the one that was built here.
   for(const way of [{prf:secret.prf},{recoveryKey}]){let check;try{check=validateProfilePayload((await openProfile(candidate,way)).payload)}catch{throw Error('New profile verification failed.')}
    const stored=storageCredentialsFor(check);if(candidate.profileId!==handle.profileId||check.localKey!==localKey||check.keyId!==keyId||stored.accessKey!==next.accessKey||stored.secretKey!==next.secretKey||stored.bucket!==old.bucket||check.credentials.accessKey!==fresh.credentials.accessKey)throw Error('New profile verification failed.')}
   signal?.throwIfAborted();onProgress('saving');await this.store.save(candidate,record.revision);
   onProgress('keys-replaced');return {recoveryKey,entries:entries.length,profileId:candidate.profileId,...(newStorage?{oldAccessKeyEnd:old.accessKey.slice(-4)}:{}),...(newService&&split?{oldQkmsAccessKeyEnd:payload.credentials.accessKey.slice(-4)}:{}),...(changing?{secondLock}:{}),...(changing&&payload.keyId!=='local'?{oldKeyId:payload.keyId}:{})};
  }finally{secret?.prf?.fill(0);release()}
 }
}
