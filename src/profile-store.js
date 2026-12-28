import {validateEnvelope} from './profile-crypto.js';
import {generatorOptions} from './password-generator.js';
const DB='qvault-protected',STORE='profiles',KEY='active';
export const LOCK_MINUTES=[1,5,15,30];
// Several vault profiles can live in one browser. The list is kept under INDEX. The first profile ('default') uses the
// plain keys a browser with a single profile always had, so nothing has to be moved; every other profile keeps the same
// keys under its own prefix. Settings of the browser itself (lock time, generator, passkey check) are shared.
const INDEX='profiles-index',DEFAULT_ID='default',DEFAULT_NAME='Main',MAX_PROFILES=8,SLOT_KEYS=[KEY,'device-id','setup-storage','snapshot-cache','sync-capability','notification-binding'];
const prefixOf=id=>id===DEFAULT_ID?'':'p:'+id+':';
function profileName(value){const name=typeof value==='string'?value.trim():'';if(!name||name.length>32||!/^[\p{L}\p{N} ._-]+$/u.test(name))throw Error('Enter a profile name: up to 32 letters, digits, spaces, dots, dashes or underscores.');return name}
function validIndex(v){if(!v||typeof v.active!=='string'||!Array.isArray(v.profiles)||v.profiles.length<1||v.profiles.length>MAX_PROFILES)return null;const seen=new Set();for(const p of v.profiles){if(!p||typeof p.id!=='string'||!(p.id===DEFAULT_ID||/^[a-f0-9-]{36}$/.test(p.id))||seen.has(p.id))return null;try{profileName(p.name)}catch{return null}seen.add(p.id)}return seen.has(v.active)?{active:v.active,profiles:v.profiles.map(p=>({id:p.id,name:p.name}))}:null}
export class ProfileStore{
 constructor(idb=globalThis.indexedDB){this.idb=idb}
 async db(){if(!this.idb)throw Error('Protected browser storage is unavailable');return new Promise((resolve,reject)=>{const r=this.idb.open(DB,1);r.onupgradeneeded=()=>r.result.createObjectStore(STORE);r.onerror=()=>reject(Error('Could not open protected browser storage'));r.onblocked=()=>reject(Error('Close other QVault tabs before opening storage'));r.onsuccess=()=>resolve(r.result)})}
 // ---- profiles
 async index(){return validIndex(await this.value(INDEX))||{active:DEFAULT_ID,profiles:[{id:DEFAULT_ID,name:DEFAULT_NAME}]}}
 async prefix(){return prefixOf((await this.index()).active)}
 async currentProfile(){const i=await this.index(),p=i.profiles.find(p=>p.id===i.active);return {id:p.id,name:p.name}}
 async listProfiles(){const i=await this.index(),db=await this.db();
  try{const saved=await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readonly'),store=tx.objectStore(STORE),out=new Map();for(const p of i.profiles){const r=store.get(prefixOf(p.id)+KEY);r.onsuccess=()=>out.set(p.id,!!r.result)}tx.oncomplete=()=>resolve(out);tx.onerror=()=>reject(Error('Could not read the profiles'));tx.onabort=()=>reject(Error('Profile list read aborted'))});
   return {active:i.active,profiles:i.profiles.map(p=>({id:p.id,name:p.name,saved:saved.get(p.id)===true}))}}finally{db.close()}}
 async addProfile(name){const clean=profileName(name),i=await this.index();if(i.profiles.length>=MAX_PROFILES)throw Error('This browser holds at most '+MAX_PROFILES+' profiles.');if(i.profiles.some(p=>p.name.toLowerCase()===clean.toLowerCase()))throw Error('There is already a profile with this name.');
  const profile={id:crypto.randomUUID(),name:clean};await this.put(INDEX,{active:profile.id,profiles:[...i.profiles,profile]});return profile}
 async selectProfile(id){const i=await this.index();if(!i.profiles.some(p=>p.id===id))throw Error('No such profile');await this.put(INDEX,{...i,active:id})}
 async renameProfile(id,name){const clean=profileName(name),i=await this.index();if(!i.profiles.some(p=>p.id===id))throw Error('No such profile');if(i.profiles.some(p=>p.id!==id&&p.name.toLowerCase()===clean.toLowerCase()))throw Error('There is already a profile with this name.');await this.put(INDEX,{...i,profiles:i.profiles.map(p=>p.id===id?{id,name:clean}:p)})}
 // Only a profile without a vault can be removed (reset it first), and one profile always stays.
 async removeProfile(id){const i=await this.index();if(!i.profiles.some(p=>p.id===id))throw Error('No such profile');if(i.profiles.length<2)throw Error('This is the only profile; it cannot be removed.');
  const db=await this.db();try{await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readwrite'),store=tx.objectStore(STORE),r=store.get(prefixOf(id)+KEY);let held=false;
   r.onsuccess=()=>{if(r.result){held=true;tx.abort();return}for(const k of SLOT_KEYS)store.delete(prefixOf(id)+k);const profiles=i.profiles.filter(p=>p.id!==id);store.put({active:i.active===id?profiles[0].id:i.active,profiles},INDEX)};
   tx.oncomplete=resolve;tx.onabort=()=>reject(Error(held?'This profile still has a vault. Reset it on the Backup & restore page first.':'Profile removal aborted'));tx.onerror=()=>reject(Error('Could not remove the profile'))})}finally{db.close()}}
 // ---- the selected profile
 async getDeviceId(){const P=await this.prefix();const db=await this.db();try{return await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readwrite'),store=tx.objectStore(STORE),r=store.get(P+'device-id');let value;r.onsuccess=()=>{value=r.result;if(!value){value=crypto.randomUUID();store.put(value,P+'device-id')}};tx.oncomplete=()=>resolve(value);tx.onerror=()=>reject(Error('Could not read device identity'));tx.onabort=()=>reject(Error('Device identity read aborted'))})}finally{db.close()}}

 async read(){const P=await this.prefix(),db=await this.db();try{return await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readonly'),r=tx.objectStore(STORE).get(P+KEY);let value=null;r.onsuccess=()=>{value=r.result??null};tx.oncomplete=()=>resolve(value);tx.onerror=()=>reject(Error('Could not read protected profile'));tx.onabort=()=>reject(Error('Profile read aborted'))})}finally{db.close()}}
 async save(record,expectedRevision=null){validateEnvelope(record);const P=await this.prefix(),db=await this.db();try{await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readwrite'),store=tx.objectStore(STORE),r=store.get(P+KEY);let conflict=false;r.onsuccess=()=>{const current=r.result;if((current?.revision??null)!==expectedRevision){conflict=true;tx.abort();return}store.put(record,P+KEY);store.delete(P+'setup-storage')};tx.oncomplete=resolve;tx.onabort=()=>reject(Error(conflict?'Profile changed in another tab; lock and unlock before saving':'Profile save aborted'));tx.onerror=()=>reject(Error('Could not save protected profile'))})}finally{db.close()}}

 // Small device-local helpers. The snapshot copy is the same ciphertext as the cloud object; the capability record holds no secret.
 // A key that belongs to a profile is read and written for the selected profile; everything else is shared by the browser.
 async value(key){if(SLOT_KEYS.includes(key))key=(await this.prefix())+key;const db=await this.db();try{return await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readonly'),r=tx.objectStore(STORE).get(key);let result=null;r.onsuccess=()=>result=r.result??null;tx.oncomplete=()=>resolve(result);tx.onerror=()=>reject(Error('Could not read local data'));tx.onabort=()=>reject(Error('Local data read aborted'))})}finally{db.close()}}
 async put(key,value){if(SLOT_KEYS.includes(key))key=(await this.prefix())+key;const db=await this.db();try{await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readwrite');tx.objectStore(STORE).put(value,key);tx.oncomplete=resolve;tx.onerror=()=>reject(Error('Could not save local data'));tx.onabort=()=>reject(Error('Local data save aborted'))})}finally{db.close()}}
 async readSnapshotCache(object){const entry=await this.value('snapshot-cache');return entry&&entry.object===object&&typeof entry.text==='string'?entry.text:null}
 async writeSnapshotCache(object,text){if(typeof object!=='string'||!/^qvault\/[a-f0-9-]{36}\/[a-f0-9-]{36}\.json$/.test(object)||typeof text!=='string')throw Error('Invalid snapshot copy');if(text.length>2*1024*1024+65536)throw Error('Snapshot copy is too large');await this.put('snapshot-cache',{object,text})}
 // How long an unlocked vault may sit unused before it locks itself. Not a secret; kept beside the profile.
 // The saved password generator settings of this browser; null until they were saved once or if what is stored is not valid.
 async readGenerator(){const v=await this.value('generator');try{return v?generatorOptions(v):null}catch{return null}}
 async writeGenerator(v){await this.put('generator',generatorOptions(v))}
 async readLockMinutes(){const v=await this.value('lock-minutes');return LOCK_MINUTES.includes(v)?v:null}
 async writeLockMinutes(v){if(!LOCK_MINUTES.includes(v))throw Error('Invalid lock time');await this.put('lock-minutes',v)}
 // Whether showing a saved password in the editor needs the passkey again. On unless the person turned it off.
 async readConfirmReveal(){return (await this.value('confirm-reveal'))!==false}
 async writeConfirmReveal(v){if(typeof v!=='boolean')throw Error('Invalid setting');await this.put('confirm-reveal',v)}
 // Clearing the clipboard 30 seconds after a copy: on unless turned off.
 async readClipboardClear(){return (await this.value('clipboard-clear'))!==false}
 async writeClipboardClear(v){if(typeof v!=='boolean')throw Error('Invalid setting');await this.put('clipboard-clear',v)}
 async readCapability(){const c=await this.value('sync-capability');return c&&typeof c.profileId==='string'&&typeof c.bucket==='string'&&typeof c.region==='string'&&['shared','single'].includes(c.mode)&&Number.isFinite(c.checkedAt)?c:null}
 async writeCapability({profileId,bucket,region,mode,checkedAt}){if(typeof profileId!=='string'||typeof bucket!=='string'||typeof region!=='string'||!['shared','single'].includes(mode)||!Number.isFinite(checkedAt))throw Error('Invalid capability record');await this.put('sync-capability',{profileId,bucket,region,mode,checkedAt})}

 async reset(expectedRevision,kind='profile'){
  if(typeof expectedRevision!=='string'||!/^[a-f0-9-]{36}$/.test(expectedRevision))throw Error('Refresh Setup before resetting this device');
  const P=await this.prefix(),db=await this.db();try{await new Promise((resolve,reject)=>{
   const tx=db.transaction(STORE,'readwrite'),store=tx.objectStore(STORE),r=store.get(P+(kind==='settings'?'setup-storage':KEY));let conflict=false;
   r.onsuccess=()=>{if(r.result?.revision!==expectedRevision){conflict=true;tx.abort();return}const active=store.get(P+KEY);active.onsuccess=()=>{if(kind==='settings'&&active.result){conflict=true;tx.abort();return}for(const k of SLOT_KEYS)store.delete(P+k)}};
   tx.oncomplete=resolve;tx.onabort=()=>reject(Error(conflict?'Profile changed. Open Reset this device again and review it.':'Local reset aborted'));tx.onerror=()=>reject(Error('Could not reset this device'));
  })}finally{db.close()}
 }

}
// A lease prevents two unlocked tabs from using the same sidecar identities and
// consuming each other's protocol messages. It is released on lock or tab close.
export async function acquireProfileLease(locks=globalThis.navigator?.locks){
 if(!locks?.request)throw Error('This browser does not support exclusive QVault sessions');
 let release;const done=new Promise(r=>{release=r});let resolveReady,rejectReady;const ready=new Promise((r,j)=>{resolveReady=r;rejectReady=j});
 const request=locks.request('qvault-profile-session',{mode:'exclusive',ifAvailable:true},async lock=>{if(!lock){rejectReady(Error('QVault is already unlocked in another tab'));return}resolveReady(release);await done});request.catch(rejectReady);
 return ready;
}
