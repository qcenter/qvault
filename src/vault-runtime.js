import {storageCredentialsFor} from './storage-config.js';
import {ProfileStore,acquireProfileLease} from './profile-store.js';
import {openProfile,sealProfile} from './profile-crypto.js';
import {validateProfilePayload,blsPublicKey} from './participant-state.js';
import {SyncTransport,SyncUnavailable} from './sync-transport.js';
import {SingleDeviceSession} from './single-device-session.js';
import {SyncSession} from './sync-session.js';
import {entryVersion} from './sync-merge.js';
import {loadCloudVault,saveCloudVault,generatePassword} from './cloud-vault.js';
import {LocalKeyPeer} from './local-peer.js';
import {generatorOptions,GENERATOR_DEFAULT} from './password-generator.js';
import {BlsKeyPeer} from './bls-peer.js';
import {fromBase64} from './profile-crypto.js';
import {normalizeTotp,totpCode,totpUri} from './totp.js';
import {passwordHealth} from './password-health.js';
import {lookalikeOf} from './lookalike.js';
import {protectedKeys,sealPassword,openPassword} from './protected-entry.js';
// An entry's optional parts (a note, the setup key for one-time codes), carried over whenever an entry is rebuilt.
const extras=e=>({...(e?.note?{note:e.note}:{}),...(e?.totp?{totp:e.totp}:{})});
export class BrowserParticipant{
 constructor(){this.worker=new Worker(new URL('./engine.js',import.meta.url),{type:'module'});this.pending=new Map();this.next=1;this.closed=false;
  this.worker.onmessage=({data:r})=>{if(r?.event){try{this.onEvent?.(r)}catch{}return}const p=this.pending.get(r.id);if(!p)return;this.pending.delete(r.id);clearTimeout(p.timer);r.error?p.reject(Error(r.error)):p.resolve(r.data)};
  this.worker.onerror=()=>this.stop();
 }
 call(action,args={},timeout=90000){return new Promise((resolve,reject)=>{if(this.closed)return reject(Error('Vault locked'));const id=this.next++,timer=setTimeout(()=>{this.pending.delete(id);reject(Error('Service request timed out'))},timeout);this.pending.set(id,{resolve,reject,timer});this.worker.postMessage({id,action,...args})})}
 stop(){this.closed=true;this.worker.terminate();for(const p of this.pending.values()){clearTimeout(p.timer);p.reject(Error('Vault locked'))}this.pending.clear()}
}
function sameOrigin(entry,origin){try{return new URL(entry.url).origin===origin&&new URL(origin).protocol==='https:'}catch{return false}}
export class VaultRuntime{
 constructor({store=new ProfileStore(),lease=acquireProfileLease,makePeer=()=>new BrowserParticipant(),load=loadCloudVault,save=saveCloudVault,makeTransport=o=>new SyncTransport(o),makeSync=o=>new SyncSession(o),now=()=>Date.now(),idleMs=300000,syncIntervalMs=20000,notifications=null,onChange=null,onState=null,onCopied=null}={}){Object.assign(this,{store,lease,makePeer,load,save,makeTransport,makeSync,now,idleMs,syncIntervalMs,notifications,onChange,onState,onCopied});this.reported=false;this.peers=[];this.entries=[];this.epoch=0;this.busy=false;this.handle=null;this.release=null;this.abort=new AbortController();this.deadline=0;this.syncState='locked';this.lastSync=0;}
 expire(){if(this.handle&&this.now()>=this.deadline)this.lock()}
 touch(){this.deadline=this.now()+this.idleMs;clearTimeout(this.timer);this.timer=setTimeout(()=>this.expire(),this.idleMs)}
 lock(){this.epoch++;this.listening=false;this.channel=null;this.abort.abort();this.abort=new AbortController();for(const p of this.peers)p.stop();this.peers=[];this.apiPeer?.stop();this.apiPeer=null;this.sync?.close();this.sync=null;this.entries=[];this.sealKey=null;this.handle=null;this.payload=null;this.revision=null;this.busy=false;this.syncJob=null;this.syncState='locked';clearInterval(this.poller);clearTimeout(this.timer);this.release?.();this.release=null;this.report(false);return {unlocked:false}}
 report(unlocked){if(unlocked===this.reported)return;this.reported=unlocked;try{this.onState?.(unlocked)}catch{}}
 check(epoch){if(epoch!==this.epoch)throw Error('Vault locked')}
 // Changing which profile this browser works with: the open vault is locked first, and the exclusive session keeps Setup, restore and an unlock elsewhere out while it happens.
 async withProfiles(fn){this.lock();
  // The lock just given up above is handed back a moment later, so the exclusive session is asked for a few times before giving up.
  let release=null,refused=null;for(let attempt=0;attempt<20&&!release;attempt++){try{release=await this.lease()}catch(e){refused=e;await new Promise(r=>setTimeout(r,50))}}if(!release)throw refused;
  try{await fn()}finally{release()}return this.status()}
 async status(){const record=await this.store.read(),saved=!!record;this.expire();const listed=await this.store.listProfiles?.();return {unlocked:!!this.handle,saved,...(listed?{profile:(({id,name})=>({id,name}))(listed.profiles.find(p=>p.id===listed.active)),profiles:listed.profiles}:{}),confirmReveal:(await this.store.readConfirmReveal?.())??true,clipboardClear:(await this.store.readClipboardClear?.())??true,generator:(await this.store.readGenerator?.())??{...GENERATOR_DEFAULT},lockMinutes:(await this.store.readLockMinutes?.())??Math.round(this.idleMs/60000),auth:'passkey',busy:this.busy&&!this.syncJob,syncing:!!this.syncJob,syncState:this.syncState,lastSync:this.lastSync,revision:this.sync?.head?.state.revision??this.sync?.payload?.vault?.object??null,pending:!!this.sync?.payload?.sync?.pending,conflicts:this.sync?.conflicts?.length||0,mode:this.sync?.mode||'shared-sync'}}
 async mpc(payload,fn,signal,epoch){
  // Hosted topology: the one local participant started at unlock stays alive until lock, so every key operation of a session uses the same peer channel.
  if(payload.topology==='hosted'||payload.topology==='local'){this.check(epoch);return fn(this.apiPeer,AbortSignal.any([signal,this.abort.signal]))}
  const api=this.apiPeer;const active=[];
  try{
   const baseline=await api.call('pending-tasks',{sidecarIds:payload.participants.map(p=>p.sidecarId)},30000);this.check(epoch);
   await Promise.all(payload.participants.map(async state=>{const p=this.makePeer();this.peers.push(p);active.push(p);const r=await p.call('start',{credentials:payload.credentials,restore:state,syncSession:true,ignoreTaskIds:baseline.ids,preparationBackend:'rust'});this.check(epoch);if(r.sidecarId!==state.sidecarId)throw Error('Restored participant changed identity')}));
   this.check(epoch);return await fn(api,AbortSignal.any([signal,this.abort.signal]));
  }finally{for(const p of active)p.stop();this.peers=this.peers.filter(p=>!active.includes(p))}
 }
 async unlock(secret){
  if(this.handle){this.touch();return {unlocked:true}}
  const epoch=this.epoch;
  try{
   const release=await this.lease();if(epoch!==this.epoch){release();throw Error('Vault locked')}this.release=release;
   const record=await this.store.read();this.check(epoch);if(!record)throw Error('No protected profile. Open setup to create and save one.');
   const opened=await openProfile(record,secret);this.check(epoch);const payload=validateProfilePayload(opened.payload);
   // The public half of the protected-entry key pair is kept for sealing; the private half is wiped at once (see protected-entry.js).
   try{const pair=await protectedKeys(record,secret);pair.privateKey.fill(0);this.sealKey=pair.publicKey}catch{this.sealKey=null}this.check(epoch);
   if(payload.topology==='local')this.apiPeer=new LocalKeyPeer();
   else{this.apiPeer=this.makePeer();await this.apiPeer.call('observe-start',{credentials:payload.credentials,keyId:payload.keyId},15000);this.check(epoch);
   const ready=await this.apiPeer.call('ready',{keyId:payload.keyId,sidecarId:payload.participants[0].sidecarId},30000);this.check(epoch);if(!ready.ready)throw Error('Saved QKMS key is not ready');}
   if(payload.topology==='hosted'){const saved=payload.participants[0],baseline=await this.apiPeer.call('pending-tasks',{sidecarIds:[saved.sidecarId]},30000);this.check(epoch);if(!Array.isArray(baseline?.ids))throw Error('Could not list pending key tasks');const local=this.makePeer();this.peers.push(local);const started=await local.call('start',{credentials:payload.credentials,restore:saved,hosted:true,syncSession:true,ignoreTaskIds:baseline.ids,preparationBackend:'rust'});this.check(epoch);if(started.sidecarId!==saved.sidecarId)throw Error('Restored participant changed identity')}
   // A BLS vault key signs instead of decrypting: its key layer stands in front of the API client from here on.
   if(payload.topology==='hosted'&&payload.participants[0]?.kind==='bls')this.apiPeer=new BlsKeyPeer(this.apiPeer,payload.keyId,{publicKey:blsPublicKey(payload.participants[0])});
   const deviceId=await this.store.getDeviceId();this.check(epoch);
   const transport=this.makeTransport({credentials:storageCredentialsFor(payload),profileId:opened.handle.profileId,keyId:payload.keyId,handle:opened.handle});
   let singleDevice=false;
   // The storage capability check costs several requests. Its result is reused briefly, and only for the same profile and bucket.
   const storageInfo=storageCredentialsFor(payload),linked=!!(payload.sync?.generation||payload.sync?.pending);let known=null;try{known=await this.store.readCapability?.()}catch{}this.check(epoch);
   const age=known?this.now()-known.checkedAt:-1,fresh=known&&known.profileId===opened.handle.profileId&&known.bucket===storageInfo.bucket&&known.region===storageInfo.region&&age>=0&&age<(known.mode==='single'?86400000:3600000);
   if(fresh&&known.mode==='shared')transport.verified=true;
   else if(fresh&&known.mode==='single'&&!linked)singleDevice=true;
   else{
    try{await transport.verify(this.abort.signal);this.check(epoch)}catch(e){this.check(epoch);if(!(e instanceof SyncUnavailable))throw e;if(linked)throw Error('Cloud sync is unavailable. This linked profile cannot safely switch to local snapshots. Your saved profile and pending changes are retained.');singleDevice=true;}
    try{await this.store.writeCapability?.({profileId:opened.handle.profileId,bucket:storageInfo.bucket,region:storageInfo.region,mode:singleDevice?'single':'shared',checkedAt:this.now()})}catch{}this.check(epoch);
   }
   const cache=typeof this.store.readSnapshotCache==='function'?{get:object=>this.store.readSnapshotCache(object),put:(object,text)=>this.store.writeSnapshotCache(object,text)}:undefined;
   this.sync=(singleDevice?o=>new SingleDeviceSession(o):this.makeSync)({transport,cache,store:this.store,recordRevision:record.revision,handle:opened.handle,payload,deviceId,peer:this.apiPeer,load:this.load,save:this.save,signal:this.abort.signal,check:()=>this.check(epoch),onLost:()=>{if(epoch===this.epoch)this.lock()},withMpc:(fn,signal)=>this.mpc(payload,fn,signal,epoch)});
   this.syncState='checking';await this.sync.init();this.check(epoch);const minutes=await this.store.readLockMinutes?.();this.check(epoch);if(minutes)this.idleMs=minutes*60000;this.handle=opened.handle;this.adoptSync();this.touch();this.poller=setInterval(()=>{if(!this.listening)this.background()},this.syncIntervalMs);this.report(true);
   if(this.notifications){
    this.channel=this.notifications({cache:{read:()=>this.store.value('notification-binding'),write:value=>this.store.put('notification-binding',value)},credentials:storageInfo,profileId:opened.handle.profileId,deviceId,signal:this.abort.signal});
    void this.channel.listen(async()=>{
     this.check(epoch);
     if(this.syncJob)await this.syncJob;
     this.check(epoch);
     if(this.busy)throw Error('Vault operation in progress');
     const refresh=this.background();
     if(!refresh)throw Error('Vault locked');
     await refresh;
    },ready=>{if(epoch===this.epoch)this.listening=ready});
   }
   return {unlocked:true};
  }catch(e){if(epoch===this.epoch)this.lock();throw e}
 }
 adoptSync(){this.entries=this.sync.entries;this.payload=this.sync.payload;this.revision=this.sync.recordRevision;this.lastSync=this.now();this.syncState=this.sync.mode==='single-device'?'Single-computer mode · cloud snapshots saved · automatic sync unavailable':this.sync.conflicts?.length?'conflict-copies-preserved':'synced'}
 async performSync(){
  const previous=this.sync.head?.state.revision??this.payload.vault?.object;
  this.syncState='checking';await this.sync.sync();this.adoptSync();
  if(previous!==(this.sync.head?.state.revision??this.payload.vault?.object))this.onChange?.();
 }
 background(){this.expire();if(!this.handle||this.busy)return;const epoch=this.epoch;this.busy=true;const refresh=this.performSync();const job=refresh.catch(e=>{if(epoch===this.epoch)this.syncState=e.message}).finally(()=>{if(epoch===this.epoch){this.busy=false;if(this.syncJob===job)this.syncJob=null}});this.syncJob=job;return refresh;}
 async commit(entries,base=this.entries){try{await this.sync.commit(entries,base);this.adoptSync();this.touch();this.sync.prune?.();this.channel?.publish().catch(()=>{});return {saved:true,conflicts:this.sync.conflicts.length,mode:this.sync.mode||'shared-sync'}}catch(e){this.syncState=e.message;throw Error(e.message+(this.sync?.payload?.sync?.pending?' Pending changes remain encrypted locally and will retry.':''))}}
 // A replaced password is kept with its entry (one step back), so a change that the website refused is not lost.
 // Runs fn after the passkey or recovery key in the request has been proven against the saved profile. fn gets open(sealed,id),
 // which opens a protected password; the private key it needs exists only inside this call.
 async withSecret(m,fn){let prf=null;try{if(typeof m.prf==='string')prf=fromBase64(m.prf,64);const secret=prf?{prf}:typeof m.recoveryKey==='string'&&m.recoveryKey?{recoveryKey:m.recoveryKey}:null;if(!secret)throw Error('Confirm with your passkey or recovery key');
   const record=await this.store.read();await openProfile(record,secret);let keys=null;const open=async(sealed,id)=>{keys??=await protectedKeys(record,secret);return openPassword(keys,sealed,id)};
   try{return await fn(open)}finally{keys?.privateKey.fill(0)}}finally{prf?.fill(0)}}
 seal(password,id){return sealPassword(this.sealKey,password,id)}
 kept(before,password){if(!before)return {};if(before.password&&before.password!==password)return {previous:{password:before.password,at:new Date(this.now()).toISOString()}};return before.previous?{previous:before.previous}:{}}
 async command(m){
  this.expire();if(m.action==='lock')return this.lock();if(m.action==='status')return this.status();if(m.action==='set-lock-minutes'){await this.store.writeLockMinutes(m.minutes);this.idleMs=m.minutes*60000;if(this.handle)this.touch();return this.status()}// Turning the passkey check off locks the vault, so finding it open is not enough to switch the check off.
  if(m.action==='select-profile')return this.withProfiles(()=>this.store.selectProfile(m.id));
  if(m.action==='add-profile')return this.withProfiles(()=>this.store.addProfile(m.name));
  if(m.action==='rename-profile')return this.withProfiles(()=>this.store.renameProfile(m.id,m.name));
  if(m.action==='remove-profile')return this.withProfiles(()=>this.store.removeProfile(m.id));
  // A window reports that it copied a password or a code; the clipboard is cleared 30 seconds later unless that is turned off.
  if(m.action==='copied'){const on=((await this.store.readClipboardClear?.())??true)&&typeof this.onCopied==='function';return {clearAfter:on?(this.onCopied()?.clearAfter??30):0}}
  if(m.action==='set-clipboard-clear'){if(typeof m.value!=='boolean')throw Error('Invalid setting');await this.store.writeClipboardClear(m.value);return this.status()}
  if(m.action==='set-generator'){await this.store.writeGenerator(generatorOptions(m.options));return this.status()}
  if(m.action==='set-confirm-reveal'){if(typeof m.value!=='boolean')throw Error('Invalid setting');await this.store.writeConfirmReveal(m.value);if(!m.value)this.lock();return this.status()}
  if(this.syncJob)await this.syncJob;if(this.busy)throw Error('A vault operation is still running');
  this.busy=true;const epoch=this.epoch;
  try{
   if(m.action==='unlock'){let prf=null;try{if(typeof m.prf==='string')prf=fromBase64(m.prf,64);return await this.unlock(prf?{prf}:{recoveryKey:typeof m.recoveryKey==='string'?m.recoveryKey:''})}finally{prf?.fill(0)}}
   if(!this.handle)throw Error('Vault locked. Open QVault and unlock it.');if(!m.passive)this.touch();
   if(m.action==='sync'){await this.performSync();return this.status()}
   // With options: exactly those (the popup's controls). Without: this browser's saved settings (the Q button on a page).
   if(m.action==='generate')return {password:generatePassword(m.options!==undefined?generatorOptions(m.options):(await this.store.readGenerator?.())??undefined)};
   if(['list','get','all-entries'].includes(m.action)&&!this.listening&&this.now()-this.lastSync>=15000)await this.performSync();
   // Lists carry no password; of its health only the flags (weak, reused), counted over the whole vault.
   const health=['list','all-entries'].includes(m.action)?passwordHealth(this.entries):null;
   if(m.action==='all-entries')return Promise.all(this.entries.map(async e=>({id:e.id,title:e.title,username:e.username,url:e.url,version:await entryVersion(e),...(e.totp?{totp:true}:{}),...(e.sealed?{protected:true}:{}),...health.get(e.id)})));
   // Import from another password manager (rows already read from its CSV on the Backup & restore page). A login the vault
   // already has for the same website and username is left as it is; rows without an https website or a password are counted, not taken.
   if(m.action==='import'){if(!Array.isArray(m.entries)||!m.entries.length)throw Error('Nothing to import');if(m.entries.length>2000)throw Error('Too many rows to import at once');
    const next=this.entries.map(e=>({...e})),seen=new Set(next.map(e=>{try{return new URL(e.url).origin+'\n'+e.username}catch{return ''}}));let added=0,skipped=0,rejected=0;
    for(const row of m.entries){let site=null;try{const u=new URL(row?.url);if(u.protocol==='https:')site=u.origin}catch{}
     if(!site||typeof row.password!=='string'||!row.password||row.password.length>4096||typeof row.username!=='string'||row.username.length>4096||typeof row.title!=='string'){rejected++;continue}
     const key=site+'\n'+row.username;if(seen.has(key)){skipped++;continue}seen.add(key);let totp;try{if(typeof row.totp==='string'&&row.totp)totp=normalizeTotp(row.totp)}catch{}
     next.push({id:crypto.randomUUID(),title:(row.title.trim()||new URL(site).hostname).slice(0,4096),url:site,username:row.username,password:row.password,...(typeof row.note==='string'&&row.note?{note:row.note.slice(0,4096)}:{}),...(totp?{totp}:{})});added++}
    if(next.length>1000)throw Error('A vault holds at most 1000 entries; this import would make '+next.length+'.');if(added)await this.commit(next);return {added,skipped,rejected}}
   // Export for moving to another password manager: every entry with its password, only after the passkey or recovery key is proven again.
   if(m.action==='export')return this.withSecret(m,async open=>({entries:await Promise.all(this.entries.map(async e=>({title:e.title,url:e.url,username:e.username,password:e.sealed?await open(e.sealed,e.id):e.password,...(e.note?{note:e.note}:{}),...(e.totp?{totp:totpUri(e.totp,e.title,e.username)}:{})})))}));
   const origin=new URL(m.origin);if(origin.protocol!=='https:'||origin.origin!==m.origin)throw Error('An exact HTTPS website is required');
   const find=()=>{const entry=this.entries.find(e=>e.id===m.id&&sameOrigin(e,m.origin));if(!entry)throw Error('Entry not found for this website');return entry};
   if(m.action==='list')return Promise.all(this.entries.filter(e=>sameOrigin(e,m.origin)).slice(0,100).map(async e=>({id:e.id,title:e.title,username:e.username,version:await entryVersion(e),...(e.totp?{totp:true}:{}),...(e.sealed?{protected:true}:{}),...health.get(e.id)})));
   // Phishing warning: does this address resemble a saved site without being one? Nothing is asked when the address itself has a saved login.
   if(m.action==='lookalike')return {similar:this.entries.some(e=>sameOrigin(e,m.origin))?null:lookalikeOf(m.origin,this.entries.map(e=>e.url))};
   // The editor gets the entry without its password while the passkey check is on; filling still gets the password.
   // The setup key for one-time codes is never handed out: the answer says only that one is saved.
   if(m.action==='get'){const {previous,totp,sealed,...rest}=find(),entry={...rest,...(totp?{hasTotp:true}:{}),...(sealed?{protected:true}:{})};
    if(m.forEdit===true)return sealed||((await this.store.readConfirmReveal?.())??true)?{...entry,password:'',passwordHidden:true}:entry;
    // A protected password is opened for this one use, and only with the passkey or recovery key in the request.
    if(!sealed)return entry;if(typeof m.prf!=='string'&&!m.recoveryKey)return {...entry,password:'',needsPasskey:true};
    return this.withSecret(m,async open=>({...entry,password:await open(sealed,rest.id)}))}
   // The current one-time code of one entry, made here from its saved setup key.
   if(m.action==='totp-code'){const entry=find();if(!entry.totp)throw Error('This entry has no one-time code');return totpCode(entry.totp,this.now())}
   // Show one password after the passkey or recovery key has been proven again against the saved profile.
   if(m.action==='reveal'){const entry=find();return this.withSecret(m,async open=>({title:entry.title,username:entry.username,password:entry.sealed?await open(entry.sealed,entry.id):entry.password,...(entry.previous?{previous:{password:entry.previous.sealed?await open(entry.previous.sealed,entry.id):entry.previous.password,at:entry.previous.at}}:{})}))}
   if(m.action==='delete'){const entry=find();if(m.expectedVersion&&m.expectedVersion!==await entryVersion(entry))throw Error('This entry changed on another device. Refresh and review it before deleting.');return await this.commit(this.entries.filter(e=>e.id!==m.id))}
   // Save a login from a web form. The same username, or failing that the same password (a generated one saved before the username was typed), updates that entry instead of adding another.
   // A form without a username (a change-password page) updates the website's only saved login; with several saved it adds a separate entry rather than guessing.
   if(m.action==='save-login'||m.action==='check-login'){if(typeof m.username!=='string'||typeof m.password!=='string'||!m.password)throw Error('A password is needed to save a login');
    const mine=this.entries.filter(e=>sameOrigin(e,m.origin)),match=(m.username&&mine.find(e=>e.username===m.username))||mine.find(e=>!e.sealed&&e.password===m.password)||(!m.username&&mine.length===1?mine[0]:null);
    // Asked before offering to save: is this exact login saved, saved with something different, or new? Nothing is stored.
    // A protected password cannot be compared without the passkey, so a login typed for a protected entry counts as saved and is not asked about.
    if(m.action==='check-login'&&match?.sealed)return {state:'saved'};
    if(m.action==='check-login')return {state:!match?'new':match.password===m.password&&(!m.username||match.username===m.username)?'saved':'changed'};
    if(match?.sealed){const at=new Date(this.now()).toISOString(),next={id:match.id,title:match.title,url:m.origin,username:m.username||match.username||'',password:'',sealed:await this.seal(m.password,match.id),...extras(match),previous:{password:'',sealed:match.sealed,at}};return {...await this.commit([...this.entries.filter(e=>e.id!==next.id),next]),updated:true}}
    const next={id:match?.id||crypto.randomUUID(),title:match?.title||origin.hostname,url:m.origin,username:m.username||match?.username||'',password:m.password,...extras(match),...this.kept(match,m.password)};
    if(match&&match.username===next.username&&match.password===next.password)return {saved:true,unchanged:true,updated:false};
    return {...await this.commit([...this.entries.filter(e=>e.id!==next.id),next]),updated:!!match}}
   if(m.action==='put'){
    const entry=m.entry;if(!entry||typeof entry.title!=='string'||!entry.title.trim()||typeof entry.username!=='string'||typeof entry.password!=='string')throw Error('Enter title, username and password');
    if(m.create&&(!m.id||!/^[a-f0-9-]{36}$/.test(m.id)))throw Error('Invalid new entry ID');
    const before=m.id?this.entries.find(e=>e.id===m.id):null;if(before&&!sameOrigin(before,m.origin))throw Error('Entry belongs to another website');if(m.id&&!m.create)find();
    // Edited without the password on screen: an empty field keeps the saved one, and the baseline's unknown password counts as unchanged.
    let password=entry.password;if(m.hiddenPassword===true){if(!before)throw Error('Entry not found for this website');if(password==='')password=before.password;if(m.base)m={...m,base:{...m.base,password:before.password}}}
    let base=this.entries.map(e=>({...e}));if(m.base){if(m.base.id!==m.id||!sameOrigin(m.base,m.origin))throw Error('Invalid edited entry baseline');base=base.filter(e=>e.id!==m.id);base.push({id:m.base.id,...Object.fromEntries(['title','url','username','password'].map(k=>[k,m.base[k]])),...extras({note:typeof m.base.note==='string'?m.base.note:'',totp:before?.totp}),...(before?.sealed?{sealed:before.sealed}:{})})}
    // Note and setup key: left out of the request they stay as saved; an empty note clears it; totp null removes the key.
    if(entry.note!==undefined&&(typeof entry.note!=='string'||entry.note.length>4096))throw Error('The note is too long');
    const note=entry.note===undefined?before?.note:entry.note,totp=entry.totp===null?undefined:typeof entry.totp==='string'&&entry.totp.trim()?normalizeTotp(entry.totp):before?.totp;
    // Protection (the passkey for every use): left out of the request it stays as it is. Turning it on or saving a new password needs
    // no passkey, because sealing uses the public key. Turning it off needs the password typed again: the vault cannot open the saved one by itself.
    const id=m.id||crypto.randomUUID(),was=!!before?.sealed,protect=entry.protect===undefined?was:entry.protect===true,typed=entry.password,at=new Date(this.now()).toISOString();let secured={};
    if(entry.protect!==undefined&&typeof entry.protect!=='boolean')throw Error('Invalid entry');
    if(protect){
     if(typed)secured={sealed:await this.seal(typed,id),...(was?{previous:{password:'',sealed:before.sealed,at}}:before?.password&&before.password!==typed?{previous:{password:'',sealed:await this.seal(before.password,id),at}}:{})};
     else if(was)secured={sealed:before.sealed,...(before.previous?{previous:before.previous}:{})};
     else{if(!before?.password)throw Error('A protected entry needs a password');secured={sealed:await this.seal(before.password,id),...(before.previous?.password?{previous:{password:'',sealed:await this.seal(before.previous.password,id),at:before.previous.at}}:{})}}
     password='';
    }else if(was){if(!typed)throw Error('To remove the protection, type the password again. Use Show to see it first.');password=typed}
    const next={id,title:entry.title.trim(),url:m.origin,username:entry.username,password,...extras({note,totp}),...(protect?secured:was?{}:this.kept(before,password))};
    if(m.create)base=base.filter(e=>e.id!==next.id);
    return await this.commit([...this.entries.filter(e=>e.id!==next.id),next],base);
   }
   throw Error('Unsupported vault request');
  }finally{if(epoch===this.epoch)this.busy=false}
 }
}
