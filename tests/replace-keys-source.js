import assert from 'node:assert/strict';
import {IDBFactory} from 'fake-indexeddb';
import {openProfile,sealProfile,addPasskeyToProfile} from '../src/profile-crypto.js';
import {createPasskey,passkeySecret} from '../src/passkey.js';
import {SetupPasskeyVault} from '../src/setup-passkey.js';
import {validateProfilePayload} from '../src/participant-state.js';
import {ProfileStore} from '../src/profile-store.js';
// Replacing a vault's keys after a computer was lost. Synthetic authenticator, fake IndexedDB, real profile crypto.
// Reading and rewriting the cloud vault are stand-ins here; the real path runs in the browser tests.
function authenticator(){
 const secrets=new Map();const out=(id,salt)=>Uint8Array.from(secrets.get(id),(b,i)=>b^salt[i%salt.length]).buffer;
 return {create:async o=>{const raw=crypto.getRandomValues(new Uint8Array(20)),id=Buffer.from(raw).toString('base64');secrets.set(id,crypto.getRandomValues(new Uint8Array(32)));return {rawId:raw.buffer,getClientExtensionResults:()=>({prf:{enabled:true}})}},
  get:async o=>{const allowed=o.publicKey.allowCredentials.map(c=>Buffer.from(new Uint8Array(c.id)).toString('base64')).find(id=>secrets.has(id));if(!allowed)throw Object.assign(Error('x'),{name:'NotAllowedError'});const url=allowed.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');return {rawId:Uint8Array.from(Buffer.from(allowed,'base64')).buffer,getClientExtensionResults:()=>({prf:{results:{first:out(allowed,o.publicKey.extensions.prf.evalByCredential[url].first)}}})}}};
}
const credentials={accessKey:'FICTIONAL_OLD_ACCESS_1234',secretKey:'FICTIONAL_OLD_SECRET',region:'q-world-1',bucket:'qvault-replace'};
const fresh={accessKey:'FICTIONAL_NEW_ACCESS_5678',secretKey:'FICTIONAL_NEW_SECRET'};
const entries=[{id:crypto.randomUUID(),title:'One',url:'https://one.test',username:'u1',password:'FICTIONAL_ENTRY_ONE',previous:{password:'FICTIONAL_OLDER',at:'2026-01-01T00:00:00.000Z'}},{id:crypto.randomUUID(),title:'Two',url:'https://two.test',username:'u2',password:'FICTIONAL_ENTRY_TWO'}];
const RK=/^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/;
async function vault(options={}){
 const store=new ProfileStore(new IDBFactory()),auth=authenticator(),seen={checks:0,read:null,write:null};
 const make=(extra={})=>new SetupPasskeyVault({store,lease:async()=>()=>{},ensure:async({credentials:c})=>{seen.checks++;seen.checked=c;return {ready:true}},passkey:()=>createPasskey({container:auth}),secret:slots=>passkeySecret({container:auth,slots}),
  read:async o=>{seen.read=o;return structuredClone(entries)},write:async o=>{seen.write=o;return o.record},...options,...extra});
 const first=await make().create({credentials:{accessKey:credentials.accessKey,secretKey:credentials.secretKey,region:credentials.region},bucket:credentials.bucket,qkms:!!options.hostedKey});
 return {store,auth,seen,make,first};
}

// 1. The vault moves to a new profile: new id, new profile key, new recovery key, new local vault key, new access details; the entries are carried over.
{
 const {store,auth,seen,make,first}=await vault(),before=await store.read(),old=validateProfilePayload((await openProfile(before,{recoveryKey:first.recoveryKey})).payload),phases=[];
 const result=await make().replaceKeys({credentials:fresh,onProgress:p=>phases.push(p)});
 assert.match(result.recoveryKey,RK);assert.notEqual(result.recoveryKey,first.recoveryKey);assert.equal(result.entries,2);assert.equal(result.oldAccessKeyEnd,'1234');
 assert.deepEqual(phases,['passkey-confirm','checking','reading','rewriting','saving','keys-replaced']);
 const after=await store.read();assert.notEqual(after.profileId,before.profileId);assert.equal(result.profileId,after.profileId);
 assert.deepEqual(after.slots.map(s=>s.type).sort(),['passkey','recovery']);assert.equal(after.slots.find(s=>s.type==='passkey').credentialId,before.slots.find(s=>s.type==='passkey').credentialId);
 await assert.rejects(()=>openProfile(after,{recoveryKey:first.recoveryKey}),/does not open/);
 const secret=await passkeySecret({container:auth,slots:after.slots}),next=validateProfilePayload((await openProfile(after,{prf:secret.prf})).payload);
 assert.deepEqual(validateProfilePayload((await openProfile(after,{recoveryKey:result.recoveryKey})).payload),next);
 assert.deepEqual(next.credentials,{...fresh,region:credentials.region,bucket:credentials.bucket});assert.notEqual(next.localKey,old.localKey);assert.equal(Buffer.from(next.localKey,'base64').length,32);assert.equal(next.topology,'local');assert.equal(next.sync,undefined);
 const text=JSON.stringify(after);for(const s of [fresh.secretKey,fresh.accessKey,credentials.secretKey,result.recoveryKey,'FICTIONAL_ENTRY_ONE'])assert.ok(!text.includes(s));
 // The old vault was read as it is (old profile, old local key) but already with the new access details: that proves the new key can read it.
 assert.equal(seen.read.record.profileId,before.profileId);const source=validateProfilePayload((await openProfile(seen.read.record,{prf:secret.prf})).payload);assert.equal(source.localKey,old.localKey);assert.equal(source.credentials.accessKey,fresh.accessKey);
 assert.equal(seen.checked.accessKey,fresh.accessKey);assert.equal(seen.checked.bucket,credentials.bucket);
 // The new vault got every entry, unchanged, under the new profile.
 assert.deepEqual(seen.write.entries,entries);assert.equal(seen.write.record.profileId,after.profileId);
}
// 2. Anything that goes wrong leaves the saved profile exactly as it was.
{
 const {store,seen,make}=await vault(),frozen=await store.read(),same=async()=>assert.deepEqual(await store.read(),frozen);
 await assert.rejects(()=>make().replaceKeys({credentials:{accessKey:credentials.accessKey,secretKey:'X'}}),/already uses/);await same();
 await assert.rejects(()=>make().replaceKeys({credentials:{accessKey:'ONLY',secretKey:''}}),/Enter the new access key/);await same();assert.equal(seen.checks,1,'no storage check before the input is complete');
 await assert.rejects(()=>make({ensure:async()=>{throw Error('FICTIONAL_BUCKET_DENIED')}}).replaceKeys({credentials:fresh}),/FICTIONAL_BUCKET_DENIED/);await same();
 await assert.rejects(()=>make({read:async()=>{throw Error('FICTIONAL_READ_FAILURE')}}).replaceKeys({credentials:fresh}),/could not be read with the new access key[\s\S]*Nothing was changed/);await same();
 await assert.rejects(()=>make({write:async()=>{throw Error('FICTIONAL_WRITE_FAILURE')}}).replaceKeys({credentials:fresh}),/could not be saved under the new keys[\s\S]*Nothing was changed/);await same();
 const stranger=authenticator(),sp=await createPasskey({container:stranger});await assert.rejects(()=>make({secret:async()=>({prf:sp.prf,credentialId:sp.credentialId})}).replaceKeys({credentials:fresh}),/does not open/);await same();
 // a rewritten profile that lost an entry is refused
 await assert.rejects(()=>make({write:async o=>{const opened=await openProfile(o.record,o.secret);return sealProfile({...opened.payload,localKey:Buffer.alloc(32,9).toString('base64')},opened.handle)}}).replaceKeys({credentials:fresh}),/verification failed/i);await same();
 const abort=new AbortController();abort.abort();await assert.rejects(()=>make().replaceKeys({credentials:fresh,signal:abort.signal}));await same();
}
// 3. Pending changes must be finished first.
{
 const {store,auth,make}=await vault(),record=await store.read(),secret=await passkeySecret({container:auth,slots:record.slots}),opened=await openProfile(record,{prf:secret.prf});
 const pending=await sealProfile({...opened.payload,sync:{pending:{id:'fictional'}}},opened.handle);await store.save(pending,record.revision);
 await assert.rejects(()=>make().replaceKeys({credentials:fresh}),/pending/i);assert.equal((await store.read()).revision,pending.revision);
}
// 4. With several passkeys the one that confirmed stays; the others (other computers) are dropped with the old profile.
{
 const {store,auth,make,first}=await vault(),record=await store.read(),other=authenticator(),extra=await createPasskey({container:other});
 const two=await addPasskeyToProfile(record,{recoveryKey:first.recoveryKey},extra);await store.save(two,record.revision);assert.equal(two.slots.filter(s=>s.type==='passkey').length,2);
 await make({secret:slots=>passkeySecret({container:other,slots})}).replaceKeys({credentials:fresh});
 const after=await store.read(),keys=after.slots.filter(s=>s.type==='passkey');assert.equal(keys.length,1);assert.equal(keys[0].credentialId,extra.credentialId);
 await assert.rejects(()=>passkeySecret({container:auth,slots:after.slots}));const s=await passkeySecret({container:other,slots:after.slots});await openProfile(after,{prf:s.prf});
}
// 5. A vault with the second lock keeps its QKMS key and participant; only what the lost computer could still use on its own is replaced.
{
 const keyId='fictional-hosted-replace-key',id='c'.repeat(32),share={version:1,keyId,sidecarId:id,entries:[['identity',Buffer.from(JSON.stringify({sidecarId:id,...Object.fromEntries(['identityPrivateX448','identityPublicX448','signedPreKeyPrivateX448','signedPreKeyPublicX448','signingPrivateEd448','signingPublicEd448','preKeySignature'].map(k=>[k,'ab'.repeat(57)]))})).toString('base64')],['keyshare/'+keyId,Buffer.from(JSON.stringify({n:Buffer.alloc(256,0xc3).toString('base64'),e:'AQAB',dShare:'AQ=='})).toString('base64')]]};
 const {store,make}=await vault({hostedKey:async()=>({keyId,participant:share})});const result=await make().replaceKeys({credentials:fresh});
 const next=validateProfilePayload((await openProfile(await store.read(),{recoveryKey:result.recoveryKey})).payload);assert.equal(next.topology,'hosted');assert.equal(next.keyId,keyId);assert.deepEqual(next.participants,[share]);assert.equal(next.credentials.accessKey,fresh.accessKey);
}
console.log('PASS LOCAL: replacing keys after a lost computer creates a new profile (new id, profile key, recovery key and local vault key) with the new access details, carries every entry over, keeps only the passkey that confirmed, keeps a QKMS key layer, and leaves the saved profile untouched on any failure. Synthetic authenticator and cloud stand-ins.');
