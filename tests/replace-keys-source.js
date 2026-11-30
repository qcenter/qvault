import assert from 'node:assert/strict';
import {IDBFactory} from 'fake-indexeddb';
import {openProfile,sealProfile,addPasskeyToProfile} from '../src/profile-crypto.js';
import {createPasskey,passkeySecret} from '../src/passkey.js';
import {SetupPasskeyVault} from '../src/setup-passkey.js';
import {validateProfilePayload} from '../src/participant-state.js';
import {ProfileStore} from '../src/profile-store.js';
import {protectedKeys,sealPassword,openPassword} from '../src/protected-entry.js';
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
 const first=await make().create({credentials:{accessKey:credentials.accessKey,secretKey:credentials.secretKey,region:credentials.region},bucket:credentials.bucket,qkms:!!options.hostedKey,...(options.createExtra||{})});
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
// ---- Changing the second lock, and a separate access key for QKMS
const shareFor=(keyId,id)=>({version:1,keyId,sidecarId:id,entries:[['identity',Buffer.from(JSON.stringify({sidecarId:id,...Object.fromEntries(['identityPrivateX448','identityPublicX448','signedPreKeyPrivateX448','signedPreKeyPublicX448','signingPrivateEd448','signingPublicEd448','preKeySignature'].map(k=>[k,'ab'.repeat(57)]))})).toString('base64')],['keyshare/'+keyId,Buffer.from(JSON.stringify({n:Buffer.alloc(256,0xc3).toString('base64'),e:'AQAB',dShare:'AQ=='})).toString('base64')]]});
const payloadOf=async(store,recoveryKey)=>validateProfilePayload((await openProfile(await store.read(),{recoveryKey})).payload);
const qkmsKey={accessKey:'FICTIONAL_QKMS_ACCESS_9012',secretKey:'FICTIONAL_QKMS_SECRET'};
// 6. A vault without a second lock gets one: a new QKMS key is created with the vault's own access key, the vault is saved again under it. No new access key is needed for this.
{
 const {store,seen,make,first}=await vault(),before=await store.read(),asked=[],phases=[];const newShare=shareFor('fictional-added-key','d'.repeat(32));
 const result=await make({hostedKey:async o=>{asked.push(o);o.onProgress('vault-creating');return {keyId:'fictional-added-key',participant:newShare}}}).replaceKeys({secondLock:'bls',onProgress:p=>phases.push(p)});
 assert.equal(asked.length,1);assert.equal(asked[0].keyType,'bls');assert.equal(asked[0].credentials.accessKey,credentials.accessKey);assert.equal(asked[0].credentials.region,credentials.region);
 assert.deepEqual(phases,['passkey-confirm','checking','reading','vault-creating','rewriting','saving','keys-replaced']);
 const next=await payloadOf(store,result.recoveryKey);assert.equal(next.topology,'hosted');assert.equal(next.keyId,'fictional-added-key');assert.deepEqual(next.participants,[newShare]);assert.deepEqual(next.credentials,credentials,'the access key stays');assert.equal(next.storageCredentials,undefined);
 assert.match(result.recoveryKey,RK);assert.notEqual(result.recoveryKey,first.recoveryKey);assert.notEqual((await store.read()).profileId,before.profileId);assert.equal(result.secondLock,'bls');assert.equal(result.oldKeyId,undefined,'there was no QKMS key before');assert.equal(result.oldAccessKeyEnd,undefined,'no access key was replaced');
 assert.deepEqual(seen.write.entries,entries);const source=validateProfilePayload((await openProfile(seen.read.record,{recoveryKey:first.recoveryKey})).payload);assert.equal(source.topology,'local','the vault is read as it was');
 const written=validateProfilePayload((await openProfile(seen.write.record,{recoveryKey:result.recoveryKey})).payload);assert.equal(written.keyId,'fictional-added-key','and written under the new key');
}
// 7. An RSA second lock is switched to a BLS key: new key and participant, the old key id is reported so it can be deleted in QConsole.
{
 const oldShare=shareFor('fictional-rsa-key','c'.repeat(32)),newShare=shareFor('fictional-bls-key','e'.repeat(32));
 const {store,make}=await vault({hostedKey:async()=>({keyId:'fictional-rsa-key',participant:oldShare})}),types=[];
 const result=await make({hostedKey:async o=>{types.push(o.keyType);return {keyId:'fictional-bls-key',participant:newShare}}}).replaceKeys({secondLock:'bls'});
 assert.deepEqual(types,['bls']);const next=await payloadOf(store,result.recoveryKey);assert.equal(next.keyId,'fictional-bls-key');assert.deepEqual(next.participants,[newShare]);assert.equal(result.oldKeyId,'fictional-rsa-key');
 // together with a new access key in one go
 const again=await make({hostedKey:async o=>({keyId:'fictional-third-key',participant:shareFor('fictional-third-key','f'.repeat(32))})}).replaceKeys({credentials:fresh,secondLock:'rsa'});const third=await payloadOf(store,again.recoveryKey);assert.equal(third.keyId,'fictional-third-key');assert.equal(third.credentials.accessKey,fresh.accessKey);assert.equal(again.oldAccessKeyEnd,'1234');assert.equal(again.oldKeyId,'fictional-bls-key');
}
// 8. A separate access key for QKMS: storage and QKMS each get their own, at setup or later, and both are replaced after a loss.
{
 const share=shareFor('fictional-split-key','c'.repeat(32)),asked=[];
 const {store,seen,make,first}=await vault({hostedKey:async o=>{asked.push(o.credentials);return {keyId:'fictional-split-key',participant:share}},createExtra:{qkmsCredentials:qkmsKey}});
 assert.equal(asked[0].accessKey,qkmsKey.accessKey,'the QKMS key is created with the QKMS access key');assert.equal(seen.checked.accessKey,credentials.accessKey,'the bucket is checked with the storage access key');
 const p=await payloadOf(store,first.recoveryKey);assert.deepEqual(p.credentials,{...qkmsKey,region:credentials.region,bucket:credentials.bucket});assert.deepEqual(p.storageCredentials,credentials);
 // new storage details keep the QKMS access key
 await make({verify:async o=>o.record}).updateStorage({credentials:{accessKey:'FICTIONAL_STORAGE_2_3456',secretKey:'FICTIONAL_STORAGE_2_SECRET',region:''},bucket:''});
 const u=await payloadOf(store,first.recoveryKey);assert.equal(u.credentials.accessKey,qkmsKey.accessKey);assert.equal(u.storageCredentials.accessKey,'FICTIONAL_STORAGE_2_3456');assert.equal(u.storageCredentials.bucket,credentials.bucket);
 // after a loss the lost computer knows both access keys, so both must be replaced
 const frozen=await store.read();await assert.rejects(()=>make().replaceKeys({credentials:fresh}),/separate access key for QKMS[\s\S]*Nothing was changed/);assert.deepEqual(await store.read(),frozen);
 await assert.rejects(()=>make().replaceKeys({credentials:fresh,qkmsCredentials:{...qkmsKey}}),/QKMS access key the vault already uses/);await assert.rejects(()=>make().replaceKeys({credentials:fresh,qkmsCredentials:{accessKey:'ONLY',secretKey:''}}),/both the QKMS access key and its secret/);assert.deepEqual(await store.read(),frozen);
 const newQkms={accessKey:'FICTIONAL_QKMS_2_7890',secretKey:'FICTIONAL_QKMS_2_SECRET'},result=await make().replaceKeys({credentials:fresh,qkmsCredentials:newQkms});
 const r=await payloadOf(store,result.recoveryKey);assert.deepEqual(r.credentials,{...newQkms,region:credentials.region,bucket:credentials.bucket});assert.deepEqual(r.storageCredentials,{...fresh,region:credentials.region,bucket:credentials.bucket});assert.equal(r.keyId,'fictional-split-key','the QKMS key itself is kept');
 assert.equal(result.oldAccessKeyEnd,'3456');assert.equal(result.oldQkmsAccessKeyEnd,'9012');
 const text=JSON.stringify(await store.read());for(const s of [newQkms.secretKey,newQkms.accessKey,qkmsKey.secretKey])assert.ok(!text.includes(s));
}
{// a vault with one access key for both is split when a new second lock is made with its own QKMS access key
 const {store,make}=await vault(),asked=[];const share=shareFor('fictional-own-key','d'.repeat(32));
 const result=await make({hostedKey:async o=>{asked.push(o.credentials);return {keyId:'fictional-own-key',participant:share}}}).replaceKeys({secondLock:'bls',qkmsCredentials:qkmsKey});
 assert.equal(asked[0].accessKey,qkmsKey.accessKey);const p=await payloadOf(store,result.recoveryKey);assert.equal(p.credentials.accessKey,qkmsKey.accessKey);assert.deepEqual(p.storageCredentials,credentials);assert.equal(p.keyId,'fictional-own-key');
 // without the second lock a separate QKMS access key has no use at setup and is not stored
 const plain=await vault({createExtra:{qkmsCredentials:qkmsKey}});assert.equal((await payloadOf(plain.store,plain.first.recoveryKey)).storageCredentials,undefined);
}
// 9. Whatever goes wrong with the new key leaves the saved profile as it was.
{
 const {store,make}=await vault(),frozen=await store.read(),same=async()=>assert.deepEqual(await store.read(),frozen),ok=async()=>({keyId:'k',participant:shareFor('k','d'.repeat(32))});
 await assert.rejects(()=>make({hostedKey:async()=>{throw Error('FICTIONAL_QKMS_DOWN')}}).replaceKeys({secondLock:'bls'}),/FICTIONAL_QKMS_DOWN[\s\S]*Nothing was changed/);await same();
 await assert.rejects(()=>make().replaceKeys({secondLock:'bls'}),/not available here/);await same();
 await assert.rejects(()=>make({hostedKey:ok}).replaceKeys({secondLock:'ecdsa'}),/Unknown key type/);await same();
 await assert.rejects(()=>make({hostedKey:ok}).replaceKeys({}),/Enter the new access key/);await assert.rejects(()=>make({hostedKey:ok}).replaceKeys({qkmsCredentials:qkmsKey}),/Enter the new access key/);await same();
 await assert.rejects(()=>make({hostedKey:async()=>({keyId:'k',participant:shareFor('other','d'.repeat(32))})}).replaceKeys({secondLock:'bls'}),/Nothing was changed|Invalid/);await same();
 await assert.rejects(()=>make({hostedKey:ok,write:async()=>{throw Error('x')}}).replaceKeys({secondLock:'bls'}),/could not be saved under the new keys[\s\S]*new QKMS key[\s\S]*unused/);await same();
}
// 10. Protected entries belong to the profile's key pair: under the new profile they are sealed again and open with the new keys only.
{
 const {store,seen,make,first}=await vault(),before=await store.read(),old=await protectedKeys(before,{recoveryKey:first.recoveryKey}),id=crypto.randomUUID();
 const sealed=await sealPassword(old.publicKey,'FICTIONAL_PROTECTED_MOVE',id),earlier=await sealPassword(old.publicKey,'FICTIONAL_PROTECTED_EARLIER',id);
 const source=[{id,title:'P',url:'https://p.test',username:'u',password:'',sealed,previous:{password:'',sealed:earlier,at:'2026-01-01T00:00:00.000Z'}},entries[1]];
 const result=await make({read:async()=>structuredClone(source)}).replaceKeys({credentials:fresh}),after=await store.read(),next=await protectedKeys(after,{recoveryKey:result.recoveryKey});
 const moved=seen.write.entries.find(e=>e.id===id);assert.notEqual(moved.sealed,sealed);assert.equal(moved.password,'');assert.equal(await openPassword(next,moved.sealed,id),'FICTIONAL_PROTECTED_MOVE');assert.equal(await openPassword(next,moved.previous.sealed,id),'FICTIONAL_PROTECTED_EARLIER');assert.equal(moved.previous.at,'2026-01-01T00:00:00.000Z');
 await assert.rejects(()=>openPassword(old,moved.sealed,id),/could not be opened/,'the old profile key no longer opens it');assert.deepEqual(seen.write.entries.find(e=>e.id===entries[1].id),entries[1]);assert.ok(!JSON.stringify(seen.write.entries).includes('FICTIONAL_PROTECTED'));
 // a sealed value that does not open stops the move and changes nothing
 const s2=await vault(),frozen=await s2.store.read();await assert.rejects(()=>s2.make({read:async()=>[{...source[0],sealed:earlier.slice(0,-8)+'AAAAAAA='}]}).replaceKeys({credentials:fresh}),/protected entry could not be moved[\s\S]*Nothing was changed/);assert.deepEqual(await s2.store.read(),frozen);
}
console.log('PASS LOCAL: replacing keys after a lost computer creates a new profile (new id, profile key, recovery key and local vault key) with the new access details, carries every entry over, keeps only the passkey that confirmed, keeps a QKMS key layer, and leaves the saved profile untouched on any failure; a second lock can be added or switched to a new key (BLS or RSA) with or without a new access key, and storage and QKMS can each have their own access key, both replaced after a loss. Synthetic authenticator and cloud stand-ins.');
