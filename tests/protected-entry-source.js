import assert from 'node:assert/strict';
import {protectedKeys,sealPassword,openPassword} from '../src/protected-entry.js';
import {createPasskeyProfile,sealProfile,addPasskeyToProfile,openProfile} from '../src/profile-crypto.js';
// Protected entries: sealing needs only the public key, opening needs a secret that opens the profile. Real crypto, no browser.
const prf=crypto.getRandomValues(new Uint8Array(32)),made=await createPasskeyProfile({prf,credentialId:'Zml4dHVyZQ==',prfSalt:Buffer.alloc(32,1).toString('base64')});
const record=await sealProfile({version:1,fixture:true},made.handle),id=crypto.randomUUID(),other=crypto.randomUUID();
const keys=await protectedKeys(record,{prf});assert.equal(keys.publicKey.length,32);assert.equal(keys.privateKey.length,32);
// the same pair from the passkey and from the recovery key, every time; another profile has another pair
{const again=await protectedKeys(record,{recoveryKey:made.recoveryKey});assert.deepEqual(again.publicKey,keys.publicKey);assert.deepEqual(again.privateKey,keys.privateKey);
 const stranger=await createPasskeyProfile({prf,credentialId:'Zml4dHVyZQ==',prfSalt:Buffer.alloc(32,1).toString('base64')}),elsewhere=await protectedKeys(await sealProfile({version:1},stranger.handle),{prf});assert.notDeepEqual(elsewhere.publicKey,keys.publicKey);
 await assert.rejects(()=>protectedKeys(record,{prf:crypto.getRandomValues(new Uint8Array(32))}),/does not open/);await assert.rejects(()=>protectedKeys(record,{}),/does not open/)}
// a passkey added later (a second computer) arrives at the same pair; a re-sealed profile keeps it
{const second=crypto.getRandomValues(new Uint8Array(32)),two=await addPasskeyToProfile(record,{recoveryKey:made.recoveryKey},{prf:second,credentialId:'c2Vjb25k',prfSalt:Buffer.alloc(32,2).toString('base64')});
 assert.deepEqual((await protectedKeys(two,{prf:second})).privateKey,keys.privateKey);const opened=await openProfile(two,{prf:second});assert.deepEqual((await protectedKeys(await sealProfile({...opened.payload,more:1},opened.handle),{prf})).publicKey,keys.publicKey)}
// what an unlocked vault holds cannot stand in for the secret: the profile key handle is not extractable and derives nothing
{const opened=await openProfile(record,{prf});assert.equal(opened.handle.key.extractable,false);await assert.rejects(()=>crypto.subtle.exportKey('raw',opened.handle.key));assert.deepEqual(opened.handle.key.usages.sort(),['decrypt','encrypt']);
 await assert.rejects(()=>protectedKeys(record,{prf:opened.handle.key}),/does not open/);assert.ok(!JSON.stringify(record).includes(Buffer.from(keys.publicKey).toString('base64')),'the key pair is not stored in the profile')}
// round trip; every seal differs; nothing of the password shows
{const sealed=await sealPassword(keys.publicKey,'FICTIONAL_PROTECTED_Pä55',id);assert.equal(await openPassword(keys,sealed,id),'FICTIONAL_PROTECTED_Pä55');assert.notEqual(await sealPassword(keys.publicKey,'FICTIONAL_PROTECTED_Pä55',id),sealed);
 assert.ok(!Buffer.from(sealed,'base64').toString('latin1').includes('FICTIONAL'));assert.equal(Buffer.from(sealed,'base64')[0],1);
 // bound to its entry, to this key pair, and to every byte
 await assert.rejects(()=>openPassword(keys,sealed,other),/could not be opened/);
 const wrong={publicKey:keys.publicKey,privateKey:crypto.getRandomValues(new Uint8Array(32))};await assert.rejects(()=>openPassword(wrong,sealed,id),/could not be opened/);
 const bytes=Buffer.from(sealed,'base64');for(const at of [0,1,20,33,40,45,bytes.length-1]){const t=Buffer.from(bytes);t[at]^=1;await assert.rejects(()=>openPassword(keys,t.toString('base64'),id),/could not be opened/,'byte '+at)}
 for(const bad of ['','!!',bytes.subarray(0,50).toString('base64'),5,null])await assert.rejects(()=>openPassword(keys,bad,id),/could not be opened/)}
// sealing refuses what is not a password or not a key
await assert.rejects(()=>sealPassword(keys.publicKey,'',id),/needs a password/);await assert.rejects(()=>sealPassword(keys.publicKey,'x'.repeat(4097),id),/needs a password/);await assert.rejects(()=>sealPassword(null,'p',id),/unlocked again/);await assert.rejects(()=>sealPassword(new Uint8Array(31),'p',id),/unlocked again/);
{const long='ő'.repeat(4096);assert.equal(await openPassword(keys,await sealPassword(keys.publicKey,long,id),id),long)}
console.log('PASS LOCAL: a protected password is sealed with a public key alone and opens only with a key pair derived from the passkey or the recovery key; every passkey of the profile gives the same pair, the unlocked vault\'s key handle cannot, and a sealed value is bound to its entry and to every byte.');
