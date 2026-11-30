import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {BlsKeyPeer} from '../src/bls-peer.js';
import {validateParticipantState,validateProfilePayload,exportParticipant,blsPublicKey} from '../src/participant-state.js';
// The BLS key layer: every snapshot key is wrapped with a key derived from a joint signature over a fresh random salt.
// Synthetic signer (a hash stands in for the two-party signature); real AES-GCM and HKDF. No network.
const keyId='fictional-bls-vault-key',PK=Buffer.alloc(48,6).toString('base64'),known={publicKey:PK};
function signer(secret='FICTIONAL_JOINT_SECRET'){const calls=[];return {calls,verified:[],valid:true,stopped:false,stop(){this.stopped=true},async call(action,args={}){calls.push([action,args]);if(action==='bls-sign'){assert.equal(args.keyId,keyId);const m=Buffer.from(args.value,'base64');return {Signature:Buffer.concat([1,2,3].map(i=>createHash('sha256').update(secret+i).update(m).digest())).toString('base64')}}if(action==='bls-verify'){this.verified.push(args);return {valid:this.valid}}if(action==='ready')return {ready:true};throw Error('Unexpected '+action)}}}
const inner60=()=>Buffer.from(crypto.getRandomValues(new Uint8Array(60))).toString('base64'),signs=s=>s.calls.filter(c=>c[0]==='bls-sign');

// 1. Round trip, and a second computer (another instance, same joint key) opens it too.
{const s=signer(),peer=new BlsKeyPeer(s,keyId,known),value=inner60();
 const {CiphertextBlob}=await peer.call('encrypt',{keyId,value});assert.equal(Buffer.from(CiphertextBlob,'base64').length,121);assert.ok(!CiphertextBlob.includes(value.slice(0,20)));
 assert.equal(signs(s).length,1);const signed=Buffer.from(signs(s)[0][1].value,'base64');assert.ok(signed.toString('latin1').startsWith('qvault-bls-wrap-v1\n'+keyId+'\n'));assert.equal(signed.length,('qvault-bls-wrap-v1\n'+keyId+'\n').length+32);
 assert.deepEqual(await peer.call('decrypt',{keyId,value:CiphertextBlob}),{Plaintext:value});assert.equal(signs(s).length,1,'the key for a snapshot just written is kept for this session');
 const other=signer(),second=new BlsKeyPeer(other,keyId,known);assert.deepEqual(await second.call('decrypt',{keyId,value:CiphertextBlob}),{Plaintext:value});assert.equal(signs(other).length,1);assert.deepEqual(signs(other)[0][1].value,signs(s)[0][1].value);
 // every snapshot gets its own salt, so its own signature and its own wrapping key
 const again=await peer.call('encrypt',{keyId,value});assert.notEqual(again.CiphertextBlob,CiphertextBlob);assert.equal(signs(s).length,2);assert.notEqual(signs(s)[1][1].value,signs(s)[0][1].value);
 // 2. Without the right joint key, or with a changed blob, nothing opens.
 await assert.rejects(()=>new BlsKeyPeer(signer('FICTIONAL_OTHER_SECRET'),keyId,known).call('decrypt',{keyId,value:CiphertextBlob}),/does not open/);
 const bytes=Buffer.from(CiphertextBlob,'base64');for(const index of [0,5,40,60,120]){const t=Buffer.from(bytes);t[index]^=1;await assert.rejects(()=>new BlsKeyPeer(signer(),keyId,known).call('decrypt',{keyId,value:t.toString('base64')}),/does not open|Unsupported/)}
 await assert.rejects(()=>new BlsKeyPeer(signer(),keyId,known).call('decrypt',{keyId,value:bytes.subarray(0,100).toString('base64')}),/does not open|Unsupported/);
 await assert.rejects(()=>peer.call('decrypt',{keyId:'another-key',value:CiphertextBlob}),/this vault's key/);}
// 3. An unwrapped key is never accepted, a short signature is refused, and without the cache every use asks for a signature.
{const s=signer(),peer=new BlsKeyPeer(s,keyId,{cache:false,...known});
 await assert.rejects(()=>peer.call('encrypt',{keyId,value:Buffer.alloc(32,1).toString('base64')}),/unwrapped/);assert.equal(signs(s).length,0);
 const value=inner60(),{CiphertextBlob}=await peer.call('encrypt',{keyId,value});await peer.call('decrypt',{keyId,value:CiphertextBlob});assert.equal(signs(s).length,2);
 const short={stop(){},async call(){return {Signature:Buffer.alloc(40,1).toString('base64')}}};await assert.rejects(()=>new BlsKeyPeer(short,keyId,known).call('encrypt',{keyId,value}),/no usable signature/);
 // other actions go to the real client; stopping stops it
 assert.deepEqual(await peer.call('ready',{keyId}),{ready:true});peer.stop();assert.equal(s.stopped,true);await assert.rejects(()=>peer.call('encrypt',{keyId,value}),/locked/)}

// 3b. Every signature is checked against the vault key's public key before anything is derived from it. The public key comes
// from the saved key share, not from the service, so a wrong signature cannot become a wrapping key that later cannot be made again.
{const s=signer(),peer=new BlsKeyPeer(s,keyId,known),value=inner60(),{CiphertextBlob}=await peer.call('encrypt',{keyId,value});
 assert.equal(s.verified.length,1);assert.equal(s.verified[0].publicKey,PK);assert.equal(s.verified[0].message,signs(s)[0][1].value,'the exact message that was signed');assert.equal(Buffer.from(s.verified[0].signature,'base64').length,96);
 await peer.call('decrypt',{keyId,value:CiphertextBlob});assert.equal(s.verified.length,1,'a kept key is not checked again');
 const bad=signer();bad.valid=false;await assert.rejects(()=>new BlsKeyPeer(bad,keyId,known).call('encrypt',{keyId,value}),/does not belong to this vault's key/);await assert.rejects(()=>new BlsKeyPeer(bad,keyId,known).call('decrypt',{keyId,value:CiphertextBlob}),/does not belong to this vault's key/);
 const again=new BlsKeyPeer(bad,keyId,known);await assert.rejects(()=>again.call('decrypt',{keyId,value:CiphertextBlob}),/does not belong/);bad.valid=true;assert.deepEqual(await again.call('decrypt',{keyId,value:CiphertextBlob}),{Plaintext:value},'a refused signature is not kept');
 const broken=signer();broken.call=async action=>{if(action==='bls-sign')return {Signature:Buffer.alloc(96,1).toString('base64')};throw Error('FICTIONAL_VERIFY_DOWN')};await assert.rejects(()=>new BlsKeyPeer(broken,keyId,known).call('encrypt',{keyId,value}),/FICTIONAL_VERIFY_DOWN/,'a check that cannot run is a failure, not a pass');
 for(const none of [undefined,{},{publicKey:''},{publicKey:Buffer.alloc(47,6).toString('base64')},{publicKey:5}])assert.throws(()=>new BlsKeyPeer(signer(),keyId,none),/public key/);}

// 4. A saved BLS participant: identity plus a BLS12-381 key share, validated as strictly as the RSA one.
{const id='c'.repeat(32),identity=Buffer.from(JSON.stringify({sidecarId:id,...Object.fromEntries(['identityPrivateX448','identityPublicX448','signedPreKeyPrivateX448','signedPreKeyPublicX448','signingPrivateEd448','signingPublicEd448','preKeySignature'].map(k=>[k,'ab'.repeat(57)]))})).toString('base64');
 const share=o=>Buffer.from(JSON.stringify({curve:'BLS12-381',partyId:2,skShareB64:Buffer.alloc(32,5).toString('base64'),verificationKeyB64:Buffer.alloc(48,6).toString('base64'),...o})).toString('base64');
 const state=(o={},extra={})=>({version:1,kind:'bls',keyId,sidecarId:id,entries:[['identity',identity],['blskeyshare/'+keyId,share(o)]],...extra});
 assert.equal(validateParticipantState(state(),keyId).size,2);
 for(const bad of [state({curve:'BLS48-581'}),state({partyId:0}),state({skShareB64:Buffer.alloc(31,5).toString('base64')}),state({verificationKeyB64:Buffer.alloc(47,6).toString('base64')}),state({},{kind:'other'}),{...state(),entries:[['identity',identity],['keyshare/'+keyId,share({})]]}])assert.throws(()=>validateParticipantState(bad,keyId),/Invalid saved/);
 const credentials={accessKey:'FICTIONAL_ACCESS',secretKey:'FICTIONAL_SECRET',region:'q-world-1',bucket:'fictional-bucket'};
 assert.ok(validateProfilePayload({version:1,topology:'hosted',keyId,credentials,participants:[state()],localKey:Buffer.alloc(32,7).toString('base64'),vault:null}));
 const memory=new Map([['identity',Buffer.from(identity,'base64')],['blskeyshare/'+keyId,Buffer.from(share({}),'base64')]]),storage={get:async k=>memory.get(k)||null};
 assert.equal(blsPublicKey(state()),Buffer.alloc(48,6).toString('base64'));for(const none of [null,{},{...state(),kind:undefined},{...state(),entries:[]},{...state(),entries:[['identity',identity],['blskeyshare/'+keyId,'!!']]}])assert.equal(blsPublicKey(none),null);
 assert.deepEqual(await exportParticipant(storage,id,keyId,'bls'),state());await assert.rejects(()=>exportParticipant(storage,id,keyId),/not ready/)}
console.log('PASS LOCAL: the BLS key layer wraps each snapshot key under a key derived from a joint signature over a fresh salt, opens it again on another instance with the same joint key, refuses a wrong key, a changed blob and an unwrapped key, checks every signature against the public key from the saved share before using it, and a saved BLS participant is validated strictly. Synthetic signer; no QKMS.');
