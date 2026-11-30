import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
// The packaged MPC module, two parties in one process, no network: a BLS12-381 key created by both together.
// Each party keeps the share it computed for itself; the other party only ever receives the one share meant for it.
await import('../vendor/mpc/wasm_exec.js');
const go=new globalThis.Go(),{instance}=await WebAssembly.instantiate(readFileSync(new URL('../vendor/mpc/mpc.wasm',import.meta.url)),go.importObject);go.run(instance);
for(let i=0;i<300&&!globalThis.mpcWasm;i++)await new Promise(r=>setTimeout(r,10));const api=globalThis.mpcWasm;assert.ok(api,'module started');
const call=(name,request)=>{const r=JSON.parse(api[name](JSON.stringify(request)));assert.equal(r.error,undefined,name+': '+r.error);return r};
const A='a'.repeat(32),B='b'.repeat(32),withoutOwn=(c,own)=>{if(!c?.shares)return c;const shares={...c.shares};delete shares[own];return {...c,shares}};
let ca=call('bls12381_dkg_init',{sessionId:'fictional-a',partyId:1,threshold:2,totalParties:2}).contribution,cb=call('bls12381_dkg_init',{sessionId:'fictional-b',partyId:2,threshold:2,totalParties:2}).contribution,ka,kb,sawShares=false;
for(let round=0;round<4&&!(ka&&kb);round++){
 if(ca.shares){sawShares=true;assert.deepEqual(Object.keys(ca.shares).sort(),['1','2'],'the module puts every share into the contribution, the own one included')}
 const seen={[A]:withoutOwn(ca,'1'),[B]:withoutOwn(cb,'2')};
 const ra=call('bls12381_dkg_round',{sessionId:'fictional-a',taskRound:round,mySidecarId:A,partyContributions:seen}),rb=call('bls12381_dkg_round',{sessionId:'fictional-b',taskRound:round,mySidecarId:B,partyContributions:seen});
 if(ra.contribution)ca=ra.contribution;if(rb.contribution)cb=rb.contribution;if(ra.keyShare)ka=ra.keyShare;if(rb.keyShare)kb=rb.keyShare;
}
assert.ok(sawShares);assert.ok(ka&&kb,'both parties finished with the own share withheld');assert.equal(ka.verificationKey,kb.verificationKey,'one public key');assert.notEqual(ka.skShare,kb.skShare);
const sign=message=>{const m=Buffer.from(message).toString('base64'),partial=(k,id)=>call('bls12381_partial_sig',{keyShare:k.skShare,message:m,partyId:id,cosignerIds:[1,2]}).partialSig;return call('bls12381_aggregate_sigs',{partials:{'1':partial(ka,1),'2':partial(kb,2)}}).signature};
const one=sign('fictional message'),two=sign('fictional message'),other=sign('another fictional message');
assert.equal(one,two,'the same message always gives the same signature');assert.notEqual(one,other);assert.equal(Buffer.from(one,'base64').length,96);
// The module checks a signature against the public key both parties ended with. This is what the vault uses before it derives anything from a signature.
{const verify=(publicKey,message,signature)=>{const r=JSON.parse(api.bls12381_verify(JSON.stringify({publicKey,message:Buffer.from(message).toString('base64'),signature})));return r.error?'error':r.valid};
 assert.equal(verify(ka.verificationKey,'fictional message',one),true);assert.equal(verify(ka.verificationKey,'another fictional message',one),false,'a signature of another message');assert.equal(verify(ka.verificationKey,'fictional message',other),false);
 const half=call('bls12381_partial_sig',{keyShare:ka.skShare,message:Buffer.from('fictional message').toString('base64'),partyId:1,cosignerIds:[1,2]}).partialSig;assert.equal(verify(ka.verificationKey,'fictional message',half),false,'one party alone does not make a valid signature');
 const flipped=Buffer.from(one,'base64');flipped[95]^=1;assert.notEqual(verify(ka.verificationKey,'fictional message',flipped.toString('base64')),true);
 // a key made in another run does not accept it
 let c1=call('bls12381_dkg_init',{sessionId:'fictional-c',partyId:1,threshold:2,totalParties:2}).contribution,c2=call('bls12381_dkg_init',{sessionId:'fictional-d',partyId:2,threshold:2,totalParties:2}).contribution,kc;
 for(let round=0;round<4&&!kc;round++){const seen={[A]:withoutOwn(c1,'1'),[B]:withoutOwn(c2,'2')},r1=call('bls12381_dkg_round',{sessionId:'fictional-c',taskRound:round,mySidecarId:A,partyContributions:seen}),r2=call('bls12381_dkg_round',{sessionId:'fictional-d',taskRound:round,mySidecarId:B,partyContributions:seen});if(r1.contribution)c1=r1.contribution;if(r2.contribution)c2=r2.contribution;if(r1.keyShare)kc=r1.keyShare}
 assert.ok(kc);assert.notEqual(kc.verificationKey,ka.verificationKey);assert.equal(verify(kc.verificationKey,'fictional message',one),false,'another key');
 const engine=readFileSync(new URL('../src/engine.js',import.meta.url),'utf8');assert.match(engine,/m\.action==='bls-verify'/);assert.match(engine,/api\.bls12381_verify\(/)}
console.log('PASS LOCAL: the packaged MPC module creates a BLS12-381 key between two parties while each keeps its own share to itself, both get one public key, and signing the same message twice gives the same 96-byte signature, which the module accepts for that public key and message and for no other. Two parties in one process; no service.');
process.exit(0);
