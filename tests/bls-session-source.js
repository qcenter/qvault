import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {loadMpcWasm} from '@quilibrium/mpc-wasm';
import {BLSSession} from '../upstream/sdk-core/sidecar/sessions/bls.ts';
// The SDK's BLS12-381 session as QVault uses it, two parties in one process with a stand-in for the service's task relay.
// Real packaged MPC module; no network.
const api=await loadMpcWasm({wasmBytes:readFileSync(new URL('../vendor/mpc/mpc.wasm',import.meta.url))});
// Remember what the module itself hands out as key shares, to compare with what the session stores.
const real=new Map(),original=api.bls12381_dkg_round;api.bls12381_dkg_round=request=>{const text=original(request),r=JSON.parse(text);if(r.keyShare)real.set(JSON.parse(request).mySidecarId,r.keyShare);return text};
const keyId='fictional-bls-key',A='a'.repeat(32),B='b'.repeat(32),partyIDMap={[A]:1,[B]:2};
function party(sidecarId,publishOwnShare){const stored=new Map(),sent=[],session=new BLSSession();session.publishOwnShare=publishOwnShare;session.onKeyShareReady=async(id,json)=>{stored.set(id,json)};session.loadKeyShare=async id=>stored.get(id)||null;
 return {sidecarId,stored,sent,session,ctx:{sidecarId,client:{updateTask:async u=>{sent.push(u.ClientData)}}}}}
const parties=[party(A,false),party(B,true)];
async function run(operation,rounds,extra={}){let contributions={},last=null;
 for(let round=0;round<rounds;round++){const next={};
  for(const p of parties){const before=p.sent.length,task={TaskId:'fictional-'+operation+'-'+p.sidecarId.slice(0,1)+(extra.tag||''),KeyId:keyId,Operation:operation,KeySpec:'ECC_BLS12_381',Round:round,Status:'AWAITING_CLIENT',ServerData:{thresholdConfig:{threshold:2,totalParties:2},partyIDMap,partyContributions:contributions,...(extra.message?{message:extra.message}:{})}};
   assert.equal(p.session.canHandle(task),true);await p.session.process(task,p.ctx);assert.equal(p.sent.length,before+1);next[p.sidecarId]=p.sent.at(-1)}
  contributions=next;last=next}
 return last}
// ---- key creation
const done=await run('CreateKey',3);
for(const p of parties){assert.equal(done[p.sidecarId].complete,true);assert.ok(p.stored.has(keyId))}
const shares=parties.map(p=>JSON.parse(p.stored.get(keyId)));
// What the session stores is exactly the share the module produced: 32 bytes, not a mangled copy.
for(const [i,p] of parties.entries()){const truth=real.get(p.sidecarId);assert.ok(truth,'the module produced a key share');assert.equal(shares[i].skShareB64,truth.skShare,'stored share equals the module\'s share');assert.equal(Buffer.from(shares[i].skShareB64,'base64').length,32);assert.equal(shares[i].verificationKeyB64,truth.verificationKey);assert.equal(Buffer.from(shares[i].verificationKeyB64,'base64').length,48);assert.equal(shares[i].partyId,i+1);assert.equal(shares[i].curve,'BLS12-381')}
assert.equal(shares[0].verificationKeyB64,shares[1].verificationKeyB64,'one public key');assert.notEqual(shares[0].skShareB64,shares[1].skShareB64);
// The party that keeps its own share to itself sent only the share meant for the other party; the standard form sent both.
const round1=p=>p.sent.find(c=>c.shares);assert.deepEqual(Object.keys(round1(parties[0]).shares),['2']);assert.deepEqual(Object.keys(round1(parties[1]).shares).sort(),['1','2']);
// ---- signing: both parties end with the same signature, the same every time, and it is the one the true shares give
const message=Buffer.from('fictional message to sign').toString('base64');
const signed=await run('Sign',2,{message,tag:'-1'}),again=await run('Sign',2,{message,tag:'-2'}),other=await run('Sign',2,{message:Buffer.from('another').toString('base64'),tag:'-3'});
const sig=r=>{const all=Object.values(r).map(c=>c.signature);assert.ok(all.every(s=>typeof s==='string'&&s===all[0]));return all[0]};
assert.equal(sig(signed),sig(again));assert.notEqual(sig(signed),sig(other));assert.equal(Buffer.from(sig(signed),'base64').length,96);
const partial=(share,id)=>JSON.parse(api.bls12381_partial_sig(JSON.stringify({keyShare:share,message,partyId:id,cosignerIds:[1,2]}))).partialSig;
const expected=JSON.parse(api.bls12381_aggregate_sigs(JSON.stringify({partials:{'1':partial(real.get(A).skShare,1),'2':partial(real.get(B).skShare,2)}}))).signature;
assert.equal(sig(signed),expected,'the joint signature is made from the true key shares');
console.log('PASS LOCAL: the BLS12-381 session stores exactly the key share the MPC module produced, both parties get one public key, a party can keep its own creation share to itself, and signing gives one repeatable 96-byte signature made from the true shares. Two parties in one process; no service.');
process.exit(0);
