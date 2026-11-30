import assert from 'node:assert/strict';
import {runBlsCheck,blsCheckMessage} from '../src/bls-check.js';
// Fictional credentials and synthetic participants only. No network, no real QKMS.
const credentials={accessKey:'FICTIONAL_BLS_ACCESS',secretKey:'FICTIONAL_BLS_SECRET',region:'q-world-1'};
const keyId='fictional-bls-key',id='a'.repeat(32);
function fixture(options={}){
 // Creation order: [0] local participant, [1] observer/API client, [2] the restarted local participant.
 const made=[];let signs=0,restarted=false,withheld=true,created=0;
 const makePeer=onEvent=>{const index=made.length,peer={calls:[],stopped:false,stop(){this.stopped=true},async call(action,args={}){
  if(this.stopped)throw Error('Vault locked');this.calls.push([action,args]);
  if(action==='start'){if(args.blsRestore)restarted=true;else{withheld=args.blsPublishOwnShare!==true;restarted=false}if(options.serviceShares)onEvent?.({event:'bls-shares',count:options.serviceShares,own:options.serviceShares===2});onEvent?.({event:'participant-progress',stage:'task-found',task:{round:0,totalRounds:2}});return {sidecarId:id}}
  if(action==='bls-create'){created++;if(options.createFails)throw Error('QKMS HTTP 400 (CreateKey) ValidationException: FICTIONAL unsupported key spec');return {keyId:keyId+'-'+created,pending:true}}
  if(action==='observe-start')return {observer:true};
  if(action==='ready')return options.neverReady||(options.withheldFails&&withheld)?{ready:false,task:{status:'IN_PROGRESS',operation:'CreateKey',round:0,totalRounds:2}}:{ready:true};
  if(action==='pending-tasks')return {ids:['fictional-stale']};
  if(action==='bls-task-data'){if(options.taskData==='error')throw Error('QKMS HTTP 500 (ListTasksForSidecar)');return options.taskData||{found:false}}
  if(action==='bls-export')return {sidecarId:id,keyId:args.keyId,partyId:options.partyId??2,identity:'aWRlbnRpdHk=',share:options.share??'FICTIONAL_PRIVATE_SHARE'};
  if(action==='bls-verify'){if(options.verify===undefined)throw Error('no check here');(options.verified??=[]).push(args);return {valid:options.verify}}
  if(action==='bls-sign'){signs++;if(restarted&&options.restartFails)throw Error('Service request timed out');const tag=options.random?'-'+signs:'';return {Signature:Buffer.from('sig:'+args.value+tag+(restarted&&options.restartDiffers?'-other':'')).toString('base64')}}
  throw Error('Unexpected participant action '+action)}};made.push(peer);return peer};
 return {made,makePeer};
}
const run=(f,extra={})=>runBlsCheck({credentials,makePeer:f.makePeer,pollMs:1,...extra});

// 1. Everything works: same message gives the same signature, another message another one, and the same again after a restart.
{const f=fixture(),lines=[];const r=await run(f,{log:l=>lines.push(l)});
 assert.equal(r.ok,true);assert.equal(r.mode,'withheld');assert.equal(r.keyId,keyId+'-1');assert.equal(r.partyId,2);assert.equal(r.serviceRevealsAll,null);assert.ok(r.signatureBytes>0);assert.match(blsCheckMessage(r),/^Usable/);assert.match(blsCheckMessage(r),/keeps its own share to itself/);assert.match(blsCheckMessage(r),/One unused key/);
 assert.equal(f.made.length,3);assert.ok(f.made.every(p=>p.stopped));
 const first=f.made[0].calls.find(c=>c[0]==='start')[1];assert.equal(first.hosted,true);assert.equal(first.blsProbe,true);assert.equal(first.blsPublishOwnShare,false);assert.equal(first.exportPrivateShareForTest,false);
 assert.deepEqual(f.made[0].calls.find(c=>c[0]==='bls-create')[1].participants,['service',id]);
 const again=f.made[2].calls.find(c=>c[0]==='start')[1];assert.equal(again.blsProbe,true);assert.equal(again.syncSession,true);assert.deepEqual(again.ignoreTaskIds,['fictional-stale']);assert.equal(again.blsRestore.share,'FICTIONAL_PRIVATE_SHARE');
 assert.equal(f.made[1].calls.filter(c=>c[0]==='bls-sign').length,4);
 const text=lines.join('\n');for(const secret of ['FICTIONAL_BLS_SECRET','FICTIONAL_PRIVATE_SHARE'])assert.ok(!text.includes(secret));assert.match(text,/party 2 of 2/);assert.match(text,/task-found/)}
// 2. Signatures that differ for the same message cannot be used as a key source.
{const r=await run(fixture({random:true}));assert.equal(r.ok,false);assert.equal(r.step,'repeat');assert.match(blsCheckMessage(r),/not usable[\s\S]*differ/i)}
// 3. The service refuses the key type.
{const f=fixture({createFails:true}),r=await run(f);assert.equal(r.ok,false);assert.equal(r.mode,'published');assert.equal(r.step,'create');assert.match(blsCheckMessage(r),/^Not available/);assert.match(blsCheckMessage(r),/FICTIONAL unsupported key spec/);assert.match(blsCheckMessage(r),/No key was created/);assert.equal(f.made.filter(p=>p.calls.some(c=>c[0]==='bls-create')).length,2,'the control run was tried too');assert.ok(f.made.every(p=>p.stopped))}
// 4. The key never becomes ready.
{const r=await run(fixture({neverReady:true}),{readyTimeoutMs:20});assert.equal(r.ok,false);assert.equal(r.step,'ready');assert.match(blsCheckMessage(r),/did not become ready/);assert.match(blsCheckMessage(r),/Two unused keys/)}
// 5. Signing fails or changes after the restart.
{const r=await run(fixture({restartFails:true}));assert.equal(r.ok,false);assert.equal(r.step,'restart');assert.match(blsCheckMessage(r),/after the restart/)}
{const r=await run(fixture({restartDiffers:true}));assert.equal(r.ok,false);assert.equal(r.step,'restart');assert.match(blsCheckMessage(r),/different signature/)}
// 5b. The key is only created when every share is published: no improvement over the RSA key, and the message says so.
{const f=fixture({withheldFails:true}),lines=[];const r=await run(f,{readyTimeoutMs:20,log:l=>lines.push(l)});assert.equal(r.ok,true);assert.equal(r.mode,'published');assert.match(blsCheckMessage(r),/^No improvement/);assert.match(blsCheckMessage(r),/service can rebuild the whole key/);assert.match(blsCheckMessage(r),/Two unused keys/);
 assert.equal(f.made.filter(p=>p.calls.some(c=>c[0]==='start'&&c[1].blsPublishOwnShare===true&&!c[1].blsRestore)).length,1);assert.ok(lines.some(l=>/^Run 2/.test(l)))}
// 5c. What the service published about its own secret is reported.
{const r=await run(fixture({serviceShares:2}));assert.equal(r.serviceRevealsAll,true);assert.match(blsCheckMessage(r),/this browser could have computed the whole key/)}
{const r=await run(fixture({serviceShares:1}));assert.equal(r.serviceRevealsAll,false);assert.match(blsCheckMessage(r),/Neither side published enough/)}
// 5d. Whether the finished key-creation task still gives out the service's shares is reported; a failed lookup does not fail the check.
{const r=await run(fixture({taskData:{found:true,status:'COMPLETED',service:{shares:2,own:true}}}));assert.equal(r.ok,true);assert.equal(r.taskKeepsServiceShares,true);assert.match(blsCheckMessage(r),/finished key-creation task still gives out/)}
{const r=await run(fixture({taskData:{found:true,status:'COMPLETED',service:null}}));assert.equal(r.taskKeepsServiceShares,false);assert.match(blsCheckMessage(r),/no longer gives out/)}
// The signature is also checked against the public key this browser computed when the key was made: that is what a vault does before using one.
{const share=Buffer.from(JSON.stringify({curve:'BLS12-381',partyId:2,skShareB64:'x',verificationKeyB64:Buffer.alloc(48,6).toString('base64')})).toString('base64');
 const good={share,verify:true},r=await run(fixture(good));assert.equal(r.ok,true);assert.equal(r.signatureVerified,true);assert.equal(good.verified.length,1);assert.equal(good.verified[0].publicKey,Buffer.alloc(48,6).toString('base64'));assert.match(blsCheckMessage(r),/matches the public key/);
 const bad=await run(fixture({share,verify:false}));assert.equal(bad.ok,true);assert.equal(bad.signatureVerified,false);assert.match(blsCheckMessage(bad),/does NOT match the public key[\s\S]*would refuse/);
 const none=await run(fixture({}));assert.equal(none.signatureVerified,null);assert.match(blsCheckMessage(none),/could not be checked against the public key/)}
{const r=await run(fixture({taskData:'error'}));assert.equal(r.ok,true);assert.equal(r.taskKeepsServiceShares,null);assert.match(blsCheckMessage(r),/could not be checked/)}
// 6. Cancelling stops everything.
{const abort=new AbortController(),f=fixture({neverReady:true});setTimeout(()=>abort.abort(),15);const r=await run(f,{signal:abort.signal,readyTimeoutMs:5000});assert.equal(r.ok,false);assert.equal(r.cancelled,true);assert.ok(f.made.every(p=>p.stopped));assert.match(blsCheckMessage(r),/cancelled/i)}
await assert.rejects(()=>runBlsCheck({credentials:{accessKey:'',secretKey:''},makePeer:()=>{throw Error('must not start')}}),/Enter the access key/);
console.log('PASS LOCAL: the BLS key check creates a key with the hosted service, signs the same message twice and another once, restarts the local participant and signs again, reports usable only when the signatures repeat, names the failing step, and never logs the secret or the key share. Synthetic participants; no live QKMS.');
