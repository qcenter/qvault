import assert from 'node:assert/strict';
import {IDBFactory} from 'fake-indexeddb';
import {VaultRuntime} from '../src/vault-runtime.js';
import {ProfileStore} from '../src/profile-store.js';
import {sealProfile} from '../src/profile-crypto.js';
import {fixtureKey,fixtureSecret,fixtureUnlock,fixtureProfile} from './fixture-profile.js';
import {validateProfilePayload} from '../src/participant-state.js';
import {BlsKeyPeer} from '../src/bls-peer.js';
// A hosted-topology profile: the service holds one key share, this browser the other.
const keyId='fictional-hosted-key',origin='https://example.test',password='fictional hosted passkey label';
const credentials={accessKey:'FICTIONAL_HOSTED_ACCESS',secretKey:'FICTIONAL_HOSTED_SECRET',region:'q-world-1',bucket:'fictional-bucket'};
const state=id=>({version:1,keyId,sidecarId:id,entries:[['identity',Buffer.from(JSON.stringify({sidecarId:id,...Object.fromEntries(['identityPrivateX448','identityPublicX448','signedPreKeyPrivateX448','signedPreKeyPublicX448','signingPrivateEd448','signingPublicEd448','preKeySignature'].map(k=>[k,'ab'.repeat(57)]))})).toString('base64')],['keyshare/'+keyId,Buffer.from(JSON.stringify({n:Buffer.alloc(256,0xc3).toString('base64'),e:'AQAB',dShare:'AQ=='})).toString('base64')]]});
const localKey=Buffer.alloc(32,7).toString('base64'),id='a'.repeat(32);
const payload={version:1,topology:'hosted',keyId,credentials,participants:[state(id)],localKey,vault:null};
// Validation: hosted means exactly one local participant; the classic layout still means exactly two.
assert.ok(validateProfilePayload(structuredClone(payload)));
assert.throws(()=>validateProfilePayload({...payload,participants:[state(id),state('b'.repeat(32))]}),/Invalid protected profile/);
assert.throws(()=>validateProfilePayload({...payload,topology:undefined}),/Invalid protected profile/);
assert.throws(()=>validateProfilePayload({...payload,topology:'other'}),/Invalid protected profile/);
const store=new ProfileStore(new IDBFactory());await store.save(await sealProfile(payload,await fixtureKey(password)),null);
const objects=new Map(),peers=[],saves=[],loads=[];let now=1;
const transport={verify:async()=>{},readHead:async()=>head,publish:async(expected,next)=>{head={etag:'fixture-'+next.revision,state:next};return head},withMpcLease:async fn=>fn(new AbortController().signal)};let head=null;
let copies=0;const runtime=new VaultRuntime({onCopied:()=>{copies++;return {clearAfter:30}},store,makeTransport:()=>transport,now:()=>now,lease:async()=>()=>{},makePeer:()=>{const p={actions:[],stop(){p.closed=true},call:async(action,m)=>{assert.equal(p.closed,undefined);p.actions.push([action,m]);if(action==='observe-start')return {};if(action==='ready')return {ready:true};if(action==='pending-tasks'){assert.deepEqual(m.sidecarIds,[id]);return {ids:['fictional-stale-task']}}if(action==='start'){p.participant=true;return {sidecarId:m.restore.sidecarId}}throw Error('Unexpected action '+action)}};peers.push(p);return p},
 load:async o=>{loads.push(o);return structuredClone(objects.get(o.reference.object))},save:async o=>{saves.push(o);const object='qvault/x/'+crypto.randomUUID()+'.json';objects.set(object,structuredClone(o.entries));return {object}}});
await runtime.command({action:'unlock',...fixtureUnlock(password)});
// One API client plus exactly one long-lived local participant, restored in hosted mode and never exporting its share.
assert.equal(peers.length,2);const participant=peers.find(p=>p.participant),api=peers.find(p=>!p.participant);
const start=participant.actions.find(a=>a[0]==='start')[1];assert.equal(start.hosted,true);assert.equal(start.syncSession,true);assert.deepEqual(start.restore,state(id));assert.deepEqual(start.ignoreTaskIds,['fictional-stale-task']);assert.notEqual(start.exportPrivateShareForTest,true);assert.equal(start.hostedTest,undefined);
// Saving and reading go through the API client while the same participant stays alive (one ratchet session per unlock).
const entryId=crypto.randomUUID();await runtime.command({action:'put',origin,id:entryId,create:true,entry:{title:'Fixture',username:'fixture-user',password:'FICTIONAL_PASSWORD'}});
assert.equal(saves.length,1);assert.equal(saves[0].peer,api);assert.equal(saves[0].localKey,localKey);assert.equal(peers.length,2);assert.equal(participant.closed,undefined);
assert.equal((await runtime.command({action:'get',origin,id:entryId})).password,'FICTIONAL_PASSWORD');
await runtime.command({action:'put',origin,id:entryId,entry:{title:'Fixture',username:'fixture-user',password:'FICTIONAL_CHANGED'}});assert.equal(peers.length,2);assert.equal(participant.actions.filter(a=>a[0]==='start').length,1);
// Import and export. Import adds what is new, skips a login the vault already has for that website and username, and counts what it cannot take.
{
 const before=(await runtime.command({action:'all-entries'})).length,savesBefore=saves.length;
 const result=await runtime.command({action:'import',entries:[{title:'New one',url:'https://new.test',username:'n1',password:'FICTIONAL_NEW_1'},{title:'Same site, other user',url:'https://new.test',username:'n2',password:'FICTIONAL_NEW_2'},{title:'Twice in the file',url:'https://new.test',username:'n1',password:'FICTIONAL_NEW_1'},
  {title:'Already here',url:origin,username:'fixture-user',password:'whatever'},{title:'Not https',url:'http://plain.test',username:'u',password:'p'},{title:'No password',url:'https://nopw.test',username:'u',password:''},{title:'Broken',url:5,username:'u',password:'p'}]});
 assert.deepEqual(result,{added:2,skipped:2,rejected:3});assert.equal(saves.length,savesBefore+1,'one save for the whole import');
 const all=await runtime.command({action:'all-entries'});assert.equal(all.length,before+2);assert.ok(all.every(e=>/^[a-f0-9-]{36}$/.test(e.id)));assert.equal((await runtime.command({action:'get',origin:'https://new.test',id:all.find(e=>e.username==='n2').id})).title,'Same site, other user');
 const again=await runtime.command({action:'import',entries:[{title:'New one',url:'https://new.test',username:'n1',password:'FICTIONAL_NEW_1'}]});assert.deepEqual(again,{added:0,skipped:1,rejected:0});assert.equal(saves.length,savesBefore+1,'nothing new: nothing saved');
 await assert.rejects(()=>runtime.command({action:'import',entries:'x'}),/Nothing to import/);await assert.rejects(()=>runtime.command({action:'import',entries:Array.from({length:2001},()=>({}))}),/Too many/);
 // Export hands out every password, so it needs the passkey or recovery key proven again.
 await assert.rejects(()=>runtime.command({action:'export'}),/Confirm with your passkey or recovery key/);await assert.rejects(()=>runtime.command({action:'export',...fixtureUnlock('a different passkey')}),/does not open/);
 const out=await runtime.command({action:'export',...fixtureUnlock(password)});assert.equal(out.entries.length,before+2);assert.deepEqual(Object.keys(out.entries[0]).sort(),['password','title','url','username']);assert.ok(out.entries.some(e=>e.password==='FICTIONAL_NEW_2'&&e.url==='https://new.test'));
}
// Notes and one-time codes. The setup key goes in and never comes back out: the editor learns only that one is saved, codes are made inside the vault.
{
 const id=crypto.randomUUID(),site='https://codes.test',KEY='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
 await runtime.command({action:'put',origin:site,id,create:true,entry:{title:'Codes',username:'u',password:'FICTIONAL_CODES',note:'backup codes are in the safe',totp:'gezd gnbv gy3t qojq gezd gnbv gy3t qojq'}});
 const got=await runtime.command({action:'get',origin:site,id,forEdit:true});assert.equal(got.note,'backup codes are in the safe');assert.equal(got.hasTotp,true);assert.equal(got.totp,undefined);assert.ok(!JSON.stringify(got).includes(KEY));
 const filled=await runtime.command({action:'get',origin:site,id});assert.equal(filled.totp,undefined,'filling never gets the setup key');
 assert.equal((await runtime.command({action:'all-entries'})).find(e=>e.id===id).totp,true);assert.equal((await runtime.command({action:'list',origin:site}))[0].totp,true);assert.ok(!JSON.stringify(await runtime.command({action:'all-entries'})).includes(KEY));
 const at=now;now=59000;assert.deepEqual(await runtime.command({action:'totp-code',origin:site,id}),{code:'287082',period:30,remaining:1});now=at;
 await assert.rejects(()=>runtime.command({action:'totp-code',origin:'https://other.test',id}),/not found/);await assert.rejects(()=>runtime.command({action:'totp-code',origin,id:entryId}),/no one-time code/);
 // An edit that does not touch them keeps both: the popup of an older version, a login saved from a web form.
 await runtime.command({action:'put',origin:site,id,base:got,hiddenPassword:true,entry:{title:'Codes renamed',username:'u',password:''}});
 await runtime.command({action:'save-login',origin:site,username:'u',password:'FICTIONAL_CODES_2'});
 {const e=await runtime.command({action:'get',origin:site,id,forEdit:true});assert.equal(e.title,'Codes renamed');assert.equal(e.note,'backup codes are in the safe');assert.equal(e.hasTotp,true);assert.equal((await runtime.command({action:'get',origin:site,id})).password,'FICTIONAL_CODES_2')}
 // Export carries both (the key as an otpauth link); entries without them keep their four columns.
 {const out=await runtime.command({action:'export',...fixtureUnlock(password)}),e=out.entries.find(x=>x.url===site);assert.equal(e.note,'backup codes are in the safe');assert.match(e.totp,/^otpauth:\/\/totp\/.*secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ/);assert.deepEqual(Object.keys(out.entries.find(x=>x.url===origin)).sort(),['password','title','url','username'])}
 // The note can be emptied and the key removed or replaced; a key that is not one is refused and nothing changes.
 await assert.rejects(()=>runtime.command({action:'put',origin:site,id,entry:{title:'Codes',username:'u',password:'FICTIONAL_CODES_2',totp:'not a key!'}}),/setup key/i);await assert.rejects(()=>runtime.command({action:'put',origin:site,id,entry:{title:'Codes',username:'u',password:'x',note:'n'.repeat(4097)}}),/note/i);
 await runtime.command({action:'put',origin:site,id,entry:{title:'Codes',username:'u',password:'FICTIONAL_CODES_2',note:'',totp:null}});
 {const e=await runtime.command({action:'get',origin:site,id,forEdit:true});assert.equal(e.note,undefined);assert.equal(e.hasTotp,undefined);assert.equal((await runtime.command({action:'all-entries'})).find(x=>x.id===id).totp,undefined)}
 // Import takes notes and keys; a key that cannot be read is left out, the login is still taken.
 const r=await runtime.command({action:'import',entries:[{title:'With both',url:'https://imp1.test',username:'a',password:'FICTIONAL_I1',note:'imported note',totp:'otpauth://totp/x?secret='+KEY},{title:'Bad key',url:'https://imp2.test',username:'a',password:'FICTIONAL_I2',totp:'???',note:5}]});assert.equal(r.added,2);
 const all=await runtime.command({action:'all-entries'}),i1=all.find(e=>e.url==='https://imp1.test'),i2=all.find(e=>e.url==='https://imp2.test');assert.equal(i1.totp,true);assert.equal(i2.totp,undefined);assert.equal((await runtime.command({action:'get',origin:'https://imp1.test',id:i1.id})).note,'imported note');assert.equal((await runtime.command({action:'get',origin:'https://imp2.test',id:i2.id})).note,undefined);
}
// Clearing the clipboard: a reported copy starts the clear unless the setting is off; it works while locked too (the window may outlive the lock).
{
 assert.equal((await runtime.command({action:'status'})).clipboardClear,true,'on unless turned off');const before=copies;
 assert.deepEqual(await runtime.command({action:'copied'}),{clearAfter:30});assert.equal(copies,before+1);
 assert.equal((await runtime.command({action:'set-clipboard-clear',value:false})).clipboardClear,false);assert.deepEqual(await runtime.command({action:'copied'}),{clearAfter:0});assert.equal(copies,before+1);
 await assert.rejects(()=>runtime.command({action:'set-clipboard-clear',value:'yes'}),/Invalid setting/);
 assert.equal((await runtime.command({action:'set-clipboard-clear',value:true})).clipboardClear,true);assert.equal((await runtime.command({action:'status'})).unlocked,true,'changing it does not lock');
}
// Password health: the lists say which entries have a weak password or one that another entry also uses. Only the flags leave the vault.
{
 const site='https://health.test',ids=[crypto.randomUUID(),crypto.randomUUID(),crypto.randomUUID()];
 await runtime.command({action:'put',origin:site,id:ids[0],create:true,entry:{title:'Weak',username:'w',password:'password1'}});
 await runtime.command({action:'put',origin:site,id:ids[1],create:true,entry:{title:'Twin A',username:'a',password:'vX9#mQ2$kL7@pR4w'}});
 await runtime.command({action:'put',origin:'https://health2.test',id:ids[2],create:true,entry:{title:'Twin B',username:'b',password:'vX9#mQ2$kL7@pR4w'}});
 const all=await runtime.command({action:'all-entries'}),of=id=>all.find(e=>e.id===id);assert.equal(of(ids[0]).weak,true);assert.equal(of(ids[0]).reused,undefined);assert.equal(of(ids[1]).reused,true);assert.equal(of(ids[2]).reused,true);assert.equal(of(ids[1]).weak,undefined);
 assert.ok(!JSON.stringify(all).includes('vX9#'));const listed=await runtime.command({action:'list',origin:site});assert.equal(listed.find(e=>e.id===ids[0]).weak,true);assert.equal(listed.find(e=>e.id===ids[1]).reused,true,'reuse counts across websites');
 await runtime.command({action:'put',origin:'https://health2.test',id:ids[2],entry:{title:'Twin B',username:'b',password:'nR7kQ2mX9pL4wZ-other'}});
 const after=await runtime.command({action:'all-entries'});assert.equal(after.find(e=>e.id===ids[1]).reused,undefined,'changing one of the two clears the flag on both');assert.equal(after.find(e=>e.id===ids[2]).reused,undefined);
 for(const id of ids.slice(0,2))await runtime.command({action:'delete',origin:site,id});await runtime.command({action:'delete',origin:'https://health2.test',id:ids[2]});
}
// Phishing warning: an address that resembles a saved site is named; the saved site itself, its subdomains and unrelated addresses are not.
{
 const id=crypto.randomUUID();await runtime.command({action:'put',origin:'https://www.fictionalbank.test',id,create:true,entry:{title:'Bank',username:'b',password:'vX9#mQ2$kL7@pR4w-bank'}});
 assert.deepEqual(await runtime.command({action:'lookalike',origin:'https://fictiona1bank.test'}),{similar:'fictionalbank.test'});assert.deepEqual(await runtime.command({action:'lookalike',origin:'https://fictionalbank.test.login.example'}),{similar:'fictionalbank.test'});
 for(const fine of ['https://www.fictionalbank.test','https://pay.fictionalbank.test','https://unrelated.test'])assert.deepEqual(await runtime.command({action:'lookalike',origin:fine}),{similar:null},fine);
 await assert.rejects(()=>runtime.command({action:'lookalike',origin:'http://fictiona1bank.test'}),/HTTPS/);await runtime.command({action:'delete',origin:'https://www.fictionalbank.test',id});
}
// Protected entries: the password stays sealed while the vault is open and is opened only with the passkey or recovery key in the request.
{
 const site='https://protected.test',id=crypto.randomUUID(),SECRET='FICTIONAL_PROTECTED_vX9#mQ2',saveAt=saves.length;
 await runtime.command({action:'put',origin:site,id,create:true,entry:{title:'Bank',username:'p',password:SECRET,protect:true}});
 const held=()=>runtime.entries.find(e=>e.id===id);assert.equal(held().password,'');assert.ok(held().sealed.length>80);assert.ok(!JSON.stringify(runtime.entries).includes(SECRET),'not in the open vault');assert.ok(!JSON.stringify(saves.slice(saveAt).map(x=>x.entries)).includes(SECRET),'not in what is saved to the cloud either');
 // lists and the editor say that it is protected; a fill without the passkey gets no password
 assert.equal((await runtime.command({action:'all-entries'})).find(e=>e.id===id).protected,true);assert.equal((await runtime.command({action:'list',origin:site}))[0].protected,true);assert.equal((await runtime.command({action:'all-entries'})).find(e=>e.id===id).weak,undefined,'not judged: the vault cannot see it');
 const edit=await runtime.command({action:'get',origin:site,id,forEdit:true});assert.equal(edit.protected,true);assert.equal(edit.passwordHidden,true);assert.equal(edit.password,'');assert.equal(edit.sealed,undefined);
 const blind=await runtime.command({action:'get',origin:site,id});assert.equal(blind.needsPasskey,true);assert.equal(blind.password,'');assert.equal(blind.sealed,undefined);
 // with the passkey: the password for this one call; a wrong passkey gets nothing
 assert.equal((await runtime.command({action:'get',origin:site,id,...fixtureUnlock(password)})).password,SECRET);await assert.rejects(()=>runtime.command({action:'get',origin:site,id,...fixtureUnlock('a different passkey')}),/does not open/);
 assert.equal((await runtime.command({action:'reveal',origin:site,id,...fixtureUnlock(password)})).password,SECRET);assert.ok(!JSON.stringify(runtime.entries).includes(SECRET),'nothing opened is kept');
 // an edit that leaves the password alone keeps the sealed value as it is; a new password is sealed without the passkey and the old one stays one step back, sealed
 const sealedBefore=held().sealed;await runtime.command({action:'put',origin:site,id,base:edit,hiddenPassword:true,entry:{title:'Bank renamed',username:'p',password:''}});assert.equal(held().sealed,sealedBefore);assert.equal(held().title,'Bank renamed');
 await runtime.command({action:'put',origin:site,id,hiddenPassword:true,entry:{title:'Bank renamed',username:'p',password:SECRET+'-2'}});assert.notEqual(held().sealed,sealedBefore);assert.equal(held().previous.sealed,sealedBefore);assert.equal(held().previous.password,'');
 {const shown=await runtime.command({action:'reveal',origin:site,id,...fixtureUnlock(password)});assert.equal(shown.password,SECRET+'-2');assert.equal(shown.previous.password,SECRET)}
 // a login typed on the website: not asked about (it cannot be compared), and saved sealed when the person asks for it
 assert.deepEqual(await runtime.command({action:'check-login',origin:site,username:'p',password:'whatever'}),{state:'saved'});
 await runtime.command({action:'save-login',origin:site,username:'p',password:SECRET+'-3'});assert.equal(held().password,'');assert.equal((await runtime.command({action:'get',origin:site,id,...fixtureUnlock(password)})).password,SECRET+'-3');
 // export needs the passkey anyway and carries the real password
 assert.equal((await runtime.command({action:'export',...fixtureUnlock(password)})).entries.find(e=>e.url===site).password,SECRET+'-3');
 // removing the protection needs the password typed again
 await assert.rejects(()=>runtime.command({action:'put',origin:site,id,hiddenPassword:true,entry:{title:'Bank',username:'p',password:'',protect:false}}),/type the password again/);assert.ok(held().sealed);
 await runtime.command({action:'put',origin:site,id,hiddenPassword:true,entry:{title:'Bank',username:'p',password:SECRET+'-4',protect:false}});assert.equal(held().sealed,undefined);assert.equal(held().password,SECRET+'-4');assert.equal(held().previous,undefined);assert.equal((await runtime.command({action:'get',origin:site,id})).password,SECRET+'-4');
 // an existing entry is protected without typing anything: its saved password is sealed, its earlier one too
 await runtime.command({action:'put',origin:site,id,hiddenPassword:true,entry:{title:'Bank',username:'p',password:SECRET+'-5'}});assert.equal(held().previous.password,SECRET+'-4');
 await runtime.command({action:'put',origin:site,id,hiddenPassword:true,entry:{title:'Bank',username:'p',password:'',protect:true}});assert.equal(held().password,'');assert.equal(held().previous.password,'');assert.ok(!JSON.stringify(runtime.entries).includes(SECRET));
 {const shown=await runtime.command({action:'reveal',origin:site,id,...fixtureUnlock(password)});assert.equal(shown.password,SECRET+'-5');assert.equal(shown.previous.password,SECRET+'-4')}
 await assert.rejects(()=>runtime.command({action:'put',origin:site,id:crypto.randomUUID(),create:true,entry:{title:'Empty',username:'e',password:'',protect:true}}),/needs a password/);await assert.rejects(()=>runtime.command({action:'put',origin:site,id,entry:{title:'Bank',username:'p',password:'x',protect:'yes'}}),/Invalid entry/);
 await runtime.command({action:'delete',origin:site,id});
}
// Password generator: explicit options are used as given, a saved default applies when none are sent, and nonsense is refused.
{
 const digits=await runtime.command({action:'generate',options:{length:12,lower:false,upper:false,digits:true,symbols:false}});assert.match(digits.password,/^[0-9]{12}$/);
 assert.equal((await runtime.command({action:'generate'})).password.length,24,'the default before anything is saved');assert.deepEqual((await runtime.command({action:'status'})).generator,{length:24,lower:true,upper:true,digits:true,symbols:true});
 const saved=await runtime.command({action:'set-generator',options:{length:40,symbols:false}});assert.deepEqual(saved.generator,{length:40,lower:true,upper:true,digits:true,symbols:false});assert.deepEqual(await store.readGenerator(),saved.generator);
 const next=(await runtime.command({action:'generate'})).password;assert.equal(next.length,40);assert.match(next,/^[A-Za-z0-9]+$/);
 await assert.rejects(()=>runtime.command({action:'set-generator',options:{length:4}}),/Invalid password options/);await assert.rejects(()=>runtime.command({action:'generate',options:{lower:false,upper:false,digits:false,symbols:false}}),/Invalid password options/);assert.deepEqual(await store.readGenerator(),saved.generator);
}
// Lock stops the participant; the next unlock restores it again and reads the saved snapshot.
await runtime.command({action:'lock'});assert.ok(peers.every(p=>p.closed));
await runtime.command({action:'unlock',...fixtureUnlock(password)});assert.equal(peers.length,4);assert.equal(peers.filter(p=>p.participant).length,2);assert.ok(loads.length>=1&&loads.every(o=>o.localKey===localKey));
assert.equal((await runtime.command({action:'get',origin,id:entryId})).password,'FICTIONAL_CHANGED');
await runtime.command({action:'lock'});
// A vault whose QKMS key is a BLS key: the same one long-lived participant, and saving and reading go through the BLS key layer in front of the API client.
{
 const blsShare=Buffer.from(JSON.stringify({curve:'BLS12-381',partyId:2,skShareB64:Buffer.alloc(32,5).toString('base64'),verificationKeyB64:Buffer.alloc(48,6).toString('base64')})).toString('base64');
 const blsState={version:1,kind:'bls',keyId,sidecarId:id,entries:[state(id).entries[0],['blskeyshare/'+keyId,blsShare]]},blsPayload={...payload,participants:[blsState]};assert.ok(validateProfilePayload(structuredClone(blsPayload)));
 const blsStore=new ProfileStore(new IDBFactory());await blsStore.save(await sealProfile(blsPayload,await fixtureKey(password)),null);
 const made=[],blsSaves=[];let blsHead=null;
 const blsRuntime=new VaultRuntime({store:blsStore,makeTransport:()=>({verify:async()=>{},readHead:async()=>blsHead,publish:async(expected,next)=>{blsHead={etag:'fixture-'+next.revision,state:next};return blsHead},withMpcLease:async fn=>fn(new AbortController().signal)}),lease:async()=>()=>{},
  makePeer:()=>{const p={actions:[],stop(){p.closed=true},call:async(action,m)=>{p.actions.push([action,m]);if(action==='observe-start')return {};if(action==='ready')return {ready:true};if(action==='pending-tasks')return {ids:[]};if(action==='start'){p.participant=true;return {sidecarId:m.restore.sidecarId}}throw Error('Unexpected action '+action)}};made.push(p);return p},
  load:async()=>[],save:async o=>{blsSaves.push(o);return {object:'qvault/x/'+crypto.randomUUID()+'.json'}}});
 await blsRuntime.command({action:'unlock',...fixtureUnlock(password)});
 assert.equal(made.length,2);const blsStart=made.find(p=>p.participant).actions.find(a=>a[0]==='start')[1];assert.equal(blsStart.restore.kind,'bls');assert.equal(blsStart.hosted,true);assert.equal(blsStart.blsProbe,undefined);
 await blsRuntime.command({action:'put',origin,id:crypto.randomUUID(),create:true,entry:{title:'Fixture',username:'u',password:'FICTIONAL_PASSWORD'}});
 assert.equal(blsSaves.length,1);assert.ok(blsSaves[0].peer instanceof BlsKeyPeer,'snapshot keys go through the BLS key layer');assert.equal(blsSaves[0].peer.keyId,keyId);assert.equal(blsSaves[0].peer.inner,made.find(p=>!p.participant));assert.equal(blsSaves[0].localKey,localKey);
 blsRuntime.lock();assert.ok(made.every(p=>p.closed));
}
console.log('PASS LOCAL: a hosted-topology profile validates with exactly one local participant, unlocks with one long-lived restored participant in hosted mode (stale tasks ignored, no share export), keeps it alive across saves and reads, passes the local vault key to cloud operations, stops it on lock and restores it on the next unlock. Mocked participant, transport and cloud; fake IndexedDB; real profile crypto.');
