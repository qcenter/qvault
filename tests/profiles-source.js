import assert from 'node:assert/strict';
import {IDBFactory} from 'fake-indexeddb';
import {sealProfile} from '../src/profile-crypto.js';
import {fixtureKey} from './fixture-profile.js';
import {ProfileStore} from '../src/profile-store.js';
import {VaultRuntime} from '../src/vault-runtime.js';
// Several vault profiles in one browser. Fake IndexedDB, real profile encryption. No network.
const record=async label=>sealProfile({version:1,note:'FICTIONAL '+label},await fixtureKey(label));
const idb=new IDBFactory(),store=new ProfileStore(idb);
// 1. A browser that only ever had one profile shows it as the single profile "Main", and what was saved before is still there.
const first=await record('first');await store.save(first,null);const deviceOne=await store.getDeviceId();
await store.writeSnapshotCache('qvault/'+crypto.randomUUID()+'/'+crypto.randomUUID()+'.json','FICTIONAL-CACHE-ONE');await store.writeLockMinutes(15);
assert.deepEqual(await store.listProfiles(),{active:'default',profiles:[{id:'default',name:'Main',saved:true}]});assert.deepEqual(await store.currentProfile(),{id:'default',name:'Main'});
// 2. A new profile starts empty and becomes the selected one; the first profile is untouched underneath.
const work=await store.addProfile('Work');assert.match(work.id,/^[a-f0-9-]{36}$/);assert.equal(work.name,'Work');
assert.equal(await store.read(),null);assert.deepEqual(await store.currentProfile(),work);assert.equal((await store.listProfiles()).active,work.id);
const second=await record('second');await store.save(second,null);assert.equal((await store.read()).revision,second.revision);
const deviceTwo=await store.getDeviceId();assert.notEqual(deviceTwo,deviceOne,'each profile has its own device identity');
assert.equal(await store.value('snapshot-cache'),null,'no cached copy from the other profile');assert.equal(await store.readCapability(),null);
// settings of the browser are shared by the profiles
assert.equal(await store.readLockMinutes(),15);
// another ProfileStore on the same browser sees the same selection (pages and the vault each make their own)
assert.equal((await new ProfileStore(idb).read()).revision,second.revision);
// 3. Switching back shows the first profile exactly as it was.
await store.selectProfile('default');assert.equal((await store.read()).revision,first.revision);assert.equal(await store.getDeviceId(),deviceOne);assert.equal((await store.value('snapshot-cache')).text,'FICTIONAL-CACHE-ONE');
assert.deepEqual((await store.listProfiles()).profiles,[{id:'default',name:'Main',saved:true},{id:work.id,name:'Work',saved:true}]);
// 4. Reset removes only the selected profile's data.
await store.selectProfile(work.id);await store.reset(second.revision);assert.equal(await store.read(),null);await store.selectProfile('default');assert.equal((await store.read()).revision,first.revision);
assert.equal((await store.listProfiles()).profiles[1].saved,false);
// 5. Names and limits.
await store.renameProfile(work.id,'Work 2');assert.equal((await store.listProfiles()).profiles[1].name,'Work 2');
for(const bad of ['',' ','x'.repeat(33),'<b>','a\nb',5,null])await assert.rejects(()=>store.addProfile(bad),/Enter a profile name/);
await assert.rejects(()=>store.addProfile('main'),/already a profile/);await assert.rejects(()=>store.renameProfile(work.id,'Main'),/already a profile/);
await assert.rejects(()=>store.selectProfile('missing'),/No such profile/);await assert.rejects(()=>store.renameProfile('missing','X'),/No such profile/);
// 6. Only an empty profile can be removed, and never the last one. Removing the selected one selects another.
await assert.rejects(()=>store.removeProfile('default'),/still has a vault/);
await store.selectProfile(work.id);await store.removeProfile(work.id);assert.deepEqual(await store.listProfiles(),{active:'default',profiles:[{id:'default',name:'Main',saved:true}]});
await store.reset(first.revision);await assert.rejects(()=>store.removeProfile('default'),/only profile/);
for(let i=0;i<7;i++)await store.addProfile('P'+i);await assert.rejects(()=>store.addProfile('One too many'),/at most 8/);
// 7. A damaged list falls back to the single profile instead of losing the vault.
{const other=new IDBFactory(),s=new ProfileStore(other);await s.save(first,null);await s.put('profiles-index',{active:'nonsense',profiles:'x'});assert.deepEqual(await s.listProfiles(),{active:'default',profiles:[{id:'default',name:'Main',saved:true}]});assert.equal((await s.read()).revision,first.revision)}
// 8. The vault: status lists the profiles; choosing one locks first and needs no vault to be open; nothing else may switch.
{const s=new ProfileStore(new IDBFactory());await s.save(first,null);let leases=0;const runtime=new VaultRuntime({store:s,lease:async()=>{leases++;return()=>{}}});
 const status=await runtime.command({action:'status'});assert.deepEqual(status.profile,{id:'default',name:'Main'});assert.deepEqual(status.profiles,[{id:'default',name:'Main',saved:true}]);assert.equal(status.saved,true);
 const added=await runtime.command({action:'add-profile',name:'Side'});assert.equal(added.unlocked,false);assert.equal(added.saved,false);assert.equal(added.profile.name,'Side');assert.equal(added.profiles.length,2);assert.equal(leases,1,'changing profiles takes the exclusive session');
 const back=await runtime.command({action:'select-profile',id:'default'});assert.equal(back.saved,true);assert.deepEqual(back.profile,{id:'default',name:'Main'});
 const renamed=await runtime.command({action:'rename-profile',id:added.profile.id,name:'Side 2'});assert.equal(renamed.profiles[1].name,'Side 2');
 const removed=await runtime.command({action:'remove-profile',id:added.profile.id});assert.equal(removed.profiles.length,1);
 await assert.rejects(()=>runtime.command({action:'select-profile',id:'missing'}),/No such profile/);
 await assert.rejects(()=>new VaultRuntime({store:s,lease:async()=>{throw Error('QVault is already unlocked in another tab')}}).command({action:'add-profile',name:'Blocked'}),/already unlocked/);assert.equal((await s.listProfiles()).profiles.length,1)}
console.log('PASS LOCAL: several vault profiles live side by side in one browser: an existing vault becomes the profile "Main" unchanged, a new profile starts empty with its own device identity and cache, switching and reset touch only the selected one, names and the limit of 8 are checked, only an empty profile can be removed, and the vault switches profiles only while locked and under the exclusive session. Fake IndexedDB.');
