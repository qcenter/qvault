import assert from 'node:assert/strict';
import {IDBFactory} from 'fake-indexeddb';
import {sealProfile} from '../src/profile-crypto.js';
import {fixtureKey} from './fixture-profile.js';
import {ProfileStore} from '../src/profile-store.js';
import {profilesPanel} from '../src/setup-profiles.js';
// The Profiles card of the Setup page: list, add, use, rename and remove. Simulated page elements, fake IndexedDB.
class El{constructor(tag='div'){this.tag=tag;this.children=[];this.textContent='';this.value='';this.hidden=false;this.disabled=false;this.dataset={};this.className=''}append(...n){this.children.push(...n)}replaceChildren(...n){this.children=n}}
const els=new Map(),$=id=>{if(!els.has(id))els.set(id,new El());return els.get(id)},doc={createElement:t=>new El(t)};
const store=new ProfileStore(new IDBFactory());await store.save(await sealProfile({version:1,note:'FICTIONAL'},await fixtureKey('one')),null);
let held=false,busyElsewhere=false,changes=0;const lease=async()=>{if(busyElsewhere)throw Error('QVault is already unlocked in another tab');assert.equal(held,false);held=true;return()=>{held=false}};
const panel=profilesPanel({store,lease,$,document:doc,onChange:()=>{changes++}});await panel.refresh();
const rows=()=>$('profiles-list').children,row=name=>rows().find(r=>r.children[0].textContent.startsWith(name)),button=(r,label)=>r.children.flatMap(c=>[c,...c.children]).find(c=>c.tag==='button'&&c.textContent===label);
// One profile: listed as current, with a vault, and nothing to remove.
assert.equal(rows().length,1);assert.match(row('Main').children[0].textContent,/^Main/);assert.match(row('Main').children[1].textContent,/current/);assert.match(row('Main').children[1].textContent,/has a vault/);assert.equal(button(row('Main'),'Remove'),undefined);assert.equal(button(row('Main'),'Use'),undefined);
// Add: the new profile becomes the current one; the page is told so it can show the new state.
$('profile-new-name').value='  Work  ';await $('profile-form').onsubmit({preventDefault(){}});assert.equal(held,false);assert.equal(changes,1);assert.equal($('profile-new-name').value,'');
assert.equal(rows().length,2);assert.match(row('Work').children[1].textContent,/current/);assert.match(row('Work').children[1].textContent,/no vault yet/);assert.equal((await store.currentProfile()).name,'Work');assert.match($('profiles-message').textContent,/Work.*added/);
// Use another profile.
await button(row('Main'),'Use').onclick();assert.equal((await store.currentProfile()).id,'default');assert.equal(changes,2);assert.match(row('Main').children[1].textContent,/current/);assert.equal(button(row('Main'),'Use'),undefined);
// Rename takes the typed name; an empty or taken name is refused with the reason and changes nothing.
$('profile-new-name').value='Office';await button(row('Work'),'Rename').onclick();assert.ok(row('Office'));assert.equal(row('Work'),undefined);
$('profile-new-name').value='Main';await button(row('Office'),'Rename').onclick();assert.match($('profiles-message').textContent,/already a profile/);assert.ok(row('Office'));
$('profile-new-name').value='';await button(row('Office'),'Rename').onclick();assert.match($('profiles-message').textContent,/Type the new name/);
// Remove: offered only for a profile without a vault while another one exists.
assert.equal(button(row('Main'),'Remove'),undefined,'a profile with a vault cannot be removed here');await button(row('Office'),'Remove').onclick();assert.equal(rows().length,1);assert.match($('profiles-message').textContent,/“Office” was removed\. A passkey made for it \(“QVault vault · Office”[^)]*\) stays in your password manager/);assert.equal((await store.listProfiles()).profiles.length,1);
// While the vault is unlocked (or another page is working) nothing changes, and the message says what to do.
busyElsewhere=true;$('profile-new-name').value='Blocked';await $('profile-form').onsubmit({preventDefault(){}});assert.match($('profiles-message').textContent,/Lock QVault first/);assert.equal((await store.listProfiles()).profiles.length,1);
console.log('PASS LOCAL: the Profiles card lists the profiles with their state, adds, switches, renames and removes them under the exclusive session, refuses bad names with the reason, offers Remove only for a profile without a vault, and asks to lock QVault first when the vault is open. Simulated page; fake IndexedDB.');
