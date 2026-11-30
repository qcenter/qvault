import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// Choosing a profile: in the toolbar popup only. A web page's Q button and the unlock window cannot switch profiles.
const broker=read('browser-broker.js'),popupPart=broker.slice(broker.indexOf('async function popup('),broker.indexOf('async function inline(')),rest=broker.replace(popupPart,'');
assert.ok(popupPart.includes("m.action==='select-profile'"));assert.ok(!rest.includes('select-profile'));
for(const action of ['add-profile','rename-profile','remove-profile'])assert.ok(!broker.includes(action),action+' is not offered through messages at all');
// The profile is shown and chosen in one place in the popup: a row of its own under the header, with room for a long name, worded like the pages ("Profile").
const html=read('popup.html'),popup=read('popup.js');
assert.match(html,/<\/header><div id="profile-row" class="profile-row" hidden><span>Profile<\/span><select id="profile-select"/);assert.equal(html.split('id="profile-select"').length,2,'once');
for(const gone of ['profile-badge','profile-add','profile-rename','profile-remove','id="profile-name"'])assert.ok(!html.includes(gone),gone+' is not in the popup');
assert.ok(popup.includes("changeProfile('select-profile'"));
// Managing profiles: on the Setup page, in a card of its own.
const setup=read('setup.html');for(const id of ['profiles-list','profile-form','profile-new-name','profile-new-add','profiles-message'])assert.ok(setup.includes('id="'+id+'"'),id);assert.ok(read('src/setup.js').includes('profilesPanel('));
// Every page that works on a vault says which profile it is working on.
for(const page of ['setup.html','recovery.html','unlock.html'])assert.ok(read(page).includes('id="profile-current"'),page);
for(const script of ['src/setup.js','src/recovery.js','src/unlock.js'])assert.ok(read(script).includes('showProfile('),script);
// A passkey made for another profile carries that profile's name, so the passkeys can be told apart.
assert.ok(read('src/profile-label.js').includes("'QVault vault · '"));for(const script of ['src/setup.js','src/unlock.js'])assert.ok(read(script).includes('passkeyLabel('),script);
console.log('PASS LOCAL: the popup shows and switches the profile in one row under the header and nothing else can switch; profiles are added, renamed and removed on the Setup page; Setup, Backup & restore and the unlock window show the profile they work on; passkeys of further profiles carry the profile name.');
