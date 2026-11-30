import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// Profiles are chosen in the toolbar popup only; a web page's Q button and the unlock window cannot switch, add or remove them.
const broker=read('browser-broker.js'),popupPart=broker.slice(broker.indexOf('async function popup('),broker.indexOf('async function inline(')),rest=broker.replace(popupPart,'');
for(const action of ['select-profile','add-profile','rename-profile','remove-profile']){assert.ok(popupPart.includes("'"+action+"'"),action+' is offered to the popup');assert.ok(!rest.includes(action),action+' is offered nowhere else')}
const html=read('popup.html');for(const id of ['profile-badge','profile-select','profile-name','profile-add','profile-rename','profile-remove'])assert.ok(html.includes('id="'+id+'"'),id);
const popup=read('popup.js');for(const action of ['select-profile','add-profile','rename-profile','remove-profile'])assert.ok(popup.includes("changeProfile('"+action+"'"),action);
// A profile without a vault must not be a dead end: with several profiles the settings (and so the profile list) stay reachable there.
assert.ok(read('popup.css').includes('.needs-setup.has-profiles footer .settings-menu{display:block}'));assert.ok(popup.includes("toggle('has-profiles'"));
// Every page that works on a vault says which profile it is working on.
for(const page of ['setup.html','recovery.html','unlock.html'])assert.ok(read(page).includes('id="profile-current"'),page);
for(const script of ['src/setup.js','src/recovery.js','src/unlock.js'])assert.ok(read(script).includes('showProfile('),script);
// A passkey made for another profile carries that profile's name, so the passkeys can be told apart.
assert.ok(read('src/profile-label.js').includes("'QVault vault · '"));for(const script of ['src/setup.js','src/unlock.js'])assert.ok(read(script).includes('passkeyLabel('),script);
console.log('PASS LOCAL: profiles are switched, added, renamed and removed from the toolbar popup only; Setup, Backup & restore and the unlock window show the profile they work on; passkeys of further profiles carry the profile name.');
