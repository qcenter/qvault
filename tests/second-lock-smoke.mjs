import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// The logic is covered in replace-keys-smoke.mjs; this checks that the pages offer it and hand the right things over.
const recovery=read('recovery.html'),setup=read('setup.html'),rjs=read('src/recovery.js'),sjs=read('src/setup.js');
for(const id of ['lock-details','lock-form','lock-type','lock-qkms-access','lock-qkms-secret','lock-ack','lock-submit','lock-message','lock-log','lock-result','lock-key','lock-copy','lock-next','replace-qkms-access','replace-qkms-secret'])assert.ok(recovery.includes('id="'+id+'"'),'recovery.html: '+id);
for(const id of ['storage-qkms-key','storage-qkms-access','storage-qkms-secret'])assert.ok(setup.includes('id="'+id+'"'),'setup.html: '+id);
// BLS is offered first; access keys are typed into password fields and never pre-filled
assert.match(recovery,/<select id="lock-type"><option value="bls" selected>/);for(const id of ['lock-qkms-access','lock-qkms-secret','replace-qkms-access','replace-qkms-secret'])assert.match(recovery,new RegExp('<input id="'+id+'" type="password" autocomplete="off">'));for(const id of ['storage-qkms-access','storage-qkms-secret'])assert.match(setup,new RegExp('<input id="'+id+'" type="password" autocomplete="off">'));
assert.match(recovery,/new recovery key/i);assert.match(recovery,/other computers/i);
// the Backup & restore page can create a QKMS key, asks for the chosen type, and clears what was typed
assert.match(rjs,/createHostedKey\(/);assert.match(rjs,/replaceKeys\(\{secondLock:/);assert.match(rjs,/qkmsCredentials/);for(const id of ['lock-qkms-access','lock-qkms-secret','replace-qkms-access','replace-qkms-secret'])assert.match(rjs,new RegExp("\\$\\('"+id+"'\\)\\.value=''"),id+' is cleared');
assert.match(sjs,/qkmsCredentials/);for(const id of ['storage-qkms-access','storage-qkms-secret'])assert.match(sjs,new RegExp("\\$\\('"+id+"'\\)\\.value=''"),id+' is cleared');
assert.ok(!/console\.log\([^)]*(accessKey|secretKey)/.test(rjs+sjs));
console.log('PASS LOCAL: Backup & restore offers changing the second lock (BLS first) and a separate QKMS access key there and after a loss; Setup offers the separate QKMS access key; the typed keys go to the setup code and the fields are cleared.');
