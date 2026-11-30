import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// The BLS key probe is reachable only from Diagnostics: a participant handles BLS tasks only when a start asks for it,
// and nothing that creates or opens a vault ever does.
const engine=read('src/engine.js');
assert.ok(engine.includes("m.blsProbe===true"));assert.ok(engine.includes("KeySpec:'ECC_BLS12_381'"));assert.ok(engine.includes("KeyUsage:'SIGN_VERIFY'"));
for(const action of ['bls-create','bls-sign','bls-export'])assert.match(engine,new RegExp("m\\.action==='"+action+"'[^\\n]*\\n[^\\n]*blsProbe"),action+' is refused outside the probe');
for(const f of ['src/setup-vault.js','src/setup-passkey.js','src/vault-runtime.js','src/setup.js','src/cloud-vault.js','src/bls-peer.js'])assert.ok(!/blsProbe|blsPublishOwnShare|bls-create|bls-export|blsRestore/.test(read(f)),f+' must not use the BLS probe');
// A vault participant never publishes its own creation share: only the probe flag can switch that on.
assert.ok(engine.includes("bls.publishOwnShare=blsProbe&&m.blsPublishOwnShare===true;"));assert.ok(engine.includes("blsKey=m.bls===true||m.restore?.kind==='bls'"));
assert.ok(read('dist/engine.js').includes('ECC_BLS12_381'));
const html=read('lab.html');for(const id of ['bls-form','bls-access','bls-secret','bls-run','bls-stop','bls-status','bls-log'])assert.ok(html.includes('id="'+id+'"'),id);assert.match(html,/leaves up to two keys/i);
assert.ok(read('build.mjs').includes('bls48581wasm'),'the unused second curve is stubbed out of the bundle');
console.log('PASS LOCAL: the BLS key probe exists only in the engine and on the Diagnostics page; vault creation and unlock never use its switches, and a vault participant always keeps its own creation share.');
