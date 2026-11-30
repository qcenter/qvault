import assert from 'node:assert/strict';
import {IDBFactory} from 'fake-indexeddb';
import {ProfileStore} from '../src/profile-store.js';
import {createPasskeyProfile,sealProfile} from '../src/profile-crypto.js';
// The unlock window opened to fill a protected entry: it asks for the passkey, sends one fill request with the secret for that
// entry, website and tab (never an unlock or a reveal), shows no password, and closes. Simulated DOM and authenticator.
class El{constructor(){this.value='';this.hidden=false;this.disabled=false;this.checked=false;this.textContent='';this.className=''}}
const elements=new Map(),el=id=>{if(!elements.has(id))elements.set(id,new El());return elements.get(id)},idb=new IDBFactory(),store=new ProfileStore(idb);
const secret=crypto.getRandomValues(new Uint8Array(32)),rawId=crypto.getRandomValues(new Uint8Array(20)),credentialId=Buffer.from(rawId).toString('base64'),prfSalt=Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');
const {handle,recoveryKey}=await createPasskeyProfile({prf:secret,credentialId,prfSalt});await store.save(await sealProfile({fictional:true},handle),null);
const sent=[],listeners={};let closed=0,cancel=false,reply={data:{ok:true,mode:'password'}};
const originalNavigator=Object.getOwnPropertyDescriptor(globalThis,'navigator');
Object.defineProperty(globalThis,'navigator',{configurable:true,value:{locks:{request:async(_n,_o,fn)=>fn({})},credentials:{create:async()=>{throw Error('filling must never create a passkey')},get:async()=>{if(cancel)throw Object.assign(Error('x'),{name:'NotAllowedError'});return {rawId:rawId.buffer,getClientExtensionResults:()=>({prf:{results:{first:Uint8Array.from(secret).buffer}}})}}}}});
globalThis.indexedDB=idb;globalThis.document={getElementById:el};globalThis.chrome={runtime:{sendMessage:async m=>{sent.push(m);return reply}}};globalThis.close=()=>{closed++};
globalThis.location={search:'?'+new URLSearchParams({fill:'entry-9',origin:'https://bank.example.test',tab:'42'})};globalThis.addEventListener=(e,f)=>(listeners[e]??=[]).push(f);
const realTimeout=globalThis.setTimeout,wait=async fn=>{for(let i=0;i<400;i++){if(fn())return;await new Promise(r=>realTimeout(r,3))}throw Error('Fill UI timed out: '+el('unlock-status').textContent)};
try{
 await import('../dist/unlock.js');await wait(()=>sent.length===1&&/^Filled/.test(el('unlock-status').textContent));
 assert.equal(el('unlock-heading').textContent,'Fill protected password');assert.match(el('unlock-intro').textContent,/passkey every time[\s\S]*bank\.example\.test/);assert.equal(el('recovery-details').hidden,true);
 assert.deepEqual(Object.keys(sent[0]).sort(),['action','id','origin','prf','tab']);assert.equal(sent[0].action,'fill-protected');assert.equal(sent[0].id,'entry-9');assert.equal(sent[0].origin,'https://bank.example.test');assert.strictEqual(sent[0].tab,42);assert.equal(Buffer.from(sent[0].prf,'base64').length,32);
 assert.equal(el('reveal-password').textContent,'','no password is ever on screen in this window');
 await wait(()=>closed===1);
 // a refusal is shown and the window stays; the recovery key is offered only after the passkey could not be used, and fills too
 reply={error:'The website changed. Nothing was filled.'};await el('passkey-go').onclick();await wait(()=>/website changed/.test(el('unlock-status').textContent));assert.equal(closed,1);assert.equal(sent.at(-1).action,'fill-protected');
 cancel=true;await el('passkey-go').onclick();await wait(()=>el('recovery-details').hidden===false);reply={data:{ok:true,mode:'password'}};const before=sent.length;
 el('recovery-key').value=recoveryKey;await el('recovery-form').onsubmit({preventDefault(){}});assert.equal(sent.length,before+1);assert.deepEqual(Object.keys(sent.at(-1)).sort(),['action','id','origin','recoveryKey','tab']);assert.equal(sent.at(-1).action,'fill-protected');assert.equal(el('recovery-key').value,'');assert.match(el('unlock-status').textContent,/^Filled/);
 assert.ok(!sent.some(m=>m.action==='unlock'||m.action==='reveal'));
 console.log('PASS LOCAL: opened to fill a protected entry, the exact unlock window asks for the passkey, sends one fill request for that entry, website and tab with the secret, shows no password, closes itself, shows a refusal, and offers the recovery key only after the passkey could not be used. Simulated DOM, authenticator and background.');
}finally{if(originalNavigator)Object.defineProperty(globalThis,'navigator',originalNavigator);delete globalThis.chrome;delete globalThis.document;delete globalThis.indexedDB;delete globalThis.close;delete globalThis.location;delete globalThis.addEventListener}
