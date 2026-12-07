import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {firefoxManifest} from '../build/firefox.mjs';
import {startFirefoxBackground} from '../src/firefox-background.js';
import {createPasskey,passkeySecret} from '../src/passkey.js';
import {checkPasskeyPrf} from '../src/passkey-check.js';
import {extensionApi} from '../src/extension-api.js';

const chromium=JSON.parse(readFileSync(new URL('../manifest.json',import.meta.url))),manifest=firefoxManifest(chromium);
assert.equal(manifest.manifest_version,2);assert.equal(manifest.background.persistent,true);
assert.equal(manifest.background.page,'firefox-background.html');assert.equal(manifest.key,undefined);
assert.equal(manifest.action,undefined);assert.deepEqual(manifest.browser_action,chromium.action);
assert.equal(manifest.permissions.includes('offscreen'),false);
assert.deepEqual(manifest.optional_permissions,['https://*/*']);
assert.deepEqual(manifest.permissions.filter(p=>p.startsWith('https:')),[...chromium.host_permissions,'https://qvault.invalid/*']);
assert.equal(manifest.browser_specific_settings.gecko.strict_min_version,'153.0');

const event=()=>({listeners:[],addListener(fn){this.listeners.push(fn)}}),commands=[];
let hidden=false,locked=0,title='';
class Runtime{
 constructor(options){this.options=options}
 async status(){return {saved:true,unlocked:false}}
 async command(m){commands.push(m);if(m.action==='status')return this.status();return {unlocked:true}}
 lock(){locked++}
}
const browser={runtime:{id:'fixture',getBrowserInfo(){},getURL:p=>'moz-extension://fixture/'+p,onMessage:event(),onInstalled:event(),onStartup:event()},
 browserAction:{setBadgeText:async()=>{},setIcon:async()=>{},setTitle:async v=>{title=v.title}},
 tabs:{create:async({url})=>{assert.equal(url,'about:addons')}},permissions:{onAdded:event(),onRemoved:event(),contains:async()=>false},
 commands:{onCommand:event()},idle:{onStateChanged:event()},scripting:{getRegisteredContentScripts:async()=>[]}};
const {vault}=startFirefoxBackground(browser,{Runtime,document:{},window:{addEventListener:(name,fn)=>{assert.equal(name,'pagehide');hidden=fn}}});
await new Promise(r=>setTimeout(r,0));assert.equal(title,'QVault: locked');
const send=browser.runtime.onMessage.listeners[0],sender={id:'fixture',url:'moz-extension://fixture/popup.html'};
assert.deepEqual(await send({action:'status'},sender),{data:{saved:true,unlocked:false}});
await send({action:'open-site-access'},sender);
assert.match((await send({target:'qvault-offscreen',command:{action:'export'}},sender)).error,/Invalid request/);
assert.match((await send({action:'export'},{id:'other',url:sender.url})).error,/Invalid website request/);
assert.match((await send({action:'unlock',prf:'secret'},sender)).error,/unlock window/);
assert.deepEqual(await send({action:'unlock',prf:'fixture'},{...sender,url:'moz-extension://fixture/unlock.html'}),{data:{unlocked:true}});
assert.deepEqual(commands.at(-1),{action:'unlock',prf:'fixture',recoveryKey:undefined});
browser.idle.onStateChanged.listeners[0]('idle');assert.equal(locked,0);
browser.idle.onStateChanged.listeners[0]('locked');assert.equal(locked,1);hidden();assert.equal(locked,2);
await vault.options.onState(true);assert.equal(title,'QVault: unlocked');

// Test the exact options passed to Firefox's authenticator, including the diagnostic.
const savedLocation=globalThis.location,calls=[],secret=new Uint8Array(32).fill(7),rawId=Uint8Array.of(1,2,3).buffer;
const container={create:async o=>{calls.push(['create',o.publicKey]);return {rawId,getClientExtensionResults:()=>({prf:{enabled:true,results:{first:secret.buffer}}})}},
 get:async o=>{calls.push(['get',o.publicKey]);return {rawId,getClientExtensionResults:()=>({prf:{results:{first:secret.buffer}}})}}};
try{
 globalThis.location={protocol:'moz-extension:'};
 const made=await createPasskey({container});await passkeySecret({container,slots:[{type:'passkey',...made}]});
 assert.equal((await checkPasskeyPrf({container})).supported,true);
 for(const [type,options]of calls)assert.equal(type==='create'?options.rp.id:options.rpId,'qvault.invalid');
 globalThis.browser=browser;globalThis.chrome={};assert.equal(extensionApi(),browser);
 delete globalThis.browser;assert.equal(extensionApi(),globalThis.chrome);
}finally{globalThis.location=savedLocation;delete globalThis.browser;delete globalThis.chrome}
console.log('PASS LOCAL: Firefox manifest, persistent vault routing, sender isolation, idle/unload lock, badge, site access and explicit passkey RP. Mocked browser and authenticator.');
