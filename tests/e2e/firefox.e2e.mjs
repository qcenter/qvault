// Real Firefox, disposable profile, local HTTPS storage and a simulated PRF authenticator.
// Never loads a user's browser profile or connects to real QStorage/QKMS.
// Needs Firefox 153+, geckodriver on PATH (or GECKODRIVER), openssl, zip, and the normal build.
import assert from 'node:assert/strict';
import {spawn,execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import path from 'node:path';
import {tmpdir} from 'node:os';
import {createServer} from 'node:net';
import {buildFirefox} from '../../build/firefox.mjs';
import {startFakeQStorage} from './fake-qstorage.mjs';

const work=mkdtempSync(path.join(tmpdir(),'qvault-firefox-e2e-')),folder=path.join(work,'extension');
const storage=await startFakeQStorage({bucket:'qvault-firefox-test'});
const site=await startFakeQStorage({bucket:'unused',site:(_req,res)=>{res.writeHead(200,{'Content-Type':'text/html'});res.end('<!doctype html><html><body><form><input id=\"username\" name=\"username\" autocomplete=\"username\"><input id=\"password\" type=\"password\" autocomplete=\"current-password\"><button>Log in</button></form></body></html>')}});
const siteOrigin='https://127.0.0.1:'+site.port;
const free=createServer();await new Promise(r=>free.listen(0,'127.0.0.1',r));const port=free.address().port;await new Promise(r=>free.close(r));
let driver,session,logs='';
const request=async(method,route,body)=>{const r=await fetch('http://127.0.0.1:'+port+route,{method,headers:{'Content-Type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)}),signal:AbortSignal.timeout(90000)}),json=await r.json();if(!r.ok||json.value?.error)throw Error(JSON.stringify(json.value));return json.value};
const wd=(method,route,body)=>request(method,'/session/'+session+route,body);
const script=(script,...args)=>wd('POST','/execute/sync',{script,args});
const wait=async(fn,label,timeout=60000)=>{const until=Date.now()+timeout;let last;while(Date.now()<until){try{const result=await fn();if(result)return result}catch(e){last=e}await new Promise(r=>setTimeout(r,150))}throw Error(label+' timed out'+(last?': '+last.message:''))};
const go=url=>wd('POST','/url',{url});
const click=id=>script('document.getElementById(arguments[0]).click()',id);
const text=id=>script('return document.getElementById(arguments[0])?.textContent',id);
const step=s=>console.log('  ok  '+s);
try{
 buildFirefox(folder);
 const manifestPath=path.join(folder,'manifest.json'),manifest=JSON.parse(readFileSync(manifestPath));
 const uuid='13d25d47-0650-4000-8000-000000000001',base='moz-extension://'+uuid+'/';
 manifest.permissions.push('https://127.0.0.1/*');
 manifest.content_security_policy=manifest.content_security_policy.replace("connect-src 'self'", "connect-src 'self' https://127.0.0.1:"+storage.port);
 writeFileSync(manifestPath,JSON.stringify(manifest));
 const inlinePath=path.join(folder,'inline.js');writeFileSync(inlinePath,readFileSync(inlinePath,'utf8').replace("attachShadow({mode:'closed'})","attachShadow({mode:'open'})"));
 writeFileSync(path.join(folder,'fixture-errors.js'),"window.__fixtureErrors=[];addEventListener('error',e=>__fixtureErrors.push(e.message));addEventListener('unhandledrejection',e=>__fixtureErrors.push(String(e.reason)));");
 const backgroundPage=path.join(folder,'firefox-background.html');writeFileSync(backgroundPage,readFileSync(backgroundPage,'utf8').replace('<head>','<head><script src=\"fixture-errors.js\"></script>')); 
 // Redirect network requests in this temporary test extension only. Any unexpected remote host is refused.
 const redirect=`const fixtureFetch=globalThis.fetch.bind(globalThis);globalThis.fetch=async(input,options)=>{const r=new Request(input,options),u=new URL(r.url);if(u.hostname==='qstorage.quilibrium.com')return fixtureFetch('https://127.0.0.1:${storage.port}'+u.pathname+u.search,{method:r.method,headers:r.headers,body:['GET','HEAD'].includes(r.method)?undefined:await r.arrayBuffer(),redirect:r.redirect,cache:r.cache,signal:r.signal});if(u.protocol==='moz-extension:')return fixtureFetch(r);throw Error('Real service access forbidden in Firefox test');};\n`;
 for(const name of ['setup','firefox-background']){const p=path.join(folder,'dist',name+'.js');writeFileSync(p,redirect+readFileSync(p,'utf8'))}
 // PRF is simulated, while all profile and vault crypto, IndexedDB, background routing and network I/O are real.
 writeFileSync(path.join(folder,'fixture-auth.js'),`globalThis.__fixtureNativeCredentials=navigator.credentials;Object.defineProperty(navigator,'credentials',{value:{create:async options=>{if(options.publicKey.rp.id!=='qvault.invalid')throw Error('Wrong Firefox RP');return {rawId:Uint8Array.of(1,2,3).buffer,getClientExtensionResults:()=>({prf:{enabled:true,results:{first:new Uint8Array(32).fill(7).buffer}}})}},get:async options=>{if(options.publicKey.rpId!=='qvault.invalid')throw Error('Wrong Firefox RP');return {rawId:Uint8Array.of(1,2,3).buffer,getClientExtensionResults:()=>({prf:{results:{first:new Uint8Array(32).fill(7).buffer}}})}}}});`);
 for(const name of ['setup','unlock']){const p=path.join(folder,name+'.html');writeFileSync(p,readFileSync(p,'utf8').replace('<head>','<head><script src="fixture-auth.js"></script>'))}
 const archive=path.join(work,'extension.xpi');execFileSync('zip',['-qr',archive,'.'],{cwd:folder});
 driver=spawn(process.env.GECKODRIVER||'geckodriver',['--host','127.0.0.1','--port',String(port),'--allow-system-access'],{stdio:['ignore','pipe','pipe']});
 driver.stdout.on('data',d=>{logs+=d});driver.stderr.on('data',d=>{logs+=d});driver.on('error',e=>{logs+=e.message});
 await wait(()=>request('GET','/status').then(()=>true),'geckodriver startup',15000);
 const created=await request('POST','/session',{capabilities:{alwaysMatch:{browserName:'firefox',acceptInsecureCerts:true,'moz:firefoxOptions':{...(process.env.FIREFOX_BINARY?{binary:process.env.FIREFOX_BINARY}:{}),args:['-headless'],prefs:{'extensions.webextensions.uuids':JSON.stringify({'qvault@qcenter':uuid}),'signon.rememberSignons':false}}}}});
 session=created.sessionId;assert.ok(Number.parseInt(created.capabilities.browserVersion)>=153,'Firefox 153+ required');
 assert.equal(await wd('POST','/moz/addon/install',{path:archive,temporary:true}),'qvault@qcenter');step('temporary extension loaded into a clean Firefox '+created.capabilities.browserVersion);
 await go('https://127.0.0.1:'+storage.port+'/qvault-firefox-test');
 await go(base+'setup.html');await wait(async()=>await text('profile-state')==='NO PROFILE YET','setup page');
 const rpProbe=await script("return (async()=>{const abort=new AbortController(),timer=setTimeout(()=>abort.abort(),300);try{await __fixtureNativeCredentials.get({signal:abort.signal,publicKey:{rpId:'qvault.invalid',challenge:new Uint8Array(32),allowCredentials:[{type:'public-key',id:new Uint8Array(32)}],userVerification:'required',extensions:{prf:{eval:{first:new Uint8Array(32)}}}}});return 'unexpected credential'}catch(e){return e.name}finally{clearTimeout(timer)}})()");
 assert.notEqual(rpProbe,'SecurityError','Firefox rejected the extension RP ID');console.log('  info native WebAuthn RP probe: '+rpProbe+' (headless; physical PRF remains unverified)');
 await script(`for(const [id,value]of Object.entries(arguments[0]))document.getElementById(id).value=value;document.getElementById('storage-qkms').checked=false;`,{'storage-bucket':'qvault-firefox-test','storage-access':'FICTIONAL_FIREFOX_ACCESS','storage-secret':'FICTIONAL_FIREFOX_SECRET'});
 await click('storage-submit');
 await wait(()=>script("return !document.getElementById('recovery-panel').hidden"),'profile creation').catch(async e=>{throw Error(e.message+' / '+await text('storage-status')+' / '+await text('storage-log'))});
 assert.equal(await text('profile-state'),'PROFILE SAVED');step('setup creates an encrypted profile with the simulated PRF authenticator');
 await go(base+'lab.html');await click('local-check');await wait(async()=>/Local checks passed/.test(await text('local-status')),'packaged worker and WASM',60000).catch(async e=>{throw Error(e.message+' / '+await text('local-status'))});step('module worker and packaged encryption WASM pass the local round trip');
 // Click Unlock in the actual toolbar panel and observe the resulting vault state from the setup tab.
 await script("return browser.browserAction.openPopup()");
 const panel="browser.extension.getViews({type:'popup'})[0]";
 await wait(()=>script("return !!"+panel+"?.document.querySelector('#passkey-unlock') && !"+panel+".document.querySelector('#passkey-form').hidden"),'locked toolbar panel');
 await script(panel+".document.getElementById('passkey-unlock').click()");
 await wait(()=>script("return browser.browserAction.getTitle({}).then(title=>title==='QVault: unlocked')"),'toolbar unlock through the separate window');
 step('unlock started in the toolbar panel completes after the panel closes');
 await go(base+'popup.html');await script("return browser.runtime.sendMessage({action:'lock'})");
 // Keep an ordinary popup page open while the unlock window closes itself.
 const popupHandle=await wd('GET','/window');const newWindow=await wd('POST','/window/new',{type:'tab'});await wd('POST','/window',{handle:newWindow.handle});
 await go(base+'unlock.html');await wd('POST','/window',{handle:popupHandle});await go(base+'popup.html');
 await wait(()=>script("return !document.getElementById('unlocked').hidden"),'unlock',15000).catch(async e=>{throw Error(e.message+' / popup: '+await script('return document.body.innerText')+' / background: '+JSON.stringify(await script('return browser.runtime.getBackgroundPage().then(b=>b.__fixtureErrors)')))});
 assert.equal(await script("return browser.browserAction.getTitle({})"),'QVault: unlocked');step('passkey unlock reaches the persistent background vault');
 const send=message=>script('return browser.runtime.sendMessage(arguments[0])',message);
 const origin=siteOrigin,password='FICTIONAL_FIREFOX_ENTRY_vX9#';
 const saved=await send({action:'put',origin,scope:'all',entry:{title:'Firefox test',username:'firefox-user',password}});assert.equal(saved.data?.saved,true,JSON.stringify(saved));
 const listed=await send({action:'all-entries'});assert.equal(listed.data.length,1);
 const id=listed.data[0].id;
 assert.equal((await send({action:'get',origin,id,scope:'all'})).data.passwordHidden,true);
 const siteWindow=await wd('POST','/window/new',{type:'window'});await wd('POST','/window',{handle:siteWindow.handle});await go(origin+'/login');
 await wd('POST','/window',{handle:popupHandle});await go(base+'popup.html');
 const siteTab=await script('return browser.tabs.query({}).then(t=>{const site=t.find(t=>t.url?.startsWith(arguments[0]+"/"));if(!site)throw Error(JSON.stringify(t.map(t=>({id:t.id,url:t.url,active:t.active}))));return site.id})',origin);
 await go(base+'popup.html?sourceTab='+siteTab);
 const filled=await send({action:'fill',origin,id});assert.equal(filled.data?.ok,true,JSON.stringify(filled));
 await wd('POST','/window',{handle:siteWindow.handle});assert.equal(await script('return document.getElementById(\"username\").value'),'firefox-user');assert.equal(await script('return document.getElementById(\"password\").value'),password);
 await script('document.getElementById("password").focus()');
 const qButton=await wait(()=>script('return [...document.querySelectorAll("div")].map(n=>n.shadowRoot?.querySelector("#q")).find(Boolean)'),'inline content script');
 await wd('POST','/element/'+qButton['element-6066-11e4-a52e-4f735466cecf']+'/click',{});
 await wait(()=>script('return [...document.querySelectorAll("div")].some(n=>n.shadowRoot?.querySelector("#panel")?.textContent.includes("Firefox test"))'),'inline list response');
 await wd('POST','/window',{handle:popupHandle});await go(base+'popup.html');step('real website fill and document-bound inline messaging work in Firefox');
 const protectedPassword='FICTIONAL_FIREFOX_PROTECTED_vX9#';
 const protectedSave=await send({action:'put',origin,scope:'all',entry:{title:'Protected Firefox test',username:'protected-user',password:protectedPassword,protect:true}});assert.equal(protectedSave.data?.saved,true,JSON.stringify(protectedSave));
 const protectedEntry=(await send({action:'all-entries'})).data.find(e=>e.protected);assert.ok(protectedEntry);
 await wd('POST','/window',{handle:siteWindow.handle});await script('document.getElementById("password").value=""');
 await wd('POST','/window',{handle:popupHandle});await go(base+'popup.html?sourceTab='+siteTab);
 const asked=await send({action:'fill',origin,id:protectedEntry.id});assert.equal(asked.data?.opened,'unlock',JSON.stringify(asked));
 await wd('POST','/window',{handle:siteWindow.handle});await wait(()=>script('return document.getElementById("password").value===arguments[0]',protectedPassword),'protected fill');
 await wd('POST','/window',{handle:popupHandle});await go(base+'popup.html');step('protected fill asks in a separate passkey window and fills after simulated confirmation');

 // Close the editor and reopen it in a different tab: vault stays unlocked independently of the UI.
 const next=await wd('POST','/window/new',{type:'tab'});await wd('POST','/window',{handle:next.handle});await go(base+'popup.html');
 assert.equal((await send({action:'status'})).data.unlocked,true);step('encrypted save succeeds; another popup sees the same unlocked vault');
 assert.ok([...storage.objects.values()].length>0);
 const objects=[...storage.objects.values()].map(v=>v.body).join('\n');for(const secret of [password,protectedPassword,'firefox-user','FICTIONAL_FIREFOX_SECRET'])assert.ok(!objects.includes(secret));
 await send({action:'lock'});assert.equal((await send({action:'status'})).data.unlocked,false);step('lock clears the session; local cloud stand-in contains ciphertext only');
 await go(base+'unlock.html');
 await wd('POST','/window',{handle:popupHandle});await go(base+'popup.html');await wait(()=>script("return !document.getElementById('unlocked').hidden"),'reopen saved vault');
 assert.ok((await send({action:'all-entries'})).data.some(e=>e.id===id));step('reopening the saved profile restores the encrypted entry');
 console.log('PASS FIREFOX: setup, simulated passkey unlock, persistent background, worker/WASM, encrypted save, ordinary/protected website fill, inline messaging, lock and reopen. Real Firefox; fictional credentials and local storage only. Physical Touch ID/PRF is not covered.');
}catch(e){console.error(logs.slice(-3000));console.error('Storage requests:',JSON.stringify(storage.requests));throw e}finally{
 if(session)await wd('DELETE','').catch(()=>{});driver?.kill();await storage.close();await site.close();rmSync(work,{recursive:true,force:true});
}
