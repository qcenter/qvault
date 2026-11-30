import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createBroker} from '../browser-broker.js';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// ---- the manifest offers two shortcuts; both can be changed or removed on chrome://extensions/shortcuts
{const c=JSON.parse(read('manifest.json')).commands;assert.deepEqual(Object.keys(c).sort(),['_execute_action','fill-login']);
 assert.deepEqual(c._execute_action.suggested_key,{default:'Ctrl+Shift+Y',mac:'Command+Shift+Y'});assert.deepEqual(c['fill-login'].suggested_key,{default:'Ctrl+Shift+L',mac:'Command+Shift+L'});assert.ok(c['fill-login'].description.length>10&&c._execute_action.description.length>3);
 const bg=read('background.js');assert.match(bg,/chrome\.commands\?\.onCommand\?\.addListener\(/);assert.match(bg,/'fill-login'/);assert.match(bg,/broker\.shortcut\(/)}
// ---- what the fill shortcut does, against a stand-in browser and vault
const state={saved:true,unlocked:true},pages=[],windows=[],scripts=[],calls=[];let active={id:1,url:'https://example.test/login',active:true,windowId:3},entries=[],formMode='password',fillOk=true;
const api={runtime:{id:'fixture',getURL:p=>'chrome-extension://fixture/'+p},tabs:{query:async()=>[active],get:async()=>active,create:async o=>{pages.push(o)}},permissions:{contains:async()=>false},
 scripting:{executeScript:async o=>{scripts.push(o);return [{frameId:0,result:fillOk?{ok:true,mode:formMode}:{ok:false,error:'No login form found'}}]},getRegisteredContentScripts:async()=>[]},
 windows:{create:async o=>{windows.push(o);return {}},get:async()=>({left:0,top:0,width:1200,height:800}),getLastFocused:async()=>({left:0,top:0,width:1200,height:800})},action:{}};
const vault=async m=>{calls.push(m);if(m.action==='status')return {...state};if(m.action==='list')return entries.map(({password,...e})=>e);if(m.action==='get')return entries.find(e=>e.id===m.id);throw Error('unexpected '+m.action)};
const broker=createBroker(api,vault),reset=()=>{windows.length=0;scripts.length=0;calls.length=0};
const one={id:'e1',title:'Example',username:'alice',password:'FICTIONAL_SHORTCUT'};
// One saved login for this website: it is filled straight away, with the website taken from the tab, and no window opens.
entries=[one];reset();assert.deepEqual(await broker.shortcut('fill-login'),{filled:'password'});assert.equal(windows.length,0);assert.equal(scripts.length,2);assert.deepEqual(scripts.at(-1).args.slice(0,3),['https://example.test','alice','FICTIONAL_SHORTCUT']);assert.ok(calls.some(c=>c.action==='list'&&c.origin==='https://example.test'));
// A first page that asks only for the name gets only the name.
formMode='username';reset();assert.deepEqual(await broker.shortcut('fill-login'),{filled:'username'});assert.ok(!calls.some(c=>c.action==='get'),'the password is not even read');assert.equal(scripts.at(-1).args[2],null);formMode='password';
// Several saved logins, or none: the small QVault window opens for this tab so the person chooses (or adds one).
for(const list of [[one,{...one,id:'e2',username:'bob'}],[]]){entries=list;reset();assert.deepEqual(await broker.shortcut('fill-login'),{opened:'window'});assert.equal(scripts.length,0,'nothing is filled by guessing');assert.equal(windows.length,1);assert.equal(windows[0].url,'chrome-extension://fixture/popup.html?sourceTab=1')}
// One login but no form to fill: the window opens instead of failing silently.
entries=[one];fillOk=false;reset();assert.deepEqual(await broker.shortcut('fill-login'),{opened:'window'});assert.equal(windows.length,1);fillOk=true;
// Locked: the unlock window opens and nothing is listed or filled. Not set up: the Setup page.
state.unlocked=false;reset();assert.deepEqual(await broker.shortcut('fill-login'),{opened:'unlock'});assert.equal(windows[0].url,'chrome-extension://fixture/unlock.html');assert.ok(!calls.some(c=>c.action==='list'||c.action==='get'));assert.equal(scripts.length,0);
state.saved=false;reset();assert.deepEqual(await broker.shortcut('fill-login'),{opened:'setup'});assert.equal(windows.length,0);assert.deepEqual(pages,[{url:'chrome-extension://fixture/setup.html'}]);state.saved=true;state.unlocked=true;
// A protected entry: nothing is filled without the passkey. The unlock window opens, told which entry, website and tab; filling happens from there.
entries=[{...one,password:'',needsPasskey:true}];reset();assert.deepEqual(await broker.shortcut('fill-login'),{opened:'unlock'});assert.equal(scripts.length,1,'only the look at the form, no fill');assert.equal(windows.length,1);
{const u=new URL(windows[0].url);assert.equal(u.pathname,'/unlock.html');assert.deepEqual(Object.fromEntries(u.searchParams),{fill:'e1',origin:'https://example.test',tab:'1'})}
{const popup={id:'fixture',url:'chrome-extension://fixture/popup.html'},content={id:'fixture',url:active.url,tab:{id:1},frameId:0,documentId:'d'},unlock={id:'fixture',url:'chrome-extension://fixture/unlock.html?fill=e1',tab:{id:9}};
 reset();assert.deepEqual(await broker.handle({action:'fill',origin:'https://example.test',id:'e1'},popup),{opened:'unlock'});reset();assert.deepEqual(await broker.handle({action:'inline-fill',id:'e1'},content),{opened:'unlock'});assert.equal(windows.length,1);
 // from the unlock window, with the passkey secret: the vault is asked with it and the page gets the password
 const real=vault;entries=[one];reset();const r=await broker.handle({action:'fill-protected',id:'e1',origin:'https://example.test',tab:1,prf:'UFJG',extra:'dropped'},unlock);assert.equal(r.ok,true);assert.deepEqual(calls.find(c=>c.action==='get'),{action:'get',origin:'https://example.test',id:'e1',prf:'UFJG'});assert.equal(scripts.at(-1).args[2],'FICTIONAL_SHORTCUT');
 await assert.rejects(()=>broker.handle({action:'fill-protected',id:'e1',origin:'https://other.test',tab:1,prf:'UFJG'},unlock),/website changed/);await assert.rejects(()=>broker.handle({action:'fill-protected',id:'e1',origin:'https://example.test',tab:1},unlock),/Confirm with your passkey/);await assert.rejects(()=>broker.handle({action:'fill-protected',id:'e 1',origin:'https://example.test',tab:1,prf:'x'},unlock),/Invalid entry/);await assert.rejects(()=>broker.handle({action:'fill-protected',id:'e1',origin:'https://example.test',tab:'1',prf:'x'},unlock),/Invalid entry/);
 await assert.rejects(()=>broker.handle({action:'fill-protected',id:'e1',origin:'https://example.test',tab:1,prf:'UFJG'},popup),/Unsupported|not allowed/,'only the unlock window may fill a protected entry');await assert.rejects(()=>broker.handle({action:'fill-protected',id:'e1',origin:'https://example.test',tab:1,prf:'UFJG'},content),/not allowed/);
 // still sealed after the passkey (a wrong one is refused by the vault before): reported, nothing filled
 entries=[{...one,password:'',needsPasskey:true}];reset();await assert.rejects(()=>broker.handle({action:'fill-protected',id:'e1',origin:'https://example.test',tab:1,prf:'UFJG'},unlock),/could not be opened/);assert.equal(scripts.length,1);entries=[one]}
// A window place the browser refuses (off-screen) is not a failure: the window opens without a place.
{const real=api.windows.create;let tries=0;api.windows.create=async o=>{tries++;if(o.left!==undefined)throw Error('Invalid value for bounds.');windows.push(o);return {}};state.unlocked=false;reset();assert.deepEqual(await broker.shortcut('fill-login'),{opened:'unlock'});assert.equal(tries,2);assert.equal(windows.length,1);assert.equal(windows[0].left,undefined);assert.equal(windows[0].url,'chrome-extension://fixture/unlock.html');state.unlocked=true;api.windows.create=real}
// A page that is not HTTPS: nothing to fill, the window is not bound to it, nothing is read.
active={id:2,url:'chrome://extensions/',active:true,windowId:3};reset();assert.deepEqual(await broker.shortcut('fill-login'),{opened:'none'});assert.equal(windows.length,0);assert.ok(!calls.some(c=>c.action==='list'));
assert.deepEqual(await broker.shortcut('something-else'),{opened:'none'});
console.log('PASS LOCAL: the manifest offers a shortcut for opening QVault and one for filling; the fill shortcut fills the only saved login of the open HTTPS website, opens the small window when there are several, none or no form, opens the unlock window when locked and the Setup page when there is no vault, and does nothing on other pages.');
