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
// A page that is not HTTPS: nothing to fill, the window is not bound to it, nothing is read.
active={id:2,url:'chrome://extensions/',active:true,windowId:3};reset();assert.deepEqual(await broker.shortcut('fill-login'),{opened:'none'});assert.equal(windows.length,0);assert.ok(!calls.some(c=>c.action==='list'));
assert.deepEqual(await broker.shortcut('something-else'),{opened:'none'});
console.log('PASS LOCAL: the manifest offers a shortcut for opening QVault and one for filling; the fill shortcut fills the only saved login of the open HTTPS website, opens the small window when there are several, none or no form, opens the unlock window when locked and the Setup page when there is no vault, and does nothing on other pages.');
