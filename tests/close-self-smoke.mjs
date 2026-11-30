import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {closeSelf} from '../src/close-self.js';
// QVault's own pages close themselves through the extension API: a window that holds only this page is removed whole,
// so no browser is left to fill an emptied window with its new-tab page (in some Chromium browsers that page fails to load).
function api({tabs=1,current={id:7,windowId:3},failGet=false}={}){const calls=[],a={runtime:{},tabs:{getCurrent:cb=>cb(current),remove:(id,cb)=>{calls.push(['tabs.remove',id]);cb?.()}},windows:{get:(id,options,cb)=>{assert.deepEqual(options,{populate:true});if(failGet){a.runtime.lastError={message:'x'};cb(undefined);a.runtime.lastError=undefined;return}cb({id,tabs:Array.from({length:tabs},(_,i)=>({id:i}))})},remove:(id,cb)=>{calls.push(['windows.remove',id]);cb?.()}}};return {a,calls}}
{const {a,calls}=api();let fell=0;closeSelf(a,()=>fell++);assert.deepEqual(calls,[['windows.remove',3]]);assert.equal(fell,0)}
{const {a,calls}=api({tabs:4});let fell=0;closeSelf(a,()=>fell++);assert.deepEqual(calls,[['tabs.remove',7]]);assert.equal(fell,0)}
{const calls=[];closeSelf({tabs:{getCurrent:cb=>cb({id:9}),remove:id=>calls.push(id)}},()=>calls.push('fallback'));assert.deepEqual(calls,[9],'without the windows API just the tab is closed')}
for(const broken of [api({current:null}).a,api({failGet:true}).a,{},null,{tabs:{getCurrent(){throw Error('x')}}}]){let fell=0;closeSelf(broken,()=>fell++);assert.equal(fell,1,'falls back to closing the page itself')}
for(const f of ['src/unlock.js','src/setup.js'])assert.ok(!/(globalThis|window)\.close\?*\.?\(/.test(readFileSync(new URL('../'+f,import.meta.url),'utf8')),f+' closes through closeSelf');
console.log('PASS LOCAL: QVault pages close their own window through the extension API when it holds only that page, close just the tab otherwise, and fall back to closing the page when the API is not there.');
