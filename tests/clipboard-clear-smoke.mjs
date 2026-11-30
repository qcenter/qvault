import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {clipboardCleaner,CLEAR_AFTER_MS} from '../src/clipboard-clear.js';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// A stand-in page: "copy" puts the selected text on the clipboard unless a copy listener sets something else, as a browser does.
let clipboard='SOMETHING COPIED',listeners=[],fields=[],allowed=true;
const document={createElement:()=>{const f={value:'',selected:false,select(){f.selected=true},remove(){fields.splice(fields.indexOf(f),1)}};return f},body:{append:f=>fields.push(f)},
 addEventListener:(n,f)=>{assert.equal(n,'copy');listeners.push(f)},removeEventListener:(n,f)=>{listeners=listeners.filter(x=>x!==f)},
 execCommand:c=>{assert.equal(c,'copy');if(!allowed)return false;let set=null,prevented=false;for(const f of [...listeners])f({clipboardData:{setData:(t,v)=>{assert.equal(t,'text/plain');set=v}},preventDefault(){prevented=true}});clipboard=prevented?set:fields.find(f=>f.selected)?.value??clipboard;return true}};
const timers=[];let id=0;const setTimer=(fn,ms)=>{const t={id:++id,fn,ms};timers.push(t);return t.id},clearTimer=i=>{const at=timers.findIndex(t=>t.id===i);if(at>=0)timers.splice(at,1)};
assert.equal(CLEAR_AFTER_MS,30000);
const cleaner=clipboardCleaner({document,setTimer,clearTimer});
// A copy starts the 30 seconds; another copy starts them again, so the newer password also gets its full time.
assert.deepEqual(cleaner.schedule(),{clearAfter:30});assert.equal(timers.length,1);assert.equal(timers[0].ms,30000);assert.equal(clipboard,'SOMETHING COPIED','nothing happens before the time is up');
cleaner.schedule();assert.equal(timers.length,1,'one pending clear, restarted');
timers.shift().fn();assert.equal(clipboard,'','the clipboard holds nothing afterwards');assert.equal(fields.length,0);assert.equal(listeners.length,0,'nothing is left behind on the page');assert.equal(cleaner.pending(),false);
// Cancel drops a pending clear; a browser that refuses the copy is reported, not thrown.
clipboard='LATER';cleaner.schedule();assert.equal(cleaner.pending(),true);cleaner.cancel();assert.equal(timers.length,0);assert.equal(clipboard,'LATER');
allowed=false;assert.equal(cleaner.clearNow(),false);assert.equal(clipboard,'LATER');assert.equal(fields.length,0);assert.equal(listeners.length,0);allowed=true;assert.equal(cleaner.clearNow(),true);assert.equal(clipboard,'');
// Wiring: the permission, the offscreen page's reason, and who may report a copy.
{const manifest=JSON.parse(read('manifest.json'));assert.ok(manifest.permissions.includes('clipboardWrite'));assert.ok(!manifest.permissions.includes('clipboardRead'),'QVault never reads the clipboard');
 assert.match(read('background.js'),/reasons:\['WORKERS','CLIPBOARD'\]/);const off=read('src/offscreen.js');assert.match(off,/clipboardCleaner\(/);assert.match(off,/onCopied/);
 const src=read('src/clipboard-clear.js');assert.ok(!/readText|execCommand\('paste'\)/.test(src),'clearing never reads what is on the clipboard');
 assert.match(read('src/unlock.js'),/action:'copied'/);assert.match(read('popup.js'),/send\('copied'\)/);assert.ok(read('popup.html').includes('id="clipboard-clear"'))}
console.log('PASS LOCAL: 30 seconds after a copy the clipboard is emptied without being read; a newer copy restarts the time, cancel drops it, a refused copy is reported; the manifest asks for clipboardWrite only and the offscreen page declares the clipboard reason.');
