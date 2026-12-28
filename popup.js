const extensionApi=()=>globalThis.browser||globalThis.chrome;
if(typeof location!=='undefined'&&new URLSearchParams(location.search).has('sourceTab'))document.documentElement?.classList?.add('floating');
const $=id=>document.getElementById(id);const originOf=u=>{try{return new URL(u).origin}catch{return ''}},hostOf=o=>{try{return new URL(o).hostname}catch{return 'No website'}},here=u=>{const o=originOf(u);return !!o&&o===origin};let origin='',rows=[],busy=false,uiEpoch=0,editingBase=null,editingHidden=false,revealTarget=null,confirmOn=true,lastRevision=null,allEntries=true;
// One-time code of the entry being edited: the vault makes the code, this window shows it and counts its seconds down.
let totpTimer=null,totpTarget=null,totpNow='',totpRemove=false;
function stopTotp(){clearInterval(totpTimer);totpTimer=null;totpTarget=null;totpNow='';$('totp-code').textContent='';$('totp-left').textContent=''}
function showTotp(has,target){stopTotp();totpRemove=false;$('totp-row').hidden=!has;$('totp-label').hidden=has;if(!has)return;totpTarget=target;let left=0,loading=false;
 const tick=async()=>{if(totpTarget!==target||loading)return;if(left>0)left--;else{loading=true;try{const r=await send('totp-code',target);if(totpTarget!==target)return;totpNow=r.code;left=r.remaining;$('totp-code').textContent=r.code.length===6?r.code.slice(0,3)+' '+r.code.slice(3):r.code}catch(e){if(totpTarget!==target)return;totpNow='';left=3;$('totp-code').textContent='';$('totp-left').textContent=e.message;return}finally{loading=false}}$('totp-left').textContent=left+' s'};
 tick();totpTimer=setInterval(tick,1000)}
// A copy is reported to the vault page, which clears the clipboard 30 seconds later even when this window is closed by then.
async function copyText(text,done){try{await navigator.clipboard.writeText(text)}catch{status('Copying did not work here. Type the code instead.','error');return}let clearAfter=0;try{clearAfter=(await send('copied')).clearAfter}catch{}status(done+(clearAfter?' It is cleared from the clipboard in '+clearAfter+' seconds.':''))}
async function send(action,args={}){const current=uiEpoch;if(typeof extensionApi()?.runtime?.sendMessage!=='function')throw Error('QVault was updated. Close this window and reopen it from QVault.');let r;try{r=await extensionApi().runtime.sendMessage({action,...args})}catch(e){if(/context invalidated|receiving end does not exist/i.test(e.message||''))throw Error('QVault was updated. Close this window and reopen it from QVault.');throw e};if(current!==uiEpoch)throw Error('Popup request cancelled');if(!r)throw Error('QVault is unavailable');if(r.error)throw Error(r.error);return r.data}
function status(t,kind=''){$('status').textContent=t;$('status').className=kind;$('status').hidden=!t||t==='Vault locked'}
function showEntryForm(){document.documentElement?.classList?.add('editing');$('entry-form').hidden=false;document.body?.scrollTo?.({top:Math.max(0,($('entry-form').offsetTop||0)-12),behavior:'auto'});$('username').focus?.({preventScroll:true})}
function clear(){document.documentElement?.classList?.remove('editing');editingBase=null;editingHidden=false;revealTarget=null;$('reveal').hidden=true;$('password').placeholder='';for(const id of ['entry-id','title','username','password','website','note','totp'])$(id).value='';showTotp(false);$('protect').checked=false;$('health-note').hidden=true;$('health-note').textContent='';$('entry-form').hidden=true}
// quiet: background checks run without greying out the buttons, so the window does not flash every few seconds.
// A click that lands while a quiet background check is running waits for it instead of being dropped.
let running=null,runningQuiet=false;
async function work(fn,quiet=false){if(busy){if(quiet||!runningQuiet)return;try{await running}catch{}if(busy)return}let done;running=new Promise(r=>done=r);runningQuiet=quiet;try{await workNow(fn,quiet)}finally{done()}}
async function workNow(fn,quiet){const current=uiEpoch;busy=true;if(!quiet)for(const b of document.querySelectorAll('button'))b.disabled=b.id!=='lock';try{await fn()}catch(e){if(current===uiEpoch)status(e.message,'error')}finally{if(current===uiEpoch){busy=false;if(!quiet)for(const b of document.querySelectorAll('button'))b.disabled=false}}}
function render(){
 const q=$('search').value.trim().toLowerCase();const flagged=rows.filter(e=>e.weak||e.reused).length;if(!flagged)healthOnly=false;$('health').hidden=!flagged;$('health').textContent=healthOnly?'Show all':flagged+' to review';$('health').title=healthOnly?'Show every entry again':'Show the entries with a weak password or one that another entry also uses';$('health').setAttribute?.('aria-pressed',String(healthOnly));
 const visible=rows.filter(e=>(!healthOnly||e.weak||e.reused)&&[e.title,e.username,e.url||''].some(s=>s.toLowerCase().includes(q)));$('entries').replaceChildren();$('entry-count').textContent=visible.length+' '+(visible.length===1?'entry':'entries');
 const matching=visible.filter(e=>!allEntries||here(e.url));const others=visible.filter(e=>allEntries&&!here(e.url));
 function group(items,heading){if(!items.length)return;const label=document.createElement('h2');label.className='list-heading';label.textContent=heading;$('entries').append(label);
 for(const e of items){const entryOrigin=allEntries?originOf(e.url):origin;const scope=allEntries?'all':'site';const canFill=!!entryOrigin&&entryOrigin===origin;const row=document.createElement('article');row.className='record';row.setAttribute?.('data-suggested',String(canFill));const tone=[...entryOrigin].reduce((n,c)=>(n*31+c.charCodeAt(0))>>>0,0)%5;row.setAttribute?.('data-tone',String(tone));
 const avatar=document.createElement('span');avatar.className='record-avatar';avatar.textContent=(e.title||hostOf(entryOrigin)).replace(/^https?:\/\//,'').charAt(0).toUpperCase();avatar.setAttribute?.('aria-hidden','true');
 const main=document.createElement('button');main.className='record-main';const title=document.createElement('strong'),user=document.createElement('small');title.textContent=e.title||hostOf(entryOrigin);user.textContent=e.username||hostOf(entryOrigin);main.append(title,user);if(e.weak||e.reused){const flag=document.createElement('small');flag.className='record-flag';flag.textContent=e.weak&&e.reused?'Weak, reused password':e.weak?'Weak password':'Reused password';main.append(flag)}if(e.protected){const lock=document.createElement('small');lock.className='record-lock';lock.textContent='Passkey every time';main.append(lock)}main.title=canFill?'Fill on this website':'Edit saved entry';
 const fill=()=>work(async()=>{const r=await send('fill',{origin,id:e.id});if(r.opened==='unlock'){window.close();return}status(r.mode==='username'?'Email / username filled. Continue signing in yourself.':'Filled. Submit the login yourself.');window.close()});
 const edit=()=>work(async()=>{const entry=await send('get',{origin:entryOrigin,scope,id:e.id});editingBase={...entry};editingHidden=entry.passwordHidden===true;revealTarget={id:entry.id,origin:entryOrigin};$('reveal').hidden=!editingHidden;$('password').placeholder=editingHidden?'Leave empty to keep the saved one':'';$('website').value=entry.url;$('entry-id').value=entry.id;$('title').value=entry.title;$('username').value=entry.username;$('password').value=entry.password;$('protect').checked=entry.protected===true;$('note').value=entry.note||'';$('health-note').textContent=[e.weak?'This password is weak: short, well known or easy to guess.':'',e.reused?'Another entry uses the same password.':''].filter(Boolean).join(' ')+(e.weak||e.reused?' Generate a new one here, then change it on the website.':'');$('health-note').hidden=!(e.weak||e.reused);$('totp').value='';showTotp(entry.hasTotp===true,{origin:entryOrigin,scope,id:entry.id});$('website-label').hidden=!allEntries;showEntryForm()});main.onclick=canFill?fill:edit;
 const menu=document.createElement('details');menu.className='record-menu';const summary=document.createElement('summary');summary.textContent='⋯';summary.setAttribute?.('aria-label','Actions for '+title.textContent);summary.title='Entry actions';menu.append(summary);const actions=document.createElement('div');actions.className='record-actions';
 if(canFill){const button=document.createElement('button');button.textContent='Fill';button.onclick=fill;actions.append(button)}
 if(e.totp){const code=document.createElement('button');code.textContent='Copy code';code.onclick=()=>work(async()=>{const r=await send('totp-code',{origin:entryOrigin,scope,id:e.id});menu.open=false;await copyText(r.code,'One-time code copied. It is valid for '+r.remaining+' more seconds.')});actions.append(code)}
 const editButton=document.createElement('button');editButton.textContent='Edit';editButton.onclick=()=>{menu.open=false;edit()};actions.append(editButton);
 const del=document.createElement('button');del.textContent='Delete';let armed=false;del.onclick=()=>{if(!armed){armed=true;del.textContent='Confirm delete';return}work(async()=>{await send('delete',{origin:entryOrigin,scope,id:e.id,expectedVersion:e.version});clear();await refresh();status('Entry deleted.');})};actions.append(del);menu.append(actions);row.append(avatar,main,menu);$('entries').append(row);
 }}
 group(matching,q?'Matching this website':'Suggested for this website');group(others,q?'Other results':matching.length?'Other saved entries':'Saved entries');
 if(!visible.length){const empty=document.createElement('p');empty.className='empty-list';empty.textContent=q?'No matching entries. Try another search.':'Nothing saved yet. Press + to add your first login.';$('entries').append(empty)}
}
async function refresh(passive=false){const next=allEntries?await send('all-entries',{passive}):origin?await send('list',{origin,passive}):[];const same=passive&&JSON.stringify(next)===JSON.stringify(rows);rows=next;if(!same)render();syncStatus(await send('status'),passive)}
function syncStatus(s,background=false){lastRevision=s.revision;$('sync-now').hidden=!s.unlocked;if(background&&(s.syncState==='checking'||s.syncing))return;$('sync-now').hidden=!s.unlocked;$('sync-status').textContent=s.pending?'Saved on this computer. Upload to the cloud is pending.':s.syncState==='synced'?'Synced'+(s.lastSync?' · '+new Date(s.lastSync).toLocaleTimeString():''):s.syncState==='checking'?'Syncing…':s.syncState==='locked'?'':s.mode==='single-device'?'Backed up to the cloud'+(s.lastSync?' · checked '+new Date(s.lastSync).toLocaleTimeString():''):s.syncState||''}
let healthOnly=false,clipboardOn=true,genLoaded=false,profileShown='',profiles=[],profileId='';
// The row under the header shows and switches the profile; it appears once there is more than one. Profiles are added, renamed and removed on the Setup page.
function showProfiles(s){if(!Array.isArray(s.profiles)||!s.profile)return;profiles=s.profiles;profileId=s.profile.id;const key=JSON.stringify([s.profiles,s.profile.id]);if(key===profileShown)return;profileShown=key;
 $('profile-select').replaceChildren(...s.profiles.map(p=>{const o=document.createElement('option');o.value=p.id;o.textContent=p.name+(p.saved?'':' (no vault yet)');o.selected=p.id===s.profile.id;return o}));$('profile-select').value=s.profile.id;
 $('profile-select').title=s.profile.name;$('profile-row').hidden=s.profiles.length<2;}
async function changeProfile(action,extra,done){uiEpoch++;busy=false;clear();rows=[];$('entries').replaceChildren();try{await send(action,extra);await work(initialize);if(done)status(done)}catch(e){profileShown='';try{await work(initialize)}catch{}status(e.message,'error')}}
$('profile-select').onchange=()=>{const id=$('profile-select').value;if(id&&id!==profileId)return changeProfile('select-profile',{id})};
function applyState(s){showProfiles(s);if(!genLoaded&&s.generator){genLoaded=true;genApply(s.generator)}confirmOn=s.confirmReveal!==false;$('confirm-reveal').textContent='Passkey before showing a password: '+(confirmOn?'on':'off');clipboardOn=s.clipboardClear!==false;$('clipboard-clear').textContent='Clear the clipboard 30 s after copying: '+(clipboardOn?'on':'off');$('lock-minutes').value=String(s.lockMinutes||5);document.documentElement?.classList?.toggle('is-unlocked',!!s.unlocked);document.documentElement?.classList?.toggle('needs-setup',!s.saved);$('onboarding').hidden=!!s.saved;$('origin').hidden=!s.saved||!origin;$('sync-now').hidden=!s.unlocked;$('passkey-form').hidden=s.unlocked||!s.saved;$('unlocked').hidden=!s.unlocked;$('lock').disabled=false;$('lock').hidden=!s.saved;$('new').hidden=!s.unlocked;}
async function initialize(){
 try{origin=(await send('page')).origin;$('origin').textContent=origin}catch(e){$('origin').textContent=e.message}
 const s=await send('status');applyState(s);
 if(s.busy){status('A vault operation is running. Reopen QVault when it finishes.');return}
 if(!s.saved){status('');return}if(!s.unlocked){status('Vault locked');return}await refresh();status('');
 // Phishing warning for the open website: its address resembles a saved site but is not that site.
 if(origin){let similar=null;try{similar=(await send('lookalike',{origin}))?.similar}catch{}if(typeof similar==='string'&&similar)status('Check the address: this is not '+similar+', which you have a saved login for, but it looks similar.','error')}
}
$('passkey-unlock').onclick=()=>work(async()=>{await send('open-unlock');window.close()});
$('lock').onclick=async()=>{uiEpoch++;busy=false;clear();rows=[];$('entries').replaceChildren();try{await send('lock');await work(initialize)}catch(e){status(e.message,'error')}};
$('search').oninput=render;
$('health').onclick=()=>{healthOnly=!healthOnly;render()};
$('view').onchange=()=>work(async()=>{allEntries=$('view').value==='all';clear();$('website-label').hidden=!allEntries;$('search-label').textContent=allEntries?'Search all entries':'Search this website';await refresh();status('');});
$('new').onclick=()=>{if(!origin&&!allEntries){status('Choose All entries or open an HTTPS website first','error');return}clear();$('website-label').hidden=!allEntries;$('entry-id').value=crypto.randomUUID();$('website').value=origin;$('title').value=origin?new URL(origin).hostname:'';showEntryForm()};
$('cancel').onclick=clear;
$('totp-copy').onclick=()=>totpNow?copyText(totpNow,'One-time code copied.'):undefined;
$('totp-remove').onclick=()=>{stopTotp();totpRemove=true;$('totp-row').hidden=true;$('totp-label').hidden=false};
// Password generator: the controls decide what Generate makes; "Use as default" keeps them for next time and for the Q button on pages.
const KINDS=['lower','upper','digits','symbols'],SIZES={lower:26,upper:26,digits:10,symbols:8};
function genOptions(){return {length:Number($('gen-length').value),...Object.fromEntries(KINDS.map(k=>[k,$('gen-'+k).checked===true]))}}
function genShow(){const o=genOptions(),size=KINDS.reduce((n,k)=>n+(o[k]?SIZES[k]:0),0);$('gen-length-value').textContent=String(o.length);$('generate').disabled=size===0;$('gen-default').disabled=size===0;if(!size){$('gen-strength').textContent='Choose at least one kind of character.';return}const bits=Math.floor(o.length*Math.log2(size));$('gen-strength').textContent=(bits>=100?'Very strong':bits>=70?'Strong':bits>=50?'Fair':'Weak')+' · about '+bits+' bits'}
function genApply(o){if(!o)return;$('gen-length').value=String(o.length);for(const k of KINDS)$('gen-'+k).checked=o[k]!==false;genShow()}
for(const id of ['gen-length',...KINDS.map(k=>'gen-'+k)]){$(id).oninput=genShow;$(id).onchange=genShow}
$('gen-options').ontoggle=()=>{if($('gen-options').open)$('entry-form').querySelector?.('.form-buttons')?.scrollIntoView?.({block:'nearest'})};
$('gen-default').onclick=()=>{const options=genOptions();return work(async()=>{await send('set-generator',{options:options});status('Saved as the default for new passwords.')})};
$('generate').onclick=()=>{const options=genOptions();return work(async()=>{$('password').value=(await send('generate',{options:options})).password})};
$('entry-form').onsubmit=e=>{e.preventDefault();work(async()=>{status('Saving…');const targetOrigin=allEntries?new URL($('website').value).origin:origin;const result=await send('put',{origin:targetOrigin,scope:allEntries?'all':'site',id:$('entry-id').value||undefined,base:editingBase,create:!editingBase,hiddenPassword:editingHidden,entry:{title:$('title').value,username:$('username').value,password:$('password').value,protect:$('protect').checked===true,note:$('note').value,...($('totp').value.trim()?{totp:$('totp').value}:totpRemove?{totp:null}:{})}});clear();await refresh();status(result.mode==='single-device'?'Saved and encrypted in your cloud storage. Keep your backup file for recovery.':result.conflicts?'Saved. A different edit from another computer was kept as a separate copy.':'Saved and encrypted in your cloud storage.');})};
$('sync-now').onclick=()=>work(async()=>{await send('sync');await refresh();status('Up to date.');});
$('setup-start').onclick=()=>work(async()=>{await send('open-manager');window.close()});
$('restore-start').onclick=()=>work(async()=>{await send('open-manager',{section:'restore'});window.close()});
// Website access is optional and asked from the browser directly. The request has to start in the click itself.
const ALL_SITES={origins:['https://*/*']};let inlineOn=false;
async function siteAccess(){try{inlineOn=await extensionApi().permissions?.contains?.(ALL_SITES)===true}catch{inlineOn=false}$('inline').textContent='Q button on all websites: '+(inlineOn?'on':'off')}
$('inline').onclick=()=>{if(!extensionApi().permissions?.request)return;const change=inlineOn?extensionApi().permissions.remove(ALL_SITES):extensionApi().permissions.request(ALL_SITES);work(async()=>{await change;await send('sync-inline');await siteAccess()})};
siteAccess();
// The choice is read at once: a background check finishing in between would put the old value back into the list.
$('lock-minutes').onchange=()=>{const minutes=Number($('lock-minutes').value);return work(async()=>{applyState(await send('set-lock-minutes',{minutes}))})};
// Seeing a saved password asks for the passkey again in the unlock window. Turning that off locks the vault once.
$('reveal').onclick=()=>work(async()=>{await send('open-unlock',{reveal:revealTarget});window.close()});
$('confirm-reveal').onclick=()=>work(async()=>{const off=confirmOn;await send('set-confirm-reveal',{value:!confirmOn});await initialize();if(off)status('The passkey check is off. Unlock again to continue.')});
$('clipboard-clear').onclick=()=>{const value=!clipboardOn;return work(async()=>{applyState(await send('set-clipboard-clear',{value}))})};
$('settings').onclick=()=>work(async()=>{await send('open-manager');window.close()});
window.addEventListener('pagehide',()=>{uiEpoch++;clear();rows=[]});
work(initialize);

if(typeof window.BroadcastChannel==='function'){
 const changes=new window.BroadcastChannel('qvault-popup-refresh');
 changes.onmessage=()=>work(()=>refresh(true),true);
 window.addEventListener('pagehide',()=>changes.close());
}
const lockPoll=setInterval(()=>{if(!busy)work(async()=>{const s=await send('status');applyState(s);if(s.unlocked){const changed=s.revision!==lastRevision;syncStatus(s,true);if(changed)await refresh(true);}if(!s.unlocked){document.documentElement?.classList?.remove('is-unlocked');$('sync-now').hidden=true;$('sync-status').textContent='';clear();rows=[];$('entries').replaceChildren();$('unlocked').hidden=true;$('new').hidden=true;$('passkey-form').hidden=!s.saved;status(s.saved?'Vault locked':'')}},true)},10000);window.addEventListener('pagehide',()=>clearInterval(lockPoll));
