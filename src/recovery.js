import {extensionApi} from './extension-api.js';
import {restoredMessage,backupMessage} from './recovery-messages.js';
import {showProfile,passkeyLeft} from './profile-label.js';
import {readPasswordCsv,passwordCsv} from './import-export.js';
import {toBase64} from './profile-crypto.js';
import {SetupProfile} from './setup-profile.js';
import {passkeySecret} from './passkey.js';
import {SetupPasskeyVault} from './setup-passkey.js';
import {ProfileStore,acquireProfileLease} from './profile-store.js';
import {createHostedKey} from './setup-vault.js';
import {BrowserParticipant} from './vault-runtime.js';
const $=id=>document.getElementById(id),profile=new SetupProfile();let busy=false,resetRevision=null;
function note(message){$('profile-message').textContent=message}
function clearReset(){resetRevision=null;$('reset-form').hidden=true;for(const id of ['reset-password','reset-confirm'])$(id).value='';$('reset-ack').checked=false;$('reset-message').textContent=''}
async function refresh(){const record=await profile.read(),target=record;$('reset-open').disabled=!target||busy;$('reset-secret-label').textContent='Recovery key (leave empty to confirm with your passkey instead)';$('reset-password').required=false;if(!target)clearReset();$('profile-title').textContent=record?'Your vault profile is saved':'Set up QVault on this device';$('profile-description').textContent=record?'Unlock QVault from the toolbar to use your saved accounts. Keep an encrypted backup before moving to another device.':'Restore a backup file to open your existing vault on this computer.';$('profile-state').textContent=record?'PROFILE SAVED':'NO PROFILE YET';$('backup').disabled=!record;$('restore-profile').disabled=!!record;$('restore-help').textContent=record?'A profile already exists. Restore cannot overwrite it.':'Choose your QVault backup file. Unlock it afterwards with the same passkey or recovery key as before. QVault then loads your latest saved entries from the cloud.';return record}
async function work(fn){if(busy)return;busy=true;for(const id of ['reset-open','reset-submit','reset-cancel','reset-password','reset-confirm','reset-ack'])$(id).disabled=true;$('backup').disabled=true;$('restore-profile').disabled=true;try{await fn()}catch(e){note(e instanceof SyntaxError?'This file is not a valid encrypted QVault backup.':e.message)}finally{busy=false;for(const id of ['reset-submit','reset-cancel','reset-password','reset-confirm','reset-ack'])$(id).disabled=false;try{await refresh()}catch(e){note(e.message)}}}
$('backup').onclick=()=>work(async()=>{const text=await profile.backup(),url=URL.createObjectURL(new Blob([text],{type:'application/json'}));try{const a=document.createElement('a');a.href=url;a.download='qvault-encrypted-profile-'+JSON.parse(text).profileId+'.json';a.click();note(backupMessage(JSON.parse(text)))}finally{setTimeout(()=>URL.revokeObjectURL(url),1000)}});
$('restore-profile').onchange=()=>{const file=$('restore-profile').files?.[0];if(!file)return;work(async()=>{await profile.restore(file);note(restoredMessage(await profile.read()));$('restore-profile').value=''})};
refresh().catch(e=>note(e.message));
showProfile(new ProfileStore(),$('profile-current'));

$('reset-open').onclick=()=>work(async()=>{const record=await profile.resetTarget();if(!record)throw Error('No local profile to reset');clearReset();resetRevision=record.revision;$('reset-form').hidden=false;});
$('reset-cancel').onclick=()=>{if(!busy)clearReset()};
$('reset-form').onsubmit=e=>{e.preventDefault();if(busy)return;const request={revision:resetRevision,recoveryKey:$('reset-password').value,confirmation:$('reset-confirm').value,acknowledged:$('reset-ack').checked};$('reset-password').value='';work(async()=>{let secret=null;try{const target=await profile.resetTarget();if(target&&!request.recoveryKey){$('reset-message').textContent='Confirm with your passkey…';secret=await passkeySecret({slots:target.slots});request.secret={prf:secret.prf}}let which=null;try{which=await new ProfileStore().currentProfile()}catch{}await profile.reset(request);clearReset();$('reset-details').open=false;note('Local profile removed. Open QVault to see the setup screen. QKMS keys and cloud backups were not deleted. '+passkeyLeft(which))}catch(e){$('reset-message').textContent=e.message;throw e}finally{secret?.prf?.fill(0)}})};

// A computer was lost: move the vault to new keys. The typed access details are used for this run only.
const REPLACE_STEPS={'passkey-confirm':'Confirm with your passkey…',checking:'Checking the new access key…',reading:'Reading the vault with the new access key…',rewriting:'Saving the vault under new keys…',saving:'Saving the new profile on this computer…'};let replaceKey='';
$('replace-copy').onclick=async()=>{try{await navigator.clipboard.writeText(replaceKey);$('replace-next').textContent='Copied. Paste it somewhere safe, then clear your clipboard.'}catch{$('replace-next').textContent='Could not copy. Select the key and copy it yourself.'}};
$('replace-form').onsubmit=e=>{e.preventDefault();if(busy)return;if(!$('replace-ack').checked){$('replace-message').textContent='Tick the box to confirm first.';return}
 const credentials={accessKey:$('replace-access').value.trim(),secretKey:$('replace-secret').value.trim()},qkms={accessKey:$('replace-qkms-access').value.trim(),secretKey:$('replace-qkms-secret').value.trim()};$('replace-access').value='';$('replace-secret').value='';$('replace-qkms-access').value='';$('replace-qkms-secret').value='';$('replace-submit').disabled=true;
 work(async()=>{try{const vault=new SetupPasskeyVault({store:new ProfileStore(),lease:acquireProfileLease});
   const result=await vault.replaceKeys({credentials,qkmsCredentials:qkms.accessKey||qkms.secretKey?qkms:null,onProgress:step=>{if(REPLACE_STEPS[step])$('replace-message').textContent=REPLACE_STEPS[step]}});
   replaceKey=result.recoveryKey;$('replace-key').textContent=replaceKey;$('replace-form').hidden=true;$('replace-result').hidden=false;$('replace-ack').checked=false;
   $('replace-next').textContent='Keys replaced; '+result.entries+(result.entries===1?' entry was':' entries were')+' carried over. Now delete the old access key (ending in '+result.oldAccessKeyEnd+')'+(result.oldQkmsAccessKeyEnd?' and the old QKMS access key (ending in '+result.oldQkmsAccessKeyEnd+')':'')+' at your storage provider, download a new backup above, and restore your other computers from it.';
   note('This vault now uses new keys. Old backup files and the old recovery key no longer open it.')}
  catch(e){$('replace-message').textContent=/already unlocked/i.test(e?.message||'')?'Lock QVault first, then try again.':e.message;throw e}
  finally{credentials.accessKey='';credentials.secretKey='';qkms.accessKey='';qkms.secretKey='';$('replace-submit').disabled=false}})};
globalThis.addEventListener?.('pagehide',()=>{replaceKey='';$('replace-key').textContent=''});
// Change the second lock: a new QKMS key (BLS or RSA) is created here and the vault is saved again under it. The same move as
// replacing keys, so it also gives a new recovery key. An optional separate access key for QKMS is used for this run and then kept in the encrypted profile.
const LOCK_STEPS={'passkey-confirm':'Confirm with your passkey…',checking:'Checking cloud storage…',reading:'Reading the vault…','vault-starting':'Creating the QKMS key: starting the local participant…','vault-preparing':'Creating the QKMS key: preparing key material on this device. Keep this page open.','vault-creating':'Creating the QKMS key: asking the service…','vault-waiting':'Creating the QKMS key: waiting for it to become ready…','vault-verifying':'Checking that the new key works…','vault-reopening':'Checking that the key still works after a restart…',rewriting:'Saving the vault under the new key…',saving:'Saving the new profile on this computer…'};let lockKey='';
const hostedVault=()=>new SetupPasskeyVault({store:new ProfileStore(),lease:acquireProfileLease,hostedKey:options=>createHostedKey({...options,makePeer:onEvent=>{const peer=new BrowserParticipant();peer.onEvent=onEvent;return peer}})});
$('lock-copy').onclick=async()=>{try{await navigator.clipboard.writeText(lockKey);$('lock-next').textContent='Copied. Paste it somewhere safe, then clear your clipboard.'}catch{$('lock-next').textContent='Could not copy. Select the key and copy it yourself.'}};
$('lock-form').onsubmit=e=>{e.preventDefault();if(busy)return;if(!$('lock-ack').checked){$('lock-message').textContent='Tick the box to confirm first.';return}
 const type=$('lock-type').value==='rsa'?'rsa':'bls',qkms={accessKey:$('lock-qkms-access').value.trim(),secretKey:$('lock-qkms-secret').value.trim()};$('lock-qkms-access').value='';$('lock-qkms-secret').value='';$('lock-submit').disabled=true;$('lock-log').replaceChildren();
 const line=text=>{const item=document.createElement('li');item.textContent=text;$('lock-log').append(item)};let last='';
 work(async()=>{try{const result=await hostedVault().replaceKeys({secondLock:type,qkmsCredentials:qkms.accessKey||qkms.secretKey?qkms:null,onLog:line,onProgress:(step,seconds)=>{const text=LOCK_STEPS[step];if(!text)return;$('lock-message').textContent=text+(seconds?' ('+seconds+'s)':'');if(step!==last){last=step;line(text)}}});
   lockKey=result.recoveryKey;$('lock-key').textContent=lockKey;$('lock-form').hidden=true;$('lock-result').hidden=false;$('lock-ack').checked=false;
   $('lock-next').textContent='The vault now uses a new '+(type==='rsa'?'RSA-2048':'BLS12-381')+' key in QKMS; '+result.entries+(result.entries===1?' entry was':' entries were')+' carried over. Download a new backup above and restore your other computers from it with the new recovery key.'+(result.oldKeyId?' When they are restored, the old QKMS key ('+result.oldKeyId+') can be deleted in QConsole.':'');
   $('lock-message').textContent=''}
  catch(e){$('lock-message').textContent=/already unlocked/i.test(e?.message||'')?'Lock QVault first, then try again.':e.message;throw e}
  finally{qkms.accessKey='';qkms.secretKey='';$('lock-submit').disabled=false}})};
globalThis.addEventListener?.('pagehide',()=>{lockKey='';$('lock-key').textContent=''});

// Moving passwords in and out as CSV. The vault itself does the work; this page reads the file, asks, and shows the result.
async function ask(message){const answer=await extensionApi().runtime.sendMessage(message);if(!answer)throw Error('QVault is unavailable. Reload this page.');if(answer.error)throw Error(answer.error);return answer.data}
const NEED_UNLOCK='Unlock QVault first (toolbar icon), then try again.';
$('import-file').onchange=async()=>{const file=$('import-file').files?.[0];if(!file)return;const say=t=>{$('import-status').textContent=t};
 try{if(file.size>5*1024*1024)throw Error('This file is too large to be a password export.');
  if((await ask({action:'status'})).unlocked!==true)throw Error(NEED_UNLOCK);
  say('Reading the file…');const read=readPasswordCsv(await file.text());
  if(!read.entries.length)throw Error('No row of this file can be imported: '+read.rejected.length+' without an https website or without a password.');
  say('Importing '+read.entries.length+' entries…');const result=await ask({action:'import',entries:read.entries});const left=read.rejected.length+result.rejected;
  say(result.added+' imported'+(result.skipped?', '+result.skipped+' already in the vault and left as they are':'')+(left?', '+left+' not taken ('+[...new Set(read.rejected.map(r=>r.reason))].join(', ')+(read.rejected.length?': '+read.rejected.slice(0,5).map(r=>r.title).join(', ')+(read.rejected.length>5?', …':''):'')+')':'')+'. Now delete the CSV file and empty the trash.')}
 catch(e){say(/Vault locked/.test(e?.message||'')?NEED_UNLOCK:e?.message||'The import failed.')}finally{$('import-file').value=''}};
$('export-csv').onclick=async()=>{const say=t=>{$('export-status').textContent=t};$('export-csv').disabled=true;let secret=null;
 try{if((await ask({action:'status'})).unlocked!==true)throw Error(NEED_UNLOCK);
  const record=await profile.read();if(!record)throw Error('There is no vault on this profile.');
  say('Confirm with your passkey…');secret=await passkeySecret({slots:record.slots});
  const out=await ask({action:'export',prf:toBase64(secret.prf)}),url=URL.createObjectURL(new Blob([passwordCsv(out.entries)],{type:'text/csv'}));
  try{const a=document.createElement('a');a.href=url;a.download='qvault-passwords.csv';a.click()}finally{setTimeout(()=>URL.revokeObjectURL(url),1000)}
  say(out.entries.length+' entries saved as qvault-passwords.csv. The file is not encrypted: import it into the other password manager, then delete it and empty the trash.')}
 catch(e){say(/Vault locked/.test(e?.message||'')?NEED_UNLOCK:e?.message||'The export failed.')}finally{secret?.prf?.fill(0);$('export-csv').disabled=false}};
