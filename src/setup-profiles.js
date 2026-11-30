import {passkeyLeft} from './profile-label.js';
// The Profiles card of the Setup page: every profile of this browser with its state, and adding, using, renaming and
// removing them. Each change takes the exclusive session, so it cannot happen while the vault is unlocked.
export function profilesPanel({store,lease,$,document:doc=globalThis.document,onChange=()=>{}}){
 const say=text=>{$('profiles-message').textContent=text};
 async function change(fn,done){let release;
  try{release=await lease()}catch{say('Lock QVault first, then try again.');return}
  try{const text=await fn();say(text||done);await refresh();try{onChange()}catch{}}catch(e){say(e?.message||'That did not work.');try{await refresh()}catch{}}finally{release()}}
 function line(profile,active,count){
  const row=doc.createElement('li'),name=doc.createElement('strong'),state=doc.createElement('span'),actions=doc.createElement('span');row.className='profile-item';actions.className='profile-item-actions';
  name.textContent=profile.name;state.textContent=(profile.id===active?'current · ':'')+(profile.saved?'has a vault':'no vault yet');
  const button=(label,run)=>{const b=doc.createElement('button');b.type='button';b.textContent=label;b.dataset.profile=profile.id;b.dataset.action=label.toLowerCase();b.onclick=run;actions.append(b)};
  if(profile.id!==active)button('Use',()=>change(()=>store.selectProfile(profile.id),'Now working with “'+profile.name+'”.'));
  button('Rename',()=>{const typed=$('profile-new-name').value.trim();if(!typed){say('Type the new name in the field below, then press Rename.');return}return change(async()=>{await store.renameProfile(profile.id,typed);$('profile-new-name').value=''},'Renamed to “'+typed+'”.')});
  if(!profile.saved&&count>1)button('Remove',()=>change(()=>store.removeProfile(profile.id),'“'+profile.name+'” was removed. '+passkeyLeft(profile)));
  row.append(name,state,actions);return row}
 async function refresh(){const list=await store.listProfiles();$('profiles-list').replaceChildren(...list.profiles.map(p=>line(p,list.active,list.profiles.length)))}
 $('profile-form').onsubmit=event=>{event.preventDefault();const typed=$('profile-new-name').value;return change(async()=>{const made=await store.addProfile(typed);$('profile-new-name').value='';return '“'+made.name+'” was added and is now the current profile. Set up its vault below, or restore one.'})};
 return {refresh};
}
