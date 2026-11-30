// Which profile a page is working on, shown only when this browser has more than one.
export async function showProfile(store,element){try{const list=await store.listProfiles();const current=list.profiles.find(p=>p.id===list.active);element.textContent='Profile: '+current.name;element.hidden=list.profiles.length<2}catch{if(element)element.hidden=true}}
// The name a new passkey gets in the person's password manager. The first profile keeps the plain name.
export async function passkeyLabel(store){try{const p=await store.currentProfile();return p.id==='default'?'QVault vault':'QVault vault · '+p.name}catch{return 'QVault vault'}}
