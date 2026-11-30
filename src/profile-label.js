// Which profile a page is working on, shown only when this browser has more than one.
export async function showProfile(store,element){try{const list=await store.listProfiles();const current=list.profiles.find(p=>p.id===list.active);element.textContent='Profile: '+current.name;element.hidden=list.profiles.length<2}catch{if(element)element.hidden=true}}
// The name a new passkey gets in the person's password manager. The first profile keeps the plain name.
export const passkeyLabelOf=profile=>profile?.id==='default'||!profile?'QVault vault':'QVault vault · '+profile.name;
export async function passkeyLabel(store){try{return passkeyLabelOf(await store.currentProfile())}catch{return 'QVault vault'}}
// A page cannot delete a passkey from the person's password manager, so after a reset or a removal it says where the passkey is.
export const passkeyLeft=profile=>'A passkey made for it (“'+passkeyLabelOf(profile)+'”, or an earlier name of the profile) stays in your password manager; delete it there if you no longer need it.';
