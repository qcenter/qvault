// Closes the extension page this runs in. A window that holds only this page (the unlock window) is removed whole:
// closing just its last tab makes some Chromium browsers put their new-tab page into the emptied window instead,
// and in at least one of them that page does not load there. Without the extension API the page closes itself.
export function closeSelf(api=globalThis.chrome,fallback=()=>globalThis.close?.()){
 try{
  if(typeof api?.tabs?.getCurrent!=='function')return fallback();
  api.tabs.getCurrent(tab=>{try{
   if(!tab||!Number.isInteger(tab.id))return fallback();
   if(!Number.isInteger(tab.windowId)||typeof api.windows?.get!=='function')return api.tabs.remove(tab.id,()=>{void api.runtime?.lastError});
   api.windows.get(tab.windowId,{populate:true},win=>{try{
    if(api.runtime?.lastError||!win)return fallback();
    if((win.tabs||[]).length<=1)api.windows.remove(win.id,()=>{void api.runtime?.lastError});else api.tabs.remove(tab.id,()=>{void api.runtime?.lastError});
   }catch{fallback()}});
  }catch{fallback()}});
 }catch{fallback()}
}
