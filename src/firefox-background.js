import {vaultNotifications} from './vault-notifications.js';
import {createBroker} from '../browser-broker.js';
import {VaultRuntime} from './vault-runtime.js';
import {clipboardCleaner} from './clipboard-clear.js';

// Firefox MV2 keeps this background page alive independently of popup windows. The vault,
// its worker and the clipboard timer live here; no unwrapped secrets go into persistent storage.
export function startFirefoxBackground(browser,{Runtime=VaultRuntime,document=globalThis.document,window=globalThis.window}={}){
 const cleaner=clipboardCleaner({document}),api={runtime:browser.runtime,tabs:browser.tabs,windows:browser.windows,
  permissions:browser.permissions,scripting:browser.scripting,action:browser.browserAction};
 let broker;
 const changes=typeof window?.BroadcastChannel==='function'?new window.BroadcastChannel('qvault-popup-refresh'):null;
 const vault=new Runtime({notifications:vaultNotifications,onChange:()=>changes?.postMessage('refresh'),onState:unlocked=>broker?.showLock(unlocked),onCopied:()=>cleaner.schedule()});
 broker=createBroker(api,command=>vault.command(command));
 // Route through the same sender checks as Chromium. Never expose a direct runtime-command channel.
 browser.runtime.onMessage.addListener((message,sender)=>Promise.resolve().then(()=>broker.handle(message,sender)).then(data=>({data}),e=>({error:e instanceof SyntaxError?'Invalid vault data':e.message})));
 const refresh=()=>{broker.enableInline().catch(()=>{});vault.status().then(s=>broker.showLock(s.unlocked,s.saved)).catch(()=>{})};
 browser.runtime.onInstalled.addListener(refresh);
 browser.runtime.onStartup?.addListener(refresh);
 browser.permissions.onAdded?.addListener(()=>broker.enableInline().catch(()=>{}));
 browser.permissions.onRemoved?.addListener(()=>broker.enableInline().catch(()=>{}));
 browser.commands.onCommand.addListener(command=>{if(command==='fill-login')broker.shortcut(command).catch(()=>{})});
 browser.idle?.onStateChanged?.addListener(state=>{if(state==='locked')vault.lock()});
 window.addEventListener('pagehide',()=>{vault.lock();cleaner.cancel();changes?.close()});
 refresh();
 return {vault,broker,cleaner};
}
if(globalThis.browser?.runtime?.getBrowserInfo||globalThis.location?.protocol==='safari-web-extension:')startFirefoxBackground(globalThis.browser);
