import path from 'node:path';
import {buildDesktopPackage} from './desktop-package.mjs';
import {firefoxManifest} from './firefox.mjs';

// Desktop Safari can host the vault and its worker in a persistent MV2 page.
function safariManifest(chromium){
 const manifest=firefoxManifest(chromium);
 delete manifest.browser_specific_settings;
 manifest.permissions=chromium.permissions.filter(p=>p!=='offscreen'&&p!=='idle').concat(chromium.host_permissions);
 manifest.commands={...manifest.commands,_execute_browser_action:manifest.commands._execute_action};
 delete manifest.commands._execute_action;
 return manifest;
}
buildDesktopPackage(path.resolve(process.argv[2]||'artifacts/safari'),safariManifest,'Safari');
