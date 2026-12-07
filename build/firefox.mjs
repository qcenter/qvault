import {buildDesktopPackage} from './desktop-package.mjs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
export function firefoxManifest(chromium){
 const {key,minimum_chrome_version,host_permissions,optional_host_permissions,action,background,content_security_policy,...shared}=chromium;
 return {...shared,manifest_version:2,background:{page:'firefox-background.html',persistent:true},browser_action:action,
  permissions:[...chromium.permissions.filter(p=>p!=='offscreen'),...host_permissions,'https://qvault.invalid/*'],optional_permissions:optional_host_permissions,
  content_security_policy:content_security_policy.extension_pages,
  browser_specific_settings:{gecko:{id:'qvault@qcenter',strict_min_version:'153.0',data_collection_permissions:{required:['none']}}}};
}
export function buildFirefox(output=path.resolve('artifacts/firefox')){return buildDesktopPackage(output,firefoxManifest,'Firefox')}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))buildFirefox(process.argv[2]?path.resolve(process.argv[2]):undefined);
