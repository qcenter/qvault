// Produce a separate installable folder from the shared, prebuilt sources. No SDK rebuild needed.
import {readFileSync,writeFileSync,mkdirSync,cpSync,readdirSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
export function firefoxManifest(chromium){
 const {key,minimum_chrome_version,host_permissions,optional_host_permissions,action,background,content_security_policy,...shared}=chromium;
 return {...shared,manifest_version:2,background:{page:'firefox-background.html',persistent:true},browser_action:action,
  permissions:[...chromium.permissions.filter(p=>p!=='offscreen'),...host_permissions,'https://qvault.invalid/*'],optional_permissions:optional_host_permissions,
  content_security_policy:content_security_policy.extension_pages,
  browser_specific_settings:{gecko:{id:'qvault@qcenter',strict_min_version:'153.0',data_collection_permissions:{required:['none']}}}};
}
export function buildDesktopPackage(output,makeManifest,label){
 const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');mkdirSync(output,{recursive:true});
 for(const name of readdirSync(root))if(/\.(html|css|js)$/.test(name)&&name!=='background.js')cpSync(path.join(root,name),path.join(output,name));
 for(const name of ['dist','vendor','assets'])cpSync(path.join(root,name),path.join(output,name),{recursive:true});
 for(const name of ['LICENSE','THIRD-PARTY.md'])cpSync(path.join(root,name),path.join(output,name));
 const manifest=makeManifest(JSON.parse(readFileSync(path.join(root,'manifest.json'),'utf8')));
 writeFileSync(path.join(output,'manifest.json'),JSON.stringify(manifest,null,2)+'\n');
 console.log(label+' '+manifest.version+': '+output);return output;
}
export function buildFirefox(output=path.resolve('artifacts/firefox')){return buildDesktopPackage(output,firefoxManifest,'Firefox')}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))buildFirefox(process.argv[2]?path.resolve(process.argv[2]):undefined);
