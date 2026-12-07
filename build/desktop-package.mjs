// Produce a separate installable folder from the shared, prebuilt sources. No SDK rebuild needed.
import {readFileSync,writeFileSync,mkdirSync,cpSync,readdirSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
export function buildDesktopPackage(output,makeManifest,label){
 const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');mkdirSync(output,{recursive:true});
 const manifest=makeManifest(JSON.parse(readFileSync(path.join(root,'manifest.json'),'utf8')));
 for(const name of readdirSync(root))if(/\.(html|css|js)$/.test(name)&&(name!=='background.js'||manifest.background.service_worker===name))cpSync(path.join(root,name),path.join(output,name));
 for(const name of ['dist','vendor','assets'])cpSync(path.join(root,name),path.join(output,name),{recursive:true});
 for(const name of ['LICENSE','THIRD-PARTY.md'])cpSync(path.join(root,name),path.join(output,name));
 writeFileSync(path.join(output,'manifest.json'),JSON.stringify(manifest,null,2)+'\n');
 console.log(label+' '+manifest.version+': '+output);return output;
}
