import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {weakPassword,passwordHealth} from '../src/password-health.js';
import {generatePassword} from '../src/password-generator.js';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// ---- weak: short, well known, few different characters, a simple run or repetition, or too little variety for its length
for(const p of ['abc','Tr0ub4d&r','password','Password1','P@ssw0rd!','qwertyuiop','letmein2024','123456789012','aaaaaaaaaaaaaa','abababababababab','abcdefghijklmnop','zyxwvutsrqponm','abcdefghij','iloveyou123','Summer2025!','welcome12345'])assert.equal(weakPassword(p),true,p);
// ---- not weak: long enough and varied; a long passphrase in lower case counts as fine; every generated password passes
for(const p of ['correct horse battery staple','vX9#mQ2$kL7@pR4w','tigris-ablak-korte-97','nR7kQ2mX9pL4wZ','Zx8!kd03Lq_wPm1'])assert.equal(weakPassword(p),false,p);
for(const options of [undefined,{length:12},{length:14,symbols:false},{length:16,upper:false,symbols:false}])for(let i=0;i<50;i++){const p=generatePassword(options);assert.equal(weakPassword(p),false,'generated: '+p.length)}
// an entry without a password is not judged; other types are not passwords
assert.equal(weakPassword(''),false);assert.equal(weakPassword(undefined),false);assert.equal(weakPassword(42),false);
// ---- per entry: weak and reused. Reused means the same password in more than one entry, whatever the website or the name.
{const strong='vX9#mQ2$kL7@pR4w',e=(id,password,url='https://'+id+'.test')=>({id,title:id,url,username:'u',password});
 const h=passwordHealth([e('a',strong),e('b',strong),e('c','password'),e('d','nR7kQ2mX9pL4wZ'),e('e',''),e('f',''),e('g','password')]);
 assert.deepEqual(h.get('a'),{reused:true});assert.deepEqual(h.get('b'),{reused:true});assert.deepEqual(h.get('c'),{weak:true,reused:true});assert.deepEqual(h.get('g'),{weak:true,reused:true});
 assert.equal(h.get('d'),undefined,'a healthy entry has no flags');assert.equal(h.get('e'),undefined,'two entries without a password are not a reuse');assert.equal(h.size,4);
 assert.equal(passwordHealth([]).size,0);assert.ok(![...h.values()].some(v=>JSON.stringify(v).includes('vX9')),'the flags carry no password')}
{const src=read('src/password-health.js');assert.ok(!/console\.|fetch\(|XMLHttpRequest/.test(src),'checked on this computer only: nothing is logged or sent anywhere')}
console.log('PASS LOCAL: weak passwords (short, well known, repetitive, sequential or with too little variety) and passwords used by more than one entry are flagged; long passphrases and every generated password pass; the check runs locally and its flags carry no password.');
