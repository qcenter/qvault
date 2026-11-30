import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generatePassword,generatorOptions,passwordBits,GENERATOR_DEFAULT} from '../src/password-generator.js';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
const classes={lower:/[a-z]/,upper:/[A-Z]/,digits:/[0-9]/,symbols:/[!@#$%*\-_]/};
// The default is what it always was: 24 characters from all four kinds.
assert.deepEqual(GENERATOR_DEFAULT,{length:24,lower:true,upper:true,digits:true,symbols:true});
{const seen=new Set();for(let i=0;i<200;i++){const p=generatePassword();seen.add(p);assert.equal(p.length,24);assert.match(p,/^[A-Za-z0-9!@#$%*\-_]+$/);for(const c of Object.values(classes))assert.match(p,c,'every chosen kind appears')}assert.equal(seen.size,200)}
assert.equal(generatePassword(32).length,32,'a bare length still works');
// Only the chosen kinds, each of them present, at any allowed length.
for(const [options,allowed] of [[{length:8,lower:true,upper:false,digits:true,symbols:false},/^[a-z0-9]+$/],[{length:64,lower:false,upper:true,digits:false,symbols:true},/^[A-Z!@#$%*\-_]+$/],[{length:12,lower:false,upper:false,digits:true,symbols:false},/^[0-9]+$/],[{length:20,lower:true,upper:true,digits:true,symbols:true},/^[A-Za-z0-9!@#$%*\-_]+$/]])
 for(let i=0;i<60;i++){const p=generatePassword(options);assert.equal(p.length,options.length);assert.match(p,allowed);for(const [k,c] of Object.entries(classes))if(options[k])assert.match(p,c)}
// Every character of the chosen kinds can come up.
{const all=new Set();for(let i=0;i<400;i++)for(const c of generatePassword({length:64,lower:true,upper:true,digits:true,symbols:true}))all.add(c);assert.equal(all.size,26+26+10+8)}
// Nonsense is refused; missing fields take the default.
for(const bad of [{length:7},{length:65},{length:20.5},{length:'20'},{lower:false,upper:false,digits:false,symbols:false},{lower:'yes'},null,'x',[]])assert.throws(()=>generatorOptions(bad),/Invalid password options/);
assert.deepEqual(generatorOptions({length:16,symbols:false}),{length:16,lower:true,upper:true,digits:true,symbols:false});assert.deepEqual(generatorOptions(undefined),GENERATOR_DEFAULT);
assert.ok(passwordBits(GENERATOR_DEFAULT)>140);assert.ok(passwordBits({length:8,lower:false,upper:false,digits:true,symbols:false})<27);
// Wiring: the popup has the controls, sends the options and can save them; the page's Q button uses the saved ones.
const html=read('popup.html');for(const id of ['gen-options','gen-length','gen-length-value','gen-lower','gen-upper','gen-digits','gen-symbols','gen-strength','gen-default'])assert.ok(html.includes('id="'+id+'"'),id);
const popup=read('popup.js');assert.ok(popup.includes("send('generate',{options:"));assert.ok(popup.includes("send('set-generator',{options:"));
const broker=read('browser-broker.js');assert.ok(broker.includes("m.action==='set-generator'"));assert.ok(broker.includes("if(m.action==='inline-generate')return vault({action:'generate'});"),'the Q button sends no options of its own');
console.log('PASS LOCAL: generated passwords have the chosen length (8 to 64) and only the chosen kinds of characters with each kind present, cover every character, refuse invalid options, and the popup controls, the saved default and the Q button are wired.');
