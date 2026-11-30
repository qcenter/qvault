// Password generator. Random bytes from the browser, no bias (rejection sampling), and every chosen kind of character appears.
const KINDS={lower:'abcdefghijklmnopqrstuvwxyz',upper:'ABCDEFGHIJKLMNOPQRSTUVWXYZ',digits:'0123456789',symbols:'!@#$%*-_'},NAMES=Object.keys(KINDS);
export const GENERATOR_DEFAULT=Object.freeze({length:24,lower:true,upper:true,digits:true,symbols:true}),GENERATOR_MIN=8,GENERATOR_MAX=64;
// Checks options from a message or from storage; missing fields take the default.
export function generatorOptions(value){
 if(value===undefined)return {...GENERATOR_DEFAULT};
 if(!value||typeof value!=='object'||Array.isArray(value))throw Error('Invalid password options');
 const out={length:value.length??GENERATOR_DEFAULT.length};if(!Number.isInteger(out.length)||out.length<GENERATOR_MIN||out.length>GENERATOR_MAX)throw Error('Invalid password options');
 for(const name of NAMES){const v=value[name]??GENERATOR_DEFAULT[name];if(typeof v!=='boolean')throw Error('Invalid password options');out[name]=v}
 if(!NAMES.some(name=>out[name]))throw Error('Invalid password options');return out;
}
const alphabetOf=o=>NAMES.filter(name=>o[name]).map(name=>KINDS[name]).join('');
export const passwordBits=options=>{const o=generatorOptions(options);return Math.floor(o.length*Math.log2(alphabetOf(o).length))};
export function generatePassword(options){
 // A bare number is a length with every kind of character (the older call form; lengths up to 128).
 const o=typeof options==='number'?(()=>{if(!Number.isInteger(options)||options<16||options>128)throw Error('Invalid password length');return {...GENERATOR_DEFAULT,length:options}})():generatorOptions(options);
 const alphabet=alphabetOf(o),limit=256-256%alphabet.length,chosen=NAMES.filter(name=>o[name]);
 for(;;){let password='';while(password.length<o.length){const bytes=crypto.getRandomValues(new Uint8Array(64));for(const b of bytes)if(b<limit&&password.length<o.length)password+=alphabet[b%alphabet.length];bytes.fill(0)}
  if(chosen.every(name=>[...password].some(c=>KINDS[name].includes(c))))return password}
}
