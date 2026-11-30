// Password health: which entries have a weak password, and which share a password with another entry.
// Everything is checked inside the vault on this computer. No password, and nothing derived from one, is sent anywhere;
// the lists get only the two flags. A known-breach lookup would need a network service and is deliberately not done.
const COMMON=new Set(['password','passwort','jelszo','123456','1234567','12345678','123456789','1234567890','qwerty','qwertz','qwertyuiop','asdfghjkl','zxcvbnm','1q2w3e4r','1qaz2wsx','abc123','letmein','welcome','admin','administrator','login','iloveyou','monkey','dragon','sunshine','princess','football','baseball','master','shadow','superman','batman','trustno1','starwars','secret','changeme','default','guest','root','test','summer','winter','spring','autumn','hello','freedom','whatever','computer','internet','michael','jordan','charlie','passw0rd','p@ssw0rd','p@ssword','pa55word']);
const LEET={'0':'o','1':'i','3':'e','4':'a','5':'s','7':'t','@':'a','$':'s','!':'i'};
// The word left when digits and marks around it are dropped and look-alike characters are read as letters ("P@ssw0rd2024!" -> "password").
const core=p=>{const trimmed=p.toLowerCase().replace(/^[^a-z@$]+/,'').replace(/[^a-z]+$/,'');return [trimmed,[...trimmed].map(c=>LEET[c]??c).join('')]};
const repeats=p=>{for(let n=1;n<=4&&n*2<=p.length;n++){const unit=p.slice(0,n);if(unit.repeat(Math.ceil(p.length/n)).slice(0,p.length)===p)return true}return false};
const run=p=>{if(p.length<3)return false;const step=p.charCodeAt(1)-p.charCodeAt(0);if(Math.abs(step)!==1)return false;for(let i=2;i<p.length;i++)if(p.charCodeAt(i)-p.charCodeAt(i-1)!==step)return false;return true};
// Rough size of the set of characters a password draws from; with its length this gives a ceiling for how hard it is to guess.
const pool=p=>(/[a-z]/.test(p)?26:0)+(/[A-Z]/.test(p)?26:0)+(/[0-9]/.test(p)?10:0)+(/[^a-zA-Z0-9\s]/.test(p)&&/[\x21-\x7e]/.test(p.replace(/[a-zA-Z0-9]/g,''))?33:0)+(/\s/.test(p)?1:0)+(/[^\x00-\x7f]/.test(p)?100:0);
export function weakPassword(p){
 if(typeof p!=='string'||!p)return false;
 if(p.length<10)return true;
 if(COMMON.has(p.toLowerCase())||core(p).some(w=>COMMON.has(w)))return true;
 if(new Set(p).size<5||repeats(p)||run(p))return true;
 return p.length*Math.log2(Math.max(2,pool(p)))<50;
}
// Map of entry id -> {weak?:true, reused?:true}; entries with nothing to report are not in it. Entries without a password are skipped.
export function passwordHealth(entries){
 const uses=new Map();for(const e of entries)if(e.password)uses.set(e.password,(uses.get(e.password)||0)+1);
 const out=new Map();for(const e of entries){if(!e.password)continue;const flags={...(weakPassword(e.password)?{weak:true}:{}),...(uses.get(e.password)>1?{reused:true}:{})};if(flags.weak||flags.reused)out.set(e.id,flags)}
 return out;
}
