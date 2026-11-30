// One-time codes for two-step sign-in (TOTP, RFC 6238). The setup key is kept with its entry inside the encrypted vault
// and codes are made there; nothing here stores, logs or repeats the key.
const ALPHABET='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',HASHES={SHA1:'SHA-1',SHA256:'SHA-256',SHA512:'SHA-512'},INVALID='This is not a valid one-time code setup key.';
function secretOf(text){const s=String(text).replace(/[\s-]/g,'').replace(/=+$/,'').toUpperCase();if(s.length<8||s.length>256||[...s].some(c=>!ALPHABET.includes(c)))throw Error(INVALID);return s}
function bytesOf(secret){const out=new Uint8Array(Math.floor(secret.length*5/8));let bits=0,value=0,i=0;for(const c of secret){value=(value<<5)|ALPHABET.indexOf(c);bits+=5;if(bits>=8){bits-=8;out[i++]=(value>>>bits)&255}}return out}
// Accepts a bare setup key (base32, spaces and dashes allowed) or an otpauth://totp/ link. Counter-based (hotp) links are refused.
export function parseTotp(text){
 if(typeof text!=='string'||!text.trim()||text.length>512)throw Error(INVALID);text=text.trim();
 if(!/^otpauth:/i.test(text)){if(/^[a-z][a-z0-9+.-]*:\/\//i.test(text))throw Error(INVALID);return {secret:secretOf(text),algorithm:'SHA1',digits:6,period:30}}
 let u;try{u=new URL(text)}catch{throw Error(INVALID)}if(u.protocol!=='otpauth:'||u.hostname.toLowerCase()!=='totp')throw Error(INVALID);
 const q=u.searchParams,algorithm=(q.get('algorithm')||'SHA1').toUpperCase().replace('-',''),digits=Number(q.get('digits')||6),period=Number(q.get('period')||30);
 if(!q.get('secret')||!HASHES[algorithm]||![6,7,8].includes(digits)||!Number.isInteger(period)||period<5||period>300)throw Error(INVALID);
 return {secret:secretOf(q.get('secret')),algorithm,digits,period};
}
const plain=p=>p.algorithm==='SHA1'&&p.digits===6&&p.period===30;
const query=p=>'secret='+p.secret+(plain(p)?'':'&algorithm='+p.algorithm+'&digits='+p.digits+'&period='+p.period);
// What is saved with an entry: the bare key for the usual settings, otherwise a link that keeps the settings but no account name.
export function normalizeTotp(text){const p=parseTotp(text);return plain(p)?p.secret:'otpauth://totp/?'+query(p)}
// For export: a link other authenticator apps and password managers read.
export function totpUri(saved,title='',username=''){const p=parseTotp(saved),label=[title,username].filter(Boolean).join(':');return 'otpauth://totp/'+encodeURIComponent(label)+'?'+query(p)}
// The code for this moment and how long it stays valid.
export async function totpCode(saved,now=Date.now()){
 const p=parseTotp(saved),seconds=Math.floor(now/1000),counter=Math.floor(seconds/p.period),message=new Uint8Array(8);new DataView(message.buffer).setBigUint64(0,BigInt(counter));
 const raw=bytesOf(p.secret);let mac;try{const key=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:HASHES[p.algorithm]},false,['sign']);mac=new Uint8Array(await crypto.subtle.sign('HMAC',key,message))}finally{raw.fill(0)}
 const o=mac[mac.length-1]&15,number=((mac[o]&127)<<24|mac[o+1]<<16|mac[o+2]<<8|mac[o+3])>>>0;
 return {code:String(number%10**p.digits).padStart(p.digits,'0'),period:p.period,remaining:p.period-seconds%p.period};
}
