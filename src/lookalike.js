// Phishing warning: does the open website's address resemble a site you have a saved login for, without being that site?
// Compared inside the vault on this computer against your own saved addresses only. No list is downloaded and nothing is sent.
// It names what it found; it cannot prove a page is fake, and a page it does not name is not thereby proven real.
const SECOND=new Set(['co','com','org','net','gov','ac','edu','or','ne','go','gob','nom']);
// The registered name with its ending ("paypal.com", "example.co.uk"). There is no full list of endings here: the common
// two-part endings (co.uk, com.au, …) are recognised by their shape.
export function siteName(host){const labels=String(host||'').toLowerCase().replace(/\.$/,'').split('.').filter(Boolean);if(labels.length<=2)return labels.join('.');const n=labels.length,two=labels[n-1].length===2&&SECOND.has(labels[n-2]);return labels.slice(two?-3:-2).join('.')}
// Punycode (RFC 3492) for one label, so an internationalised address is compared by the characters it shows.
function decodeLabel(label){if(!label.startsWith('xn--'))return label;const input=label.slice(4),out=[],at=input.lastIndexOf('-');for(let i=0;i<Math.max(at,0);i++)out.push(input.charCodeAt(i));
 let n=128,i=0,bias=72;const adapt=(delta,points,first)=>{delta=first?Math.floor(delta/700):delta>>1;delta+=Math.floor(delta/points);let k=0;while(delta>455){delta=Math.floor(delta/35);k+=36}return k+Math.floor(36*delta/(delta+38))};
 for(let p=at>0?at+1:0;p<input.length;){const old=i;for(let w=1,k=36;;k+=36){if(p>=input.length)return label;const c=input.charCodeAt(p++),digit=c-48<10?c-22:c-97<26?c-97:36;if(digit>=36)return label;i+=digit*w;const t=k<=bias?1:k>=bias+26?26:k-bias;if(digit<t)break;w*=36-t}
  bias=adapt(i-old,out.length+1,old===0);n+=Math.floor(i/(out.length+1));i%=out.length+1;out.splice(i++,0,n)}
 try{return String.fromCodePoint(...out)}catch{return label}}
// Characters that pass for one another at a glance are read as the same one: accents dropped, look-alike letters from other
// alphabets and digits mapped to the Latin letter they imitate, "rn" read as "m" and "vv" as "w".
const SAME={'0':'o','1':'l','i':'l','|':'l','3':'e','5':'s','а':'a','е':'e','о':'o','р':'p','с':'c','х':'x','у':'y','і':'l','ј':'j','ѕ':'s','һ':'h','ԁ':'d','ɡ':'g','ı':'l','α':'a','ο':'o','ρ':'p','ν':'v','τ':'t'};
const look=text=>[...text.normalize('NFKD').replace(/[̀-ͯ]/g,'')].map(c=>SAME[c]??c).join('').replace(/rn/g,'m').replace(/vv/g,'w');
// One typing slip apart: one character added, dropped or changed, or two neighbours swapped.
function oneOff(a,b){if(a===b)return false;if(Math.abs(a.length-b.length)>1)return false;let i=0;while(i<a.length&&i<b.length&&a[i]===b[i])i++;
 if(a.length===b.length)return a.slice(i+1)===b.slice(i+1)||(a[i]===b[i+1]&&a[i+1]===b[i]&&a.slice(i+2)===b.slice(i+2));
 const [long,short]=a.length>b.length?[a,b]:[b,a];return long.slice(i+1)===short.slice(i)}
const parts=origin=>{try{const u=new URL(origin);if(u.protocol!=='https:')return null;const host=u.hostname.toLowerCase(),name=siteName(host),shown=name.split('.').map(decodeLabel),label=shown[0];return {host,name,label,seen:look(label),ending:shown.slice(1).join('.')}}catch{return null}};
// Returns the saved site this address resembles ("paypal.com"), or null. origin: the open page; savedUrls: the addresses of the saved entries.
export function lookalikeOf(origin,savedUrls){
 const page=parts(origin);if(!page||!Array.isArray(savedUrls))return null;
 const saved=new Map();for(const url of savedUrls){const s=typeof url==='string'?parts(url):null;if(s&&!saved.has(s.name))saved.set(s.name,s)}
 if(saved.has(page.name))return null;// a site you saved yourself, or a subdomain of one
 const labels=page.host.split('.');
 for(const s of saved.values()){
  // the real address used as the beginning of another one: paypal.com.secure-login.net
  if(s.name.includes('.')&&('.'+page.host+'.').includes('.'+s.name+'.'))return s.name;
  if(s.label.length<4)continue;// short names match too much by chance
  // reads the same at a glance, or is one slip away (also under another ending: paypal.co)
  if(page.seen===s.seen&&(page.label!==s.label||page.ending!==s.ending))return s.name;
  if(s.seen.length>=5&&oneOff(page.seen,s.seen))return s.name;
  // the real name as a word of another name: paypal-login.com, secure-paypal.net
  if(labels.some(l=>l.includes('-')&&look(decodeLabel(l)).split('-').includes(s.seen)))return s.name;
 }
 return null;
}
