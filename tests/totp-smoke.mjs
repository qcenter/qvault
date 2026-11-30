import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {parseTotp,normalizeTotp,totpCode,totpUri} from '../src/totp.js';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
// ---- RFC 6238 appendix B: the published test values, eight digits, for all three hash functions
const b32=text=>{const A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits='',out='';for(const c of Buffer.from(text))bits+=c.toString(2).padStart(8,'0');for(let i=0;i<bits.length;i+=5)out+=A[parseInt(bits.slice(i,i+5).padEnd(5,'0'),2)];return out};
const S1=b32('12345678901234567890'),S256=b32('12345678901234567890123456789012'),S512=b32('1234567890123456789012345678901234567890123456789012345678901234');
const uri=(secret,algorithm)=>'otpauth://totp/Fixture?secret='+secret+'&algorithm='+algorithm+'&digits=8&period=30';
for(const [t,a,b,c] of [[59,'94287082','46119246','90693936'],[1111111109,'07081804','68084774','25091201'],[1234567890,'89005924','91819424','93441116'],[20000000000,'65353130','77737706','47863826']]){
 assert.equal((await totpCode(uri(S1,'SHA1'),t*1000)).code,a,'SHA1 '+t);assert.equal((await totpCode(uri(S256,'SHA256'),t*1000)).code,b,'SHA256 '+t);assert.equal((await totpCode(uri(S512,'SHA512'),t*1000)).code,c,'SHA512 '+t)}
// ---- the usual case: a bare setup key, six digits, thirty seconds; spaces, dashes, lower case and padding are accepted
{const r=await totpCode(S1,59000);assert.deepEqual(r,{code:'287082',period:30,remaining:1});assert.equal((await totpCode(S1,60000)).remaining,30);
 const spaced=S1.toLowerCase().replace(/(.{4})/g,'$1 ').trim();assert.equal(normalizeTotp(spaced),S1);assert.equal(normalizeTotp(S1.slice(0,16)+'-'+S1.slice(16)+'===='),S1);
 assert.equal(normalizeTotp('otpauth://totp/Example:alice?secret='+S1.toLowerCase()+'&issuer=Example'),S1,'default settings are kept as the bare key');
 assert.equal(normalizeTotp(uri(S1,'SHA256')),'otpauth://totp/?secret='+S1+'&algorithm=SHA256&digits=8&period=30','other settings are kept, the account name is not');
 assert.deepEqual(parseTotp(normalizeTotp(uri(S1,'SHA256'))),{secret:S1,algorithm:'SHA256',digits:8,period:30});assert.equal(normalizeTotp(normalizeTotp(uri(S1,'SHA512'))),normalizeTotp(uri(S1,'SHA512')))}
// ---- what is not a time-based setup key is refused, and the message never repeats the key
for(const bad of ['', 'short','not base32 1890!!','otpauth://hotp/x?secret='+S1+'&counter=1','otpauth://totp/x','otpauth://totp/x?secret='+S1+'&digits=5','otpauth://totp/x?secret='+S1+'&period=0','otpauth://totp/x?secret='+S1+'&algorithm=MD5','https://example.test/?secret='+S1,'A'.repeat(600),5,null])
 assert.throws(()=>normalizeTotp(bad),e=>/setup key/i.test(e.message)&&!e.message.includes(S1),String(bad).slice(0,30));
await assert.rejects(()=>totpCode('nonsense!',0),/setup key/i);
// ---- export: an otpauth link another app can read back, with the entry's name
{const link=totpUri(S1,'Example','alice@example.test');assert.match(link,/^otpauth:\/\/totp\/Example%3Aalice%40example\.test\?secret=/);assert.equal(normalizeTotp(link),S1);assert.equal(normalizeTotp(totpUri(normalizeTotp(uri(S1,'SHA256')),'x','')),normalizeTotp(uri(S1,'SHA256')))}
{const src=read('src/totp.js');assert.ok(!/console\./.test(src),'the key is never logged');assert.ok(/crypto\.subtle/.test(src))}
console.log('PASS LOCAL: one-time codes match the RFC 6238 test values for SHA-1, SHA-256 and SHA-512; setup keys and otpauth links are read and normalized; counter-based links, unknown settings and malformed keys are refused without repeating the key; export links read back.');
