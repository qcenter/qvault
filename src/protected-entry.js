import {x25519} from '@noble/curves/ed25519';
import {profileKeyBytes,toBase64,fromBase64} from './profile-crypto.js';
// Protected entries: a password that needs the passkey every time it is used.
// An unlocked vault normally holds every password in memory. A protected entry's password is sealed once more, to a public
// key, and stays sealed in memory, in the profile and in the cloud copy. The matching private key is never stored: it is
// derived from the raw profile key, which only a passkey or the recovery key can produce (the open vault holds that key
// only as a non-extractable handle that cannot derive anything). So sealing needs nothing (saving a new password works as
// usual), and opening needs the passkey again, for that one use, after which the private key is wiped.
// Every computer and every passkey of the same vault profile arrives at the same key pair.
const enc=new TextEncoder(),INFO='qvault-protected-entry-v1',VERSION=1,MAX=4096,NO_OPEN='This protected password could not be opened.';
async function hkdf(secret,salt,info,length=32){const material=await crypto.subtle.importKey('raw',secret,'HKDF',false,['deriveBits']);return new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt,info:enc.encode(info)},material,length*8))}
// secret: {prf} from a passkey or {recoveryKey}. Returns {publicKey, privateKey}; wipe privateKey after use.
export async function protectedKeys(record,secret){const raw=await profileKeyBytes(record,secret);try{const privateKey=await hkdf(raw,enc.encode(record.profileId),INFO);return {publicKey:x25519.getPublicKey(privateKey),privateKey}}finally{raw.fill(0)}}
const sealKey=async(shared,ephemeral,publicKey,usage)=>{const salt=new Uint8Array(64);salt.set(ephemeral);salt.set(publicKey,32);const bits=await hkdf(shared,salt,INFO+'/seal');try{return await crypto.subtle.importKey('raw',bits,'AES-GCM',false,[usage])}finally{bits.fill(0);shared.fill(0)}};
// The sealed value belongs to one entry: it does not open under another entry's id.
export async function sealPassword(publicKey,password,entryId){
 if(!(publicKey instanceof Uint8Array)||publicKey.length!==32)throw Error('Protected entries are not available until the vault is unlocked again.');if(typeof password!=='string'||!password||password.length>MAX)throw Error('A protected entry needs a password');
 const secret=x25519.utils.randomPrivateKey(),ephemeral=x25519.getPublicKey(secret),nonce=crypto.getRandomValues(new Uint8Array(12)),plain=enc.encode(password);
 try{const key=await sealKey(x25519.getSharedSecret(secret,publicKey),ephemeral,publicKey,'encrypt'),sealed=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:enc.encode(INFO+'|'+entryId)},key,plain));
  const out=new Uint8Array(1+32+12+sealed.length);out[0]=VERSION;out.set(ephemeral,1);out.set(nonce,33);out.set(sealed,45);return toBase64(out)}finally{secret.fill(0);plain.fill(0)}
}
export async function openPassword(keys,sealed,entryId){
 let blob;try{blob=fromBase64(sealed,MAX*4+64)}catch{throw Error(NO_OPEN)}if(blob.length<1+32+12+17||blob[0]!==VERSION)throw Error(NO_OPEN);
 const ephemeral=blob.subarray(1,33);let plain;
 try{const key=await sealKey(x25519.getSharedSecret(keys.privateKey,ephemeral),ephemeral,keys.publicKey,'decrypt');plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:blob.subarray(33,45),additionalData:enc.encode(INFO+'|'+entryId)},key,blob.subarray(45)));return new TextDecoder().decode(plain)}catch{throw Error(NO_OPEN)}finally{plain?.fill(0)}
}
