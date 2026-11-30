import {toBase64,fromBase64} from './profile-crypto.js';
// Key layer for a vault whose QKMS key is a BLS12-381 key shared between the hosted service and this browser.
// Such a key signs but does not decrypt. A BLS signature of a message is always the same value and needs both parties,
// so it serves as a key source: every snapshot key (already wrapped with the local vault key) is encrypted here with a
// key derived from the joint signature over a fresh random salt. Opening a snapshot needs the service once, like a decrypt.
// It stands in front of the API client and answers 'encrypt' and 'decrypt' the way the key service does for an RSA key.
const enc=new TextEncoder(),LABEL='qvault-bls-wrap-v1',VERSION=1,SALT=32,NONCE=12,INNER=60,BLOB=1+SALT+NONCE+INNER+16,NO_OPEN='The QKMS key layer does not open this cloud snapshot.';
export class BlsKeyPeer{
 // cache:false asks for a signature on every use; setup uses it to prove that a fresh signature opens what was written.
 // publicKey: the key's public key from the saved key share (see blsPublicKey). Every signature is checked against it before
 // it is used: a wrong signature would otherwise become a wrapping key that can never be made again, and the copy saved under it would be lost.
 constructor(inner,keyId,{cache=true,publicKey}={}){let size=0;try{size=typeof publicKey==='string'?fromBase64(publicKey,48).length:0}catch{}if(size!==48)throw Error("The BLS key layer needs the key's public key.");this.inner=inner;this.keyId=keyId;this.cache=cache;this.publicKey=publicKey;this.keys=new Map();this.closed=false}
 async wrapKey(salt){
  const id=toBase64(salt);if(this.cache&&this.keys.has(id))return this.keys.get(id);
  const head=enc.encode(LABEL+'\n'+this.keyId+'\n'),message=new Uint8Array(head.length+SALT);message.set(head);message.set(salt,head.length);
  const answer=await this.inner.call('bls-sign',{keyId:this.keyId,value:toBase64(message)},120000);if(this.closed)throw Error('Vault locked');
  let signature;try{signature=fromBase64(answer?.Signature,512)}catch{throw Error('QKMS returned no usable signature.')}
  try{if(signature.length!==96)throw Error('QKMS returned no usable signature.');
   const checked=await this.inner.call('bls-verify',{publicKey:this.publicKey,message:toBase64(message),signature:toBase64(signature)},60000);if(this.closed)throw Error('Vault locked');
   if(checked?.valid!==true)throw Error("QKMS returned a signature that does not belong to this vault's key. Nothing was opened or saved with it.");
   const material=await crypto.subtle.importKey('raw',signature,'HKDF',false,['deriveKey']);
   const key=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:enc.encode(LABEL+'/'+this.keyId)},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
   if(this.cache){if(this.keys.size>=8)this.keys.delete(this.keys.keys().next().value);this.keys.set(id,key)}return key}finally{signature.fill(0)}
 }
 async call(action,args={},timeout){
  if(this.closed)throw Error('Vault locked');
  if(action!=='encrypt'&&action!=='decrypt')return this.inner.call(action,args,timeout);
  if(args.keyId!==this.keyId)throw Error("Only this vault's key is allowed");
  const aad=enc.encode(LABEL+'|'+this.keyId);
  if(action==='encrypt'){
   let raw;try{raw=fromBase64(args.value,INNER)}catch{throw Error('Refusing to store an unwrapped key')}
   try{if(raw.length!==INNER)throw Error('Refusing to store an unwrapped key');
    const salt=crypto.getRandomValues(new Uint8Array(SALT)),nonce=crypto.getRandomValues(new Uint8Array(NONCE)),key=await this.wrapKey(salt);
    const sealed=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:aad},key,raw)),blob=new Uint8Array(BLOB);
    blob[0]=VERSION;blob.set(salt,1);blob.set(nonce,1+SALT);blob.set(sealed,1+SALT+NONCE);return {CiphertextBlob:toBase64(blob)}}finally{raw.fill(0)}
  }
  let blob;try{blob=fromBase64(args.value,BLOB)}catch{throw Error(NO_OPEN)}
  if(blob.length!==BLOB)throw Error(NO_OPEN);if(blob[0]!==VERSION)throw Error('Unsupported QKMS key layer version.');
  const key=await this.wrapKey(blob.subarray(1,1+SALT));let plain;
  try{plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:blob.subarray(1+SALT,1+SALT+NONCE),additionalData:aad},key,blob.subarray(1+SALT+NONCE)))}catch{throw Error(NO_OPEN)}
  try{return {Plaintext:toBase64(plain)}}finally{plain.fill(0)}
 }
 stop(){this.closed=true;this.keys.clear();this.inner.stop()}
}
