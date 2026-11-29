/* Public, dependency-free cryptography helpers. Secrets are NEVER embedded in this file. */
(function () {
  'use strict';
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const FORMAT = 'secret-santa/aes-256-gcm/v1';
  function ensureCrypto() {
    if (!window.isSecureContext || !crypto || !crypto.subtle || !crypto.getRandomValues) {
      throw new Error('Web Crypto requires HTTPS or localhost');
    }
  }
  function randomBytes(length) { ensureCrypto();const b = new Uint8Array(length);crypto.getRandomValues(b);return b; }
  function toBase64Url(bytes) {
    const block = 0x8000;
    let text = '';
    for (let i=0;i<bytes.length;i+=block) text += String.fromCharCode(...bytes.subarray(i,i+block));
    return btoa(text).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  }
  function fromBase64Url(text) {
    if (typeof text !== 'string' || !/^[A-Za-z0-9_-]+$/.test(text)) throw new Error('Malformed base64url');
    const binary = atob(text.replace(/-/g,'+').replace(/_/g,'/') + '='.repeat((4-text.length%4)%4));
    return Uint8Array.from(binary, c=>c.charCodeAt(0));
  }
  function randomInt(max) {
    if (!Number.isSafeInteger(max) || max<1 || max>2**32) throw new Error('Invalid random range');
    const range=2**32, limit=range-(range%max), buf=new Uint32Array(1);
    do { crypto.getRandomValues(buf); } while (buf[0]>=limit);
    return buf[0]%max;
  }
  function shuffle(source) {
    const a=source.slice();for(let i=a.length-1;i>0;i--){const j=randomInt(i+1);[a[i],a[j]]=[a[j],a[i]];}return a;
  }
  function draw(people) {
    ensureCrypto();
    if (!Array.isArray(people) || people.length !== 8) throw new Error('Exactly eight participants required');
    const ids=Array.from({length:8},(_,i)=>i);
    let first,second;
    do { first=shuffle(ids); } while(first.some((x,i)=>x===i));
    do { second=shuffle(ids); } while(second.some((x,i)=>x===i||x===first[i]));
    // Each permutation gives every participant exactly one incoming gift.
    return people.map((person,i)=>({person,recipients:[people[first[i]],people[second[i]]]}));
  }
  async function encrypt(payload,id) {
    ensureCrypto();
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(id)) throw new Error('Invalid file identifier');
    const keyBytes=randomBytes(32),iv=randomBytes(12);
    const key=await crypto.subtle.importKey('raw',keyBytes,{name:'AES-GCM'},false,['encrypt']);
    const body=encoder.encode(JSON.stringify(payload));
    const associatedData=encoder.encode(FORMAT+':'+id);
    const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,associatedData,tagLength:128},key,body);
    return {file:{format:FORMAT,iv:toBase64Url(iv),ciphertext:toBase64Url(new Uint8Array(cipher))},key:toBase64Url(keyBytes)};
  }
  async function decrypt(file,id,keyEncoded) {
    ensureCrypto();
    if (!file || file.format!==FORMAT) throw new Error('Unsupported invitation format');
    const keyBytes=fromBase64Url(keyEncoded);
    if (keyBytes.length!==32) throw new Error('Wrong key length');
    const iv=fromBase64Url(file.iv);
    if (iv.length!==12) throw new Error('Wrong IV length');
    const key=await crypto.subtle.importKey('raw',keyBytes,{name:'AES-GCM'},false,['decrypt']);
    const cipher=fromBase64Url(file.ciphertext);
    const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv,associatedData:encoder.encode(FORMAT+':'+id),tagLength:128},key,cipher);
    return JSON.parse(decoder.decode(plain));
  }
  function download(blob,filename) {
    const href=URL.createObjectURL(blob);const link=document.createElement('a');link.href=href;link.download=filename;
    document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(href),60000);
  }
  window.SantaCore={encoder,decoder,randomBytes,toBase64Url,fromBase64Url,draw,encrypt,decrypt,download,ensureCrypto,FORMAT};
})();
