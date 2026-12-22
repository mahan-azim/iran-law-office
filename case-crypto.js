'use strict';
const crypto=require('node:crypto');
const CHUNK=8*1024*1024,MAX_BYTES=2000000000;
const hash=x=>crypto.createHash('sha256').update(x).digest();
function keyFromEnv(value){if(typeof value!=='string')return null;const k=Buffer.from(value,'base64');return k.length===32?k:null;}
function validSize(n){return Number.isSafeInteger(n)&&n>=1&&n<=MAX_BYTES;}
function expectedChunkSize(total,index){if(!validSize(total)||!Number.isInteger(index)||index<0||index>=Math.ceil(total/CHUNK))throw new Error('invalid chunk');return Math.min(CHUNK,total-index*CHUNK);}
function encrypt(key,plain,aad){if(!Buffer.isBuffer(key)||key.length!==32)throw new Error('bad key');const nonce=crypto.randomBytes(12);const cipher=crypto.createCipheriv('aes-256-gcm',key,nonce);cipher.setAAD(Buffer.from(aad));const ciphertext=Buffer.concat([cipher.update(plain),cipher.final()]);return Buffer.concat([Buffer.from([1]),nonce,cipher.getAuthTag(),ciphertext]);}
function decrypt(key,encoded,aad){if(!(encoded instanceof Uint8Array)||encoded.length<29||encoded[0]!==1)throw new Error('bad ciphertext');encoded=Buffer.from(encoded);const decipher=crypto.createDecipheriv('aes-256-gcm',key,encoded.subarray(1,13));decipher.setAAD(Buffer.from(aad));decipher.setAuthTag(encoded.subarray(13,29));return Buffer.concat([decipher.update(encoded.subarray(29)),decipher.final()]);}
function cleanName(s){if(typeof s!=='string'||!s.isWellFormed())throw new Error('bad name');s=s.normalize('NFC').trim();if(!s||s.length>150||/[\u0000-\u001f\u007f\/\\]/.test(s))throw new Error('bad name');return s;}
function contentDisposition(s){s=cleanName(s);return "attachment; filename=\"document\"; filename*=UTF-8''"+encodeURIComponent(s).replace(/['()*]/g,ch=>'%'+ch.charCodeAt(0).toString(16).toUpperCase());}
module.exports={CHUNK,MAX_BYTES,hash,keyFromEnv,validSize,expectedChunkSize,encrypt,decrypt,cleanName,contentDisposition};

