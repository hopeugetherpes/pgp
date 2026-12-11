import test from "node:test"
import assert from "node:assert/strict"
import * as pgp from "openpgp"

const passphrase = "Synthetic Test fixture passphrase 2026"
const keys = await pgp.generateKey({type:"ecc",curve:"nistP384",userIDs:[{name:"Synthetic fixture",email:"fixture@example.invalid"}],passphrase,config:{s2kIterationCountByte:255}})
const publicKey = await pgp.readKey({armoredKey: keys.publicKey})
const locked = await pgp.readPrivateKey({armoredKey:keys.privateKey})
const privateKey = await pgp.decryptKey({privateKey:locked,passphrase})
const other = await pgp.generateKey({type:"ecc",curve:"curve25519Legacy",userIDs:[{name:"Other fixture",email:"other@example.invalid"}]})
const otherPublic = await pgp.readKey({armoredKey:other.publicKey})
const otherPrivate = await pgp.readPrivateKey({armoredKey:other.privateKey})
const strict = {allowUnauthenticatedMessages:false,allowUnauthenticatedStream:false,maxDecompressedMessageSize:1024**3}

test("generated P-384 secret key is protected and rejects incorrect passphrases",async()=>{
  assert.equal(locked.isDecrypted(),false)
  assert.equal(privateKey.isDecrypted(),true)
  await assert.rejects(pgp.decryptKey({privateKey:locked,passphrase:"wrong"}))
})
test("text encryption preserves data and requires the intended private key",async()=>{
  const text="Synthetic Unicode café 🌱"
  const ciphertext=await pgp.encrypt({message:await pgp.createMessage({text}),encryptionKeys:publicKey,signingKeys:privateKey})
  const result=await pgp.decrypt({message:await pgp.readMessage({armoredMessage:ciphertext}),decryptionKeys:privateKey,verificationKeys:publicKey,expectSigned:true,config:strict})
  assert.equal(result.data,text)
  await Promise.all(result.signatures.map(s=>s.verified))
  await assert.rejects(pgp.decrypt({message:await pgp.readMessage({armoredMessage:ciphertext}),decryptionKeys:otherPrivate,config:strict}))
})
test("unsigned ciphertext cannot satisfy required signature verification",async()=>{
 const ciphertext=await pgp.encrypt({message:await pgp.createMessage({text:"unsigned"}),encryptionKeys:publicKey})
 await assert.rejects(pgp.decrypt({message:await pgp.readMessage({armoredMessage:ciphertext}),decryptionKeys:privateKey,verificationKeys:publicKey,expectSigned:true,config:strict}))
})
test("tampered bytes cannot decrypt",async()=>{
 const ciphertext=await pgp.encrypt({message:await pgp.createMessage({binary:new Uint8Array(512)}),encryptionKeys:publicKey,format:"binary"})
 ciphertext[ciphertext.length-10]^=1
 await assert.rejects(pgp.decrypt({message:await pgp.readMessage({binaryMessage:ciphertext}),decryptionKeys:privateKey,format:"binary",config:strict}))
})
test("cleartext verification rejects changed message and wrong public key",async()=>{
 const signed=await pgp.sign({message:await pgp.createCleartextMessage({text:"original fixture"}),signingKeys:privateKey})
 for(const [text,key] of [[signed,publicKey],[signed.replace("original fixture","changed fixture"),publicKey],[signed,otherPublic]]){
  const result=await pgp.verify({message:await pgp.readCleartextMessage({cleartextMessage:text}),verificationKeys:key})
  if(text===signed&&key===publicKey) await result.signatures[0].verified
  else await assert.rejects(result.signatures[0].verified)
 }
})
test("detached binary signatures reject changed data",async()=>{
 const binary=new Uint8Array([0,1,2,255])
 const signature=await pgp.sign({message:await pgp.createMessage({binary}),signingKeys:privateKey,detached:true})
 for(const data of [binary,new Uint8Array([0,1,3,255])]){
  const result=await pgp.verify({message:await pgp.createMessage({binary:data}),signature:await pgp.readSignature({armoredSignature:signature}),verificationKeys:publicKey,format:"binary"})
  if(data===binary) await result.signatures[0].verified
  else await assert.rejects(result.signatures[0].verified)
 }
})
