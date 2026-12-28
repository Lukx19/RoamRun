import {randomBytes,createHash,createECDH,hkdfSync,createCipheriv,createDecipheriv} from 'node:crypto'
export const id=()=>randomBytes(16).toString('hex')
export const hash=s=>createHash('sha256').update(s).digest('hex')
export function boxKey(){
 const k=createECDH('prime256v1'),wrap=k.generateKeys('base64')
 const key=(peer,id)=>hkdfSync('sha256',k.computeSecret(Buffer.from(peer,'base64')),Buffer.from(id),'roamrun-code-v1',32)
 return {wrap,seal(peer,id,code){
   const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key(peer,id),iv)
   c.setAAD(Buffer.from(id))
   return {pub:wrap,iv:iv.toString('base64'),data:Buffer.concat([c.update(code),c.final(),c.getAuthTag()]).toString('base64')}
 },open(b,id){
   const d=createDecipheriv('aes-256-gcm',key(b.pub,id),Buffer.from(b.iv,'base64'))
   const all=Buffer.from(b.data,'base64')
   d.setAAD(Buffer.from(id));d.setAuthTag(all.subarray(6))
   return Buffer.concat([d.update(all.subarray(0,6)),d.final()]).toString()
 }}
}
import {spawn,execFileSync} from 'node:child_process'
import {writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'
import assert from 'node:assert/strict'
export async function server(t,policy,dir){
 const origin='http://127.0.0.1:38444', secret=randomBytes(32).toString('hex')
 const env={POLICY:join(dir,'policy.json'),STATE:dir,AUTH_FILE:join(dir,'auth'),CONTROL:join(dir,'control.sock'),ORIGIN:origin,WEB_BIND:'127.0.0.1:38444'}
 writeFileSync(env.POLICY,JSON.stringify(policy));writeFileSync(env.AUTH_FILE,secret)
 for(const mode of ['coordinator','web']){
   const proc=spawn(process.env.RR_SERVER,[mode],{env,stdio:'inherit'})
   t.after(()=>proc.kill())
 }
 for(let i=0;i<60;i++){
   await delay(50)
   try{execFileSync(process.env.RR_SERVER,['health'],{env,stdio:'ignore'});break}catch{}
 }
 for(const path of ['/','/style.css','/app.js','/api']){
    assert.equal((await fetch(origin+path)).status,401)
 }
 const args=['-sS','--max-time','4','-K','-','-H','Content-Type: application/json','-H','X-RoamRun: 1','-H','Origin: '+origin]
 const owner=data=>{
   const input='user = "admin:'+secret+'"\n'
   const reply=JSON.parse(execFileSync('curl',[...args,'--data',JSON.stringify(data),origin+'/api'],{input,encoding:'utf8'}))
   if(reply.error)throw Error(reply.error)
   return reply
 }
 return {owner}
}
