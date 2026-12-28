import test from 'node:test'
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {spawn} from 'node:child_process'
import {setTimeout as delay} from 'node:timers/promises'
import {tmpdir} from 'node:os'
import {server} from './fixtures.mjs'

const wait=async fn=>{
  for(let n=0;n<100;n++){if(fn())return;await delay(100)}
  throw Error('worker timeout')
}

// Recover the pixels actually emitted by the terminal without printing the QR.
async function scan(transcript,expected){
 const {default:decode}=await import(process.env.RR_QR_DECODER)
 const lines=transcript.split(/\r?\n/).filter(s=>/^[ ▄▀█]+$/.test(s))
 const m=6,w=lines[0].length*m,h=lines.length*m*2
 const image=new Uint8ClampedArray(w*h*4).fill(255)
 for(let y=0;y<h;y++)for(let x=0;x<w;x++){
   const char=lines[Math.floor(y/(2*m))][Math.floor(x/m)]
   if(!(Math.floor(y/m)%2?'▄█':'▀█').includes(char)){
     const i=(y*w+x)*4;image[i]=image[i+1]=image[i+2]=0
   }
 }
 assert(decode(image,w,h)?.data===expected,'displayed QR did not resolve to the expected dashboard and PIN')
}

test('VPN /32 routes, interactive PIN, QR and worker login without a pasted token',{timeout:35000},async t=>{
 const dir=mkdtempSync(join(tmpdir(),'rr-code-'))
 t.after(()=>rmSync(dir,{recursive:true,force:true}))
 const binary=resolve(process.env.RR_WORKER)
 const policy={host:{name:'desk',ip:'100.114.1.7'},introducer:{name:'near',ip:'100.125.4.5'},relay:{name:'hub',ip:'100.92.1.1',interface:'coordinator'},device:{name:'phone',ip:'100.66.11.4',lan:'192.168.11.3'}}
 const c=await server(t,policy,dir)
 const config=c.owner({action:'profile',name:'desk'})
 assert.deepEqual(Object.keys(config).sort(),['ip','key','name','server'])
 const origin='https://dashboard.example'
 writeFileSync(join(dir,'roamrun.json'),JSON.stringify({config,origin}))
 const env={RR_TEST_BINARY:binary,PATH:'/usr/bin:/bin',HOME:dir,XDG_CONFIG_HOME:join(dir,'.config'),TERM:'xterm'}
 const run=(...args)=>spawn('/usr/bin/nsenter',['-t',process.env.MACHINE,'-n','--',...args],{env,cwd:dir,stdio:['pipe','pipe','pipe']})
 const setup=run('/usr/bin/script','-qec','"$RR_TEST_BINARY" worker code --profile roamrun.json','/dev/null')
 t.after(()=>setup.kill())
 let transcript=''
 setup.stdout.setEncoding('utf8').on('data',d=>{transcript+=d})
 const first=()=>c.owner({action:'status'}).computers[0]
 const digits=()=>/PIN  (\d{3}) (\d{3})/.exec(transcript)
 await wait(()=>digits()&&first().awaitingCode)
 const pin=digits().slice(1).join('')
 if(process.env.RR_QR_DECODER)await scan(transcript,origin+'/#enroll='+pin)
 const preview=c.owner({action:'lookup',pin})
 assert.equal(preview.name,'desk')
 assert(transcript.includes(preview.fingerprint))
 assert.equal(first().enrolled,false)
 c.owner({action:'confirm',name:preview.name,ticket:preview.ticket})
 assert.throws(()=>c.owner({action:'lookup',pin}))
 assert.equal((await once(setup,'exit'))[0],0)
 const agent=run(binary,'worker','run')
 t.after(()=>agent.kill())
 await wait(()=>first().online)
 c.owner({action:'revoke',name:'desk'})
 assert.equal((await once(agent,'exit'))[0],1)
})
