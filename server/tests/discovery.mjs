import test from 'node:test'
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {mkdtempSync,rmSync,readFileSync,mkdirSync,writeFileSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {spawn} from 'node:child_process'
import {setTimeout as delay} from 'node:timers/promises'
import {tmpdir} from 'node:os'
import {createSocket} from 'node:dgram'
import {connect} from 'node:net'
import {createPublicKey} from 'node:crypto'
import {server,boxKey,id,hash} from './fixtures.mjs'
const wait=async(fn,msg)=>{
 for(let n=0;n<150;n++){if(fn())return;await delay(100)}
 throw Error(msg)
}
const joinB=(...args)=>Buffer.concat(args.map(b=>Buffer.from(b)))
const u16=n=>Buffer.from([n>>8,n&255])
const name=s=>joinB(...s.split('.').map(label=>joinB([label.length],label)),[0])
const rr=(owner,kind,data)=>joinB(name(owner),u16(kind),u16(kind===12?1:32769),[0,0,0,12],u16(data.length),data)
function advert(){
 const service='_remotepairing._tcp.local',id='6B29FC40-CA47-4067-B31D-00DD010662DA'
 const title=id+'.'+service,alias='fixture.local'
 const fields=['identifier='+id,'authTag=dGFn','flags=1','ver=24','minVer=17']
 return joinB([0,0,132,0,0,0,0,4,0,0,0,0],rr(service,12,name(title)),rr(title,33,joinB([0,0,0,0],u16(49152),name(alias))),
 rr(title,16,joinB(...fields.map(f=>joinB([f.length],f)))),rr(alias,1,[192,168,22,3]))
}
for(const scenario of ['pair','replace','local-pair','local-replace','forward','forward-replace','local-pair:close','forward:close'])test('isolated Apple callback · '+scenario,{timeout:50000},async t=>{
 const [action,outcome]=scenario.split(':')
 const forward=action.startsWith('forward')
 const local=action.startsWith('local-'),replace=action.endsWith('replace')
 const host=local?'near':'desk'
 const original=JSON.stringify({name:'phone',ip:'10.77.0.4',v:1,port:49152,pairing:'synthetic'})
 const dir=mkdtempSync(join(tmpdir(),'rr-apple-'))
 t.after(()=>rmSync(dir,{recursive:true,force:true}))
 const binary=resolve(process.env.RR_WORKER)
 const policy={host:{name:'desk',ip:'10.77.0.2'},introducer:{name:'near',ip:'10.77.0.5'},relay:{name:'hub',ip:'10.77.0.1',interface:'coordinator'},device:{name:'phone',ip:'10.77.0.4',lan:'192.168.22.3'}}
 const c=await server(t,policy,dir)
 const owner=()=>c.owner({action:'status'})
 async function enroll(machine,name){
    const env={PATH:'/usr/bin:/bin',HOME:join(dir,name),XDG_CONFIG_HOME:join(dir,name,'.config'),TERM:'xterm'}
    mkdirSync(env.HOME)
    const run=(...args)=>spawn('/usr/bin/nsenter',['-t',machine,'-n','--',...args],{env,stdio:['pipe','pipe','pipe']})
    const invite=c.owner({action:'invite',name}).invitation
    const setup=run('/usr/bin/script','-qec',binary+' worker enroll','/dev/null')
    t.after(()=>setup.kill())
    let sent=false
    setup.stdout.on('data',d=>{
      if(!sent&&d.toString().includes('invitation')){sent=true;setTimeout(()=>setup.stdin.write(invite+'\n'),200)}
    })
    const computer=()=>owner().computers.find(x=>x.name===name)
    await wait(()=>computer().pending,'no enrollment received')
    c.owner({action:'approve',name,fingerprint:computer().pending})
    assert.equal((await once(setup,'exit'))[0],0)
    if(replace&&name===host){
       const folder=join(env.XDG_CONFIG_HOME,'roamrunctl','devices')
       mkdirSync(folder,{recursive:true})
       writeFileSync(join(folder,'phone.json'),original,{mode:0o600})
    }
    const p=run(binary,'worker','run')
    t.after(()=>p.kill())
    await wait(()=>computer().online&&computer().saved===(replace&&name===host?'saved':'missing'),'worker did not check in')
 }
 await Promise.all([enroll(process.env.MACHINE,'desk'),enroll(process.env.NEAR,'near')])
 assert.deepEqual(owner().computers.map(x=>x.near),[false,true])
 const sock=createSocket({type:'udp4',reuseAddr:true})
 sock.bind(5353,'0.0.0.0');await once(sock,'listening')
 sock.setMulticastInterface('192.168.22.3')
 sock.addMembership('224.0.0.251','192.168.22.3');sock.setMulticastTTL(255)
 const repeat=!forward&&!local&&setInterval(()=>sock.send(advert(),5353,'224.0.0.251'),300)
 t.after(()=>{clearInterval(repeat);sock.close()})
 let discovered=false,port=41830
 sock.on('message',(packet,info)=>{
   if(info.address!=='192.168.22.2'||!packet.includes('_remotepairing-pairable-host'))return
   if(local||forward){
     const srv=packet.indexOf(Buffer.from([0,33,128,1]))
     if(srv<0||!packet.includes(Buffer.from([192,168,22,2])))return
     port=packet.readUInt16BE(srv+14)
     discovered=port>0&&port!==41830
   }else discovered=packet.includes(Buffer.from([10,77,0,1]))&&packet.includes(u16(41830))
 })
 const key=boxKey(),job=id()
 c.owner({action,id:job,host,near:local?host:'auto',wrap:key.wrap,claim:hash('tab')})
 await wait(()=>owner().attempt.phase==='ready'||!owner().attempt.active,'missing ready event')
 assert.equal(owner().attempt.phase,'ready')
 await wait(()=>discovered,'no matching Wi-Fi announcement')
 if(forward){
   // The old raw phone slot must be closed, even from its assigned VPN source.
   const wrong=connect({host:policy.relay.ip,port:41830,localAddress:policy.device.ip})
   wrong.on('error',()=>{})
   await new Promise(resolve=>wrong.once('close',resolve))
   assert.equal(owner().attempt.phase,'ready')
   assert.equal(owner().attempt.forward,true)
 }
 if((local||forward)&&!outcome){
   const other=connect({host:'192.168.22.2',port,localAddress:'192.168.22.9'})
   other.on('error',()=>{})
   await once(other,'connect')
   await new Promise(resolve=>other.once('close',resolve))
   await wait(()=>owner().attempt.reason==='wrong-source','missing address mismatch')
   assert.equal(owner().attempt.phase,'ready')
 }
 const phone=connect({host:local||forward?'192.168.22.2':policy.relay.ip,port,localAddress:local||forward?policy.device.lan:policy.device.ip})
 phone.on('error',()=>{})
 t.after(()=>phone.destroy());await once(phone,'connect')
 if(outcome==='close'){
   phone.end()
   await wait(()=>!owner().attempt.active,'worker kept waiting for a PIN on a closed stream')
   assert.equal(owner().attempt.reason,'before-pin-closed')
   assert.equal(owner().review,false)
   assert.equal(owner().attempt.code,false)
   return
 }
 function frame(obj){const body=JSON.stringify({message:{plain:{_0:obj}}});return joinB('RPPairing',u16(body.length),body)}
 phone.write(joinB(frame({request:{_0:{handshake:{_0:{hostOptions:{attemptPairVerify:false}}}}}}),frame({event:{_0:{pairingData:{_0:{data:'BgEBAAEA'}}}}})))
 await wait(()=>owner().attempt.code,'no sealed callback')
 assert.equal(owner().attempt.reason,null)
 const sealed=c.owner({action:'open',id:job,secret:'tab'})
 assert(/^[0-9]{6}$/.test(key.open(sealed.box,job)))
 c.owner({action:'cancel',id:job})
 assert(owner().review)
 if(replace)assert.equal(readFileSync(join(dir,host,'.config','roamrunctl','devices','phone.json'),'utf8'),original)
})
