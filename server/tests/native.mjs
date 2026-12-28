import test from 'node:test'
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {mkdtempSync,writeFileSync,rmSync,readFileSync,existsSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {spawn} from 'node:child_process'
import {setTimeout as delay} from 'node:timers/promises'
import {tmpdir} from 'node:os'
import {server,boxKey,id} from './fixtures.mjs'
const wait=async(fn,msg)=>{
  for(let n=0;n<150;n++){if(fn())return;await delay(100)}
  throw Error(msg)
}
test('released worker enrolls, polls, decrypts Android code, pairs via stdin, reconnects and revokes',{timeout:60000},async t=>{
 const dir=mkdtempSync(join(tmpdir(),'rr-native-'))
 t.after(()=>rmSync(dir,{recursive:true,force:true}))
 const binary=resolve(process.env.RR_WORKER)
 const env={PATH:dir+':/usr/bin:/bin',HOME:dir,XDG_CONFIG_HOME:join(dir,'.config'),TERM:'xterm'}
 const policy={host:{name:'desk',ip:'10.77.0.2'},introducer:{name:'near',ip:'10.77.0.5'},relay:{name:'hub',ip:'10.77.0.1',interface:'coordinator'},device:{name:'phone',ip:'10.77.0.4',lan:'192.168.11.3'}}
 const c=await server(t,policy,dir)
 writeFileSync(join(dir,'adb'),[
   '#!/bin/sh','set -eu','test "$1" = -P && test "$2" = 5037','shift 2',
   'case "$1" in',
   'pair) test $# = 2 && test "$2" = "10.77.0.3:36789" || exit 1; read -r code; test "$code" = 012348 || exit 1; echo "Successfully paired"; echo paired >>"$HOME/mock" ;;',
   'connect) test $# = 2; echo connected >>"$HOME/mock" ;;',
   '-s) test "$3" = get-state; echo device; echo verified >>"$HOME/mock" ;;',
   '*) exit 1 ;;','esac'
 ].join('\n'),{mode:0o700})
 const run=(...args)=>spawn('/usr/bin/nsenter',['-t',process.env.MACHINE,'-n','--',...args],{env,stdio:['pipe','pipe','pipe']})
 const owner=()=>c.owner({action:'status'}),first=()=>owner().computers[0]
 const {invitation}=c.owner({action:'invite',name:'desk'})
 const setup=run('/usr/bin/script','-qec',binary+' worker enroll','/dev/null')
 t.after(()=>setup.kill())
 let transcript=''
 setup.stdout.on('data',d=>{
    if(!transcript.includes('invitation')&&d.toString().includes('invitation'))setTimeout(()=>setup.stdin.write(invitation+'\n'),250)
    transcript+=d
 })
 await wait(()=>first().pending,'no enrollment received')
 await wait(()=>transcript.includes(first().pending),'fingerprint mismatch')
 c.owner({action:'approve',name:'desk',fingerprint:first().pending})
 assert.equal((await once(setup,'exit'))[0],0)
 const agent=run(binary,'worker','run')
 t.after(()=>agent.kill())
 let stdout=''
 agent.stdout.on('data',d=>stdout+=d)
 agent.stderr.on('data',d=>stdout+=d)
 await wait(()=>first().online&&first().near,'worker never became available')
 assert.equal(first().saved,'missing');assert(first().adb)
 const job=id(),wrap=first().wrap
 c.owner({action:'android',host:'desk',id:job,address:'10.77.0.3',overlay:true,connect:39990,pair:36789,wrap,box:boxKey().seal(wrap,job,'012348')})
 await wait(()=>!owner().attempt.active,'Android timed out')
 assert.equal(owner().attempt.phase,'connected')
 assert.notEqual(wrap,first().wrap)
 c.owner({action:'reconnect',host:'desk',id:id(),address:'192.168.11.3',overlay:false,connect:33900})
 await wait(()=>!owner().attempt.active,'reconnect timed out')
 assert.equal(owner().attempt.phase,'connected')
 assert(existsSync(join(dir,'mock')))
 assert.equal(readFileSync(join(dir,'mock'),'utf8'),'paired\nconnected\nverified\nconnected\nverified\n')
 assert(!readFileSync(join(dir,'registry.json'),'utf8').includes('012348'))
 assert(!stdout.includes('012348'))
 c.owner({action:'revoke',name:'desk'})
 assert.equal((await once(agent,'exit'))[0],1)
})
