// Operator utility. Use only a verified release and its trusted SHA256SUMS.
// Extract known files to a fresh directory, never paths from the archive.
import {createHash} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import {readFileSync,writeFileSync,mkdirSync,renameSync,mkdtempSync,rmSync,existsSync} from 'node:fs'
import {resolve,join} from 'node:path'
import {strict as assert} from 'node:assert'

process.umask(0o077)
const source=resolve(process.argv[2]||'.')
const dest=resolve(process.argv[3]||'workers')
assert(!existsSync(dest),'Use a new output directory')
const sums=readFileSync(join(source,'SHA256SUMS'),'utf8').trim().split(/\r?\n/)
const tmp=mkdtempSync(dest+'.')
const run=(tool,...args)=>execFileSync(tool,args,{maxBuffer:24*1024*1024})
let revision
try{
 for(const platform of ['windows-x64','macos-arm64','macos-x64']){
    const windows=platform==='windows-x64'
    const dir=join(tmp,platform),prefix='roamrunctl-zt-'+platform
    const name=prefix+(windows?'.zip':'.tar.gz'),archive=join(source,name)
    const hash=createHash('sha256').update(readFileSync(archive)).digest('hex')
    assert(sums.includes(hash+'  '+name),'Unknown worker checksum for '+name)
    const exe=windows?'roamrunctl.exe':'roamrunctl',script=windows?'worker-windows.ps1':'worker-mac.command'
    mkdirSync(dir)
    for(const entry of [exe,script,'REVISION','LICENSE','THIRD-PARTY-LICENSES.txt']){
       const path=prefix+'/'+entry
       const content=windows?run('unzip','-p',archive,path):run('tar','-xOzf',archive,path)
       assert(content.length>0)
       if(entry===script)assert(content.includes('worker code --profile'),'Worker package predates PIN support')
       if(entry==='REVISION'){
          const rev=content.toString().trim()
          assert.match(rev,/^[0-9a-f]{40}$/)
          revision??=rev
          assert.equal(rev,revision,'Mixed releases')
       }
       writeFileSync(join(dir,entry),content,{flag:'wx'})
    }
 }
 renameSync(tmp,dest)
 console.log('Prepared three worker packages from '+revision+' for the dashboard UID.')
}finally{rmSync(tmp,{force:true,recursive:true})}
