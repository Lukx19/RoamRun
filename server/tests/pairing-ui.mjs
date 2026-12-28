import test from 'node:test'
import assert from 'node:assert/strict'
import {createRequire} from 'node:module'
import {readFileSync} from 'node:fs'
const {chromium}=createRequire(import.meta.url)(process.env.PLAYWRIGHT_MODULE||'playwright')

for(const width of [320,1280])test('Dashboard pairing and tool setup at '+width+'px',{timeout:30000},async t=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM})
 t.after(()=>browser.close())
 const page=await browser.newPage({viewport:{width,height:830}})
 page.setDefaultTimeout(4000)
 const errors=[],commands=[]
 page.on('pageerror',e=>errors.push(e.message))
 const desk={name:'desk',online:true,enrolled:true,near:false,saved:'saved',canReplace:true,canInstall:true,canLocal:true,canForward:true,adb:false}
 const other={...desk,name:'near',near:true,saved:'missing',adb:true}
 const state={computers:[desk,other],review:false,device:{name:'iphone',lan:'192.168.22.3'},attempt:{action:'test',phase:'failed',host:'desk',active:false}}
 await page.route('**/*',async r=>{
   const url=new URL(r.request().url())
   assert.equal(url.origin,'https://dashboard.example')
   if(url.pathname==='/api'){
     const req=r.request().postDataJSON()
     if(req.action!=='status')commands.push(req)
     return r.fulfill({json:state})
   }
   const name=url.pathname==='/'?'index.html':url.pathname.slice(1)
   const type={'index.html':'text/html','app.js':'text/javascript','style.css':'text/css'}[name]
   assert(type)
   await r.fulfill({contentType:type,body:readFileSync(new URL('../public/'+name,import.meta.url))})
 })
 const click=async (button,action)=>{
   const n=commands.length
   await Promise.all([page.waitForResponse(r=>r.url().endsWith('/api')&&r.request().postDataJSON().action===action),page.click(button)])
   assert.equal(commands.length,n+1)
   const job=commands.at(-1)
   assert.match(job.id,/^[a-f0-9]{32}$/)
   return job
 }
 await page.goto('https://dashboard.example')
 await page.waitForSelector('#phase:has-text("VPN connection test failed")')
 await page.click('#setupTitle')
 assert.equal(await page.textContent('#pair'),'Replace pairing')
 assert.equal(await page.inputValue('#near'),'near')
 assert.equal(await page.isEnabled('#pair'),true)
 assert.equal(commands.length,0)
 const replace=await click('#pair','forward-replace')
 assert.equal(replace.host,'desk')
 assert.equal(replace.near,'near')
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
 await page.selectOption('#host','near')
 assert.equal(await page.isVisible('#attempt'),false)
 assert.equal(await page.textContent('#pair'),'Start Wi-Fi pairing')
 const local=await click('#pair','local-pair')
 assert.equal(local.near,local.host)
 await page.fill('#lan','192.168.22.4')
 assert.equal(await page.isEnabled('#pair'),false)
 await page.selectOption('#host','desk')
 await page.click('#android')
 assert.equal(await page.isVisible('#attempt'),false)
 assert.equal(await page.isEnabled('#install'),false)
 await page.check('#terms')
 const setup=await click('#install','install-adb')
 assert.deepEqual(Object.keys(setup).sort(),['accepted','action','host','id'])
 assert.equal(setup.accepted,true)
 other.saved='saved'
 desk.canReplace=false
 await page.reload()
 await page.click('#setupTitle')
 await page.waitForSelector('#pairHint:has-text("Update the selected worker")')
 assert.equal(await page.isEnabled('#pair'),false)
 await page.selectOption('#host','near')
 assert.equal(await page.isEnabled('#wifiTest'),true)
 assert.equal((await click('#pair','local-replace')).host,'near')
 desk.canReplace=true
 other.canForward=false
 state.attempt={action:'pair',host:'desk',near:'near',forward:true,phase:'failed',reason:'before-pin-closed',active:false}
 await page.reload()
 await page.waitForSelector('#hint:has-text("ended before a PIN")')
 await page.click('#setupTitle')
 assert.equal(await page.isEnabled('#pair'),false)
 other.canForward=true
 await page.waitForFunction(()=>!document.querySelector('#pair').disabled)
 const retry=await click('#pair','forward-replace')
 assert.notEqual(retry.id,replace.id)
 assert.notEqual(retry.wrap,replace.wrap)
 assert.deepEqual(errors,[])
})
