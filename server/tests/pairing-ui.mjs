import test from 'node:test'
import assert from 'node:assert/strict'
import {createECDH,createHash,hkdfSync,createCipheriv,randomBytes} from 'node:crypto'
import {createRequire} from 'node:module'
import {readFileSync} from 'node:fs'
const {chromium}=createRequire(import.meta.url)(process.env.PLAYWRIGHT_MODULE||'playwright')

for(const width of [320,390,1280])test('Dashboard pairing and tool setup at '+width+'px',{timeout:60000},async t=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM})
 t.after(()=>browser.close())
 const page=await browser.newPage({colorScheme:width===390?'dark':'light',viewport:{width,height:830}})
 page.setDefaultTimeout(4000)
 const errors=[],commands=[]
 page.on('pageerror',e=>errors.push(e.message))
 const desk={name:'desk',online:true,enrolled:true,near:false,saved:'saved',canReplace:true,canInstall:true,canLocal:true,canForward:true,adb:false}
 const key=createECDH('prime256v1')
 const other={...desk,platform:'macos',wrap:key.generateKeys('base64'),name:'near',near:true,saved:'missing',adb:true}
 const state={computers:[desk,other],review:false,device:{name:'travel-iphone',ip:'100.100.10.8',lan:'192.168.22.3'},attempt:{action:'test',phase:'failed',host:'desk',active:false}}
 await page.route('**/*',async r=>{
   const url=new URL(r.request().url())
   assert.equal(url.origin,'https://dashboard.example')
   if(url.pathname==='/api'){
     const req=r.request().postDataJSON()
     if(req.action!=='status')commands.push(req)
     if(unauthorized)return r.fulfill({status:401,body:''})
     if(req.action==='lookup')return r.fulfill({json:{name:'desk',ticket:'proof',platform:'windows',fingerprint:'example',until:Date.now()+60000}})
     if(req.action==='confirm'){desk.awaitingCode=false;desk.enrolled=true}
     if(req.action==='lan')state.device.lan=req.lan
     if(req.action==='review'){state.attempt=null;state.review=false}
     if(req.action==='open'){
       const job=commands.find(c=>c.id===req.id)
       assert.equal(createHash('sha256').update(req.secret).digest('hex'),job.claim)
       const iv=randomBytes(12)
       const shared=key.computeSecret(Buffer.from(job.wrap,'base64'))
       const secret=hkdfSync('sha256',shared,req.id,'roamrun-code-v1',32)
       const cipher=createCipheriv('aes-256-gcm',secret,iv)
       cipher.setAAD(Buffer.from(req.id))
       const data=Buffer.concat([cipher.update('012345'),cipher.final(),cipher.getAuthTag()])
       state.attempt.code=false
       return r.fulfill({json:{until:Date.now()+60000,box:{iv:iv.toString('base64'),pub:key.getPublicKey('base64'),data:data.toString('base64')}}})
     }
     if(req.action==='forward-replace'&&simulate)state.attempt={action:'pair',id:req.id,phase:'ready',host:req.host,near:req.near,active:true,ends:Date.now()+60000}
     if(req.action==='cancel'){state.attempt.active=false;state.attempt.phase='cancelled'}
     return r.fulfill({json:state})
   }
   const name=url.pathname==='/'?'index.html':url.pathname.slice(1)
   const type={'index.html':'text/html','app.js':'text/javascript','style.css':'text/css'}[name]
   assert(type)
   await r.fulfill({headers:{'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'"},contentType:type,body:readFileSync(new URL('../public/'+name,import.meta.url))})
 })
 const click=async (button,action)=>{
   const n=commands.length
   await Promise.all([page.waitForResponse(r=>r.url().endsWith('/api')&&r.request().postDataJSON().action===action),page.click(button)])
   assert.equal(commands.length,n+1)
   const job=commands.at(-1)
   assert.match(job.id,/^[a-f0-9]{32}$/)
   return job
 }
 let simulate=false,unauthorized=false
 const change=async()=>{
   await page.click('#again')
   await page.waitForSelector('#confirm')
   assert.equal(await page.isVisible('#pair'),false)
   await page.click('#continue')
 }
 const refresh=async()=>{
   await Promise.all([page.waitForResponse(r=>r.url().endsWith('/api')&&r.request().postDataJSON().action==='status'),
     page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')))])
 }
 await page.goto('https://dashboard.example')
 await page.waitForSelector('#phase:has-text("VPN connection test failed")')
 assert.match(await page.textContent('#phoneTarget'),/travel iphone · 192.168.22.3/)
 await page.click('#editLan')
 assert.equal(await page.isVisible('#pair'),false)
 await page.fill('#lan','192.168.22.5')
 await page.click('#save')
 await page.waitForSelector('#phoneTarget:has-text("192.168.22.5")')
 assert.deepEqual(commands.splice(0),[{action:'lan',lan:'192.168.22.5'}])
 await page.click('#again')
 await page.click('#keep')
 await change()
 assert.equal(await page.textContent('#pair'),'Start pairing again')
 assert.equal(await page.inputValue('#near'),'near')
 assert.equal(await page.isEnabled('#pair'),true)
 assert.equal(commands.length,0)
 const replace=await click('#pair','forward-replace')
 assert.equal(replace.host,'desk')
 assert.equal(replace.near,'near')
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
 await page.selectOption('#host','near')
 assert.equal(await page.isVisible('#attempt'),false)
 await page.click('#check')
 assert.equal(await page.locator('#firewallTitle').count(),0)
 assert.equal(await page.textContent('#pair'),'Start Wi-Fi pairing')
 const local=await click('#pair','local-pair')
 assert.equal(local.near,local.host)
 await page.click('#check')
 await page.fill('#lan','192.168.22.4')
 assert.equal(await page.isEnabled('#pair'),false)
 await refresh()
 assert.equal(await page.inputValue('#lan'),'192.168.22.4')
 assert.equal(await page.evaluate(()=>document.activeElement.id),'lan')
 other.saved='saved'
 await refresh()
 await page.waitForSelector('#again')
 assert.equal(await page.isVisible('#pair'),false)
 await page.selectOption('#host','desk')
 await page.click('#android')
 assert.equal(await page.isVisible('#attempt'),false)
 assert.equal(await page.isEnabled('#install'),false)
 await page.check('#terms')
 const setup=await click('#install','install-adb')
 assert.deepEqual(Object.keys(setup).sort(),['accepted','action','host','id'])
 assert.equal(setup.accepted,true)
 await page.selectOption('#host','near')
 await page.fill('#address','192.168.22.6')
 await page.fill('#connect','32000')
 await page.click('#nextAndroid')
 await page.fill('#port','32000')
 await page.fill('#pin','012345')
 await page.click('#pairAndroid')
 await page.waitForSelector('#alert:has-text("separate")')
 await page.fill('#port','34001')
 const android=await click('#pairAndroid','android')
 assert.equal(android.pair,34001)
 assert.equal(android.connect,32000)
 assert(!JSON.stringify(android).includes('012345'))
 assert.equal(Buffer.from(android.box.data,'base64').length,22)
 assert.equal(await page.inputValue('#pin'),'')
 await page.selectOption('#route','zt')
 assert.equal(await page.inputValue('#address'),'')
 await page.fill('#address','100.90.1.15')
 const reconnect=await click('#reconnect','reconnect')
 assert.equal(reconnect.overlay,true)
 assert.equal('box' in reconnect,false)
 desk.canReplace=false
 await page.reload()
 await page.waitForSelector('#testHint:has-text("Update the selected worker")')
 assert.equal(await page.isEnabled('#again'),false)
 await page.selectOption('#host','near')
 assert.equal(await page.inputValue('#method'),'test-wifi')
 await click('#test','test-wifi')
 await page.selectOption('#method','test')
 await click('#test','test')
 await change()
 assert.equal((await click('#pair','local-replace')).host,'near')
 desk.canReplace=true
 other.canForward=false
 state.attempt={action:'pair',host:'desk',near:'near',forward:true,phase:'failed',reason:'before-pin-closed',active:false}
 await page.reload()
 await page.waitForSelector('#hint:has-text("ended before a PIN")')
 await change()
 assert.equal(await page.isEnabled('#pair'),false)
 other.near=false
 await refresh()
 await page.waitForSelector('#nearHint:has-text("same network")')
 assert.equal(await page.isEnabled('#pair'),false)
 other.near=true
 other.canForward=true
 await refresh()
 await page.waitForFunction(()=>!document.querySelector('#pair').disabled)
 simulate=true
 const retry=await click('#pair','forward-replace')
 assert.notEqual(retry.id,replace.id)
 assert.notEqual(retry.wrap,replace.wrap)
 await page.waitForSelector('#phase:has-text("Ready on Wi-Fi")')
 assert.equal(await page.isEnabled('#android'),false)
 assert.equal(await page.isEnabled('#host'),false)
 assert.equal(await page.isVisible('#open'),false)
 assert.match(await page.textContent('#hint'),/192.168.22.5/)
 state.attempt.reason='wrong-source'
 await refresh()
 await page.waitForSelector('#hint:has-text("different address")')
 assert.equal(await page.isVisible('#open'),false)
 state.attempt.reason=null
 state.attempt.phase='code';state.attempt.code=true
 await refresh()
 await page.click('#open')
 await page.waitForSelector('#digits:has-text("012345")')
 assert.equal(await page.isVisible('#open'),false)
 state.attempt.phase='verifying'
 await refresh()
 await page.waitForSelector('#digits',{state:'hidden'})
 assert.equal(await page.textContent('#digits'),'')
 await page.click('#cancel')
 await page.waitForSelector('#phase:has-text("Attempt ended")')
 state.review=true
 state.attempt=null
 await refresh()
 await page.waitForSelector('#review')
 assert.equal(await page.isVisible('#test'),false)
 await page.click('#review')
 await page.waitForSelector('#test')
 desk.saved='locked'
 await refresh()
 await page.waitForSelector('#record:has-text("Unlock the saved pairing")')
 assert.equal(await page.isVisible('#again'),false)
 desk.enrolled=false;desk.online=false;desk.awaitingCode=true;other.enrolled=false;other.online=false
 await refresh()
 await page.waitForSelector('#first')
 await page.click('#first')
 await page.fill('#workerPin','123 456')
 await page.click('#lookup')
 await page.waitForSelector('#workerFingerprint:has-text("example")')
 assert.equal(desk.enrolled,false)
 await page.click('#confirmWorker')
 await page.waitForSelector('#summary:has-text("offline")')
 assert.equal(desk.enrolled,true)
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
 unauthorized=true
 await refresh()
 await page.waitForSelector('#health:has-text("Offline")')
 assert.equal(await page.isVisible('#ownerPanel'),false)
 assert.equal(await page.isEnabled('#enroll'),false)
 assert.deepEqual(errors,[])
})

for(const width of [320,1280])test('Independent named phone profiles at '+width+'px',{timeout:45000},async t=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM})
 t.after(()=>browser.close())
 const page=await browser.newPage({viewport:{width,height:820},colorScheme:'dark'})
 const errors=[],commands=[]
 page.on('pageerror',err=>errors.push(err.message))
 page.setDefaultTimeout(4500)
 const profiles=[{id:'ios',label:'iPhone',kind:'ios'},{id:'android',label:'Android',kind:'android'}]
 const phone={name:'iphone',ip:'10.77.0.4',lan:'192.168.22.3'}
 const tablet={address:'192.168.22.17',connect:33445,overlay:false}
 const other='ios-1234567890abcdef',droid='android-1234567890abcdef'
 const key=createECDH('prime256v1').generateKeys('base64')
 let active=null,work
 await page.route('**/*',async r=>{
   const url=new URL(r.request().url())
   assert.equal(url.origin,'https://dashboard.example')
   if(url.pathname!=='/api'){
     const path=url.pathname==='/'?'index.html':url.pathname.slice(1)
     const type={'index.html':'text/html','app.js':'text/javascript','style.css':'text/css'}[path]
     assert(type)
     return r.fulfill({contentType:type,body:readFileSync(new URL('../public/'+path,import.meta.url))})
   }
   const req=r.request().postDataJSON()
   if(req.action!=='status')commands.push(req)
   let selected=req.deviceId||'ios'
   if(req.action==='add-device'){
     if(profiles.some(p=>p.label===req.label))return r.fulfill({status:409,json:{error:'device-name'}})
     selected=req.kind==='ios'?other:droid
     if(selected===other)work={name:selected,ip:req.ip,lan:req.lan}
     profiles.push({id:selected,label:req.label,kind:req.kind})
   }
   if(req.action==='rename-device')profiles.find(p=>p.id===selected).label=req.label
   if(req.action==='local-pair')active={id:req.id,deviceId:selected,host:'mac',active:true,phase:'ready',ends:Date.now()+60000,action:req.action}
   if(req.action==='cancel')active=null
   if(active)selected=active.deviceId
   const mac={name:'mac',platform:'macos',enrolled:true,online:true,near:true,canLocal:true,canForward:true,canReplace:true,
     adb:true,wrap:key,multiPhone:true,saved:selected===other?'missing':'saved',android:selected==='android'?tablet:null}
   return r.fulfill({json:{profiles,selected,review:false,device:selected===other?work:phone,computers:[mac],attempt:active}})
 })
 await page.goto('https://dashboard.example')
 await page.click('#renameDevice')
 await page.fill('#nickname','Personal iPhone')
 await page.click('#deviceSave')
 await page.waitForSelector('#ios:has-text("Personal iPhone")')
 assert.equal(commands.at(-1).deviceId,'ios')
 await page.click('#addDevice')
 await page.fill('#nickname','Personal iPhone')
 await page.fill('#newIp','10.77.0.44')
 await page.fill('#newLan','192.168.22.44')
 await page.click('#deviceSave')
 await page.waitForSelector('#deviceError:has-text("unique")')
 await page.fill('#nickname','Work iPhone')
 await page.click('#deviceSave')
 await page.waitForSelector('#phoneTarget:has-text("Work iPhone")')
 assert.equal(await page.isVisible('#again'),false)
 assert.equal(await page.textContent('#phoneTarget'),'Work iPhone · 192.168.22.44')
 await page.click('#check')
 await page.click('#pair')
 await page.waitForSelector('#phase:has-text("Ready on Wi-Fi")')
 assert.equal(commands.at(-1).deviceId,other)
 assert.equal(await page.isEnabled('#ios'),false)
 assert.equal(await page.isEnabled('#renameDevice'),false)
 await page.click('#cancel')
 await page.waitForSelector('#check')
 assert.equal(commands.at(-1).deviceId,other)
 await page.click('#ios')
 await page.waitForSelector('#again')
 assert.equal(await page.textContent('#phoneTarget'),'Personal iPhone · 192.168.22.3')
 await page.click('#android')
 await page.waitForSelector('#address')
 assert.equal(await page.inputValue('#address'),tablet.address)
 await page.click('#nextAndroid')
 await page.fill('#pin','123456')
 await page.fill('#port','33444')
 await page.click('#addDevice')
 await page.fill('#nickname','Office tablet')
 assert.equal(await page.isVisible('#newIp'),false)
 await page.click('#deviceSave')
 await page.waitForSelector('#context:has-text("Office tablet")')
 assert.equal(await page.textContent('#device-'+droid+' .platform'),'Android')
 assert.equal(await page.locator('#renameDevice').evaluate(b=>{
   const range=document.createRange()
   range.selectNodeContents(b)
   return range.getClientRects().length
 }),1)
 assert.equal(await page.inputValue('#pin'),'')
 assert.equal(await page.inputValue('#port'),'')
 assert.equal(await page.inputValue('#address'),'')
 assert.equal(await page.inputValue('#connect'),'')
 await page.fill('#address','192.168.22.95')
 await page.fill('#connect','33002')
 await page.click('#reconnect')
 await page.waitForFunction(()=>!document.querySelector('#android').disabled)
 assert.equal(commands.at(-1).deviceId,droid)
 assert.equal(commands.at(-1).address,'192.168.22.95')
 await page.click('#android')
 await page.waitForSelector('#context:has-text("Android")')
 assert.equal(await page.inputValue('#address'),tablet.address)
 assert.equal(await page.inputValue('#connect'),String(tablet.connect))
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
 assert.deepEqual(errors,[])
})

for(const width of [320,1280])test('Add computer with both existing computers enrolled at '+width+'px',{timeout:30000},async t=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM})
 t.after(()=>browser.close())
 const page=await browser.newPage({viewport:{width,height:820},colorScheme:'dark'})
 const errors=[],commands=[]
 page.on('pageerror',err=>errors.push(err.message))
 page.setDefaultTimeout(4500)
 const state={computerLimit:32,selected:'ios',profiles:[{id:'ios',kind:'ios',label:'iPhone'},{id:'android',kind:'android',label:'Android'}],
   computers:['worker-one','worker-two'].map(name=>({name,enrolled:true,online:true,saved:'missing',canLocal:true,near:true})),
   review:false,device:{name:'phone',ip:'10.77.0.4',lan:'192.168.22.3'},attempt:null}
 await page.route('**/*',async r=>{
   const url=new URL(r.request().url())
   assert.equal(url.origin,'https://dashboard.example')
   if(url.pathname!=='/api'){
     const path=url.pathname==='/'?'index.html':url.pathname.slice(1)
     const type={'index.html':'text/html','app.js':'text/javascript','style.css':'text/css'}[path]
     assert(type)
     return r.fulfill({contentType:type,body:readFileSync(new URL('../public/'+path,import.meta.url))})
   }
   const req=r.request().postDataJSON()
   if(req.action!=='status')commands.push(req)
   if(req.action==='add-computer'){
     if(req.ip==='192.168.22.3')return r.fulfill({status:409,json:{error:'computer-address'}})
     state.computers.push({name:req.name,enrollmentIp:req.ip,managed:true,enrolled:false,online:false,awaitingCode:false})
   }
   if(req.action==='remove-computer')state.computers=state.computers.filter(c=>c.name!==req.name)
   if(req.action==='lookup'){
     state.computers.at(-1).awaitingCode=true
     return r.fulfill({json:{name:'studio-mac',ticket:'proof',fingerprint:'example',until:Date.now()+60000,platform:'macos'}})
   }
   if(req.action==='confirm')Object.assign(state.computers.at(-1),{awaitingCode:false,enrolled:true,online:true})
   return r.fulfill({json:state})
 })
 await page.goto('https://dashboard.example')
 await page.click('#enroll')
 await page.waitForSelector('#newComputer')
 await page.fill('#computerName','Studio Mac')
 await page.fill('#computerIp','192.168.22.3')
 await page.click('#saveComputer')
 await page.waitForSelector('#enrollError:has-text("private VPN")')
 assert.equal(await page.inputValue('#computerName'),'Studio Mac')
 await page.fill('#computerIp','10.77.0.8')
 await page.click('#saveComputer')
 await page.waitForSelector('#download')
 assert.equal(await page.inputValue('#target'),'studio-mac')
 assert.equal(state.computers.length,3)
 assert.equal(state.computers[2].enrolled,false)
 assert.equal(await page.evaluate(()=>document.querySelector('#modal').scrollWidth<=document.querySelector('#modal').clientWidth),true)
 await page.click('#close')
 await page.click('#enroll')
 await page.click('#newComputerButton')
 await page.fill('#computerName','temporary')
 await page.fill('#computerIp','10.77.0.9')
 await page.click('#saveComputer')
 await page.waitForSelector('#download')
 await page.click('#close')
 page.once('dialog',d=>d.accept())
 await page.locator('#peers .row').filter({hasText:'temporary'}).getByText('Remove').click()
 await page.waitForFunction(()=>document.querySelectorAll('#peers .row').length===3)
 await page.click('#enroll')
 await page.fill('#workerPin','123456')
 await page.click('#lookup')
 await page.waitForSelector('#workerFingerprint:has-text("example")')
 await page.click('#confirmWorker')
 await page.waitForFunction(()=>document.querySelectorAll('#host option').length===3)
 assert.equal(await page.inputValue('#host'),'studio-mac')
 assert.deepEqual(commands.map(c=>c.action),['add-computer','add-computer','add-computer','remove-computer','lookup','confirm'])
 assert.deepEqual(errors,[])
})
