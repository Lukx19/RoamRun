const $=id=>document.getElementById(id)
const text=(id,value)=>{$(id).textContent=value}
const show=(id,yes)=>{$(id).hidden=!yes}
const make=(tag,content,cls='')=>{const el=document.createElement(tag);el.className=cls;el.textContent=content;return el}
const label=name=>name==='iphone'?'iPhone':name.replaceAll('-',' ')
const enc=new TextEncoder()
const b64=data=>btoa(String.fromCharCode(...new Uint8Array(data)))
const bytes=s=>Uint8Array.from(atob(s),x=>x.charCodeAt(0))
const randomId=()=>crypto.randomUUID().replaceAll('-','')
const ecdh={name:'ECDH',namedCurve:'P-256'}
const generate=()=>crypto.subtle.generateKey(ecdh,false,['deriveBits'])
const pub=async k=>b64(await crypto.subtle.exportKey('raw',k.publicKey))
async function aes(id,local,remote){
  const publicKey=await crypto.subtle.importKey('raw',bytes(remote),ecdh,false,[])
  const shared=await crypto.subtle.deriveBits({name:'ECDH',public:publicKey},local,256)
  const base=await crypto.subtle.importKey('raw',shared,'HKDF',false,['deriveKey'])
  new Uint8Array(shared).fill(0)
  return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:enc.encode(id),info:enc.encode('roamrun-code-v1')},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}
const alg=(id,iv)=>({name:'AES-GCM',additionalData:enc.encode(id),iv})
async function encrypt(id,remote,digits){
  const k=await generate(),iv=crypto.getRandomValues(new Uint8Array(12))
  const key=await aes(id,k.privateKey,remote)
  try{return {pub:await pub(k),iv:b64(iv),data:b64(await crypto.subtle.encrypt(alg(id,iv),key,digits))}}
  finally{digits.fill(0)}
}
const errors={'invalid-code':'Invalid or expired PIN. Check the worker screen.','rate-limited':'Too many incorrect codes. Wait five minutes and reopen the installer.',busy:'Finish or review the previous attempt first.',offline:'The selected computer is offline.',denied:'Request refused. Check the current enrollment and try again.',
  'already-saved':'A pairing was saved. Check the selected computer and use Replace pairing.','no-nearby':'No other enrolled worker has a direct route to the Wi-Fi address.',
  'no-record':'No matching unencrypted local record.','no-adb':'Install Android SDK Platform Tools on the selected worker first.',
  'check-network':'Check the selected Wi-Fi or VPN network.','check-address':'Check the phone’s private IPv4 address and connection port.',
  'check-ports':'Use two different current wireless debugging ports. Reopen the pairing sheet if its code expired.'}
const lost='Dashboard unavailable. Check your connection and sign in again.'
const alert=msg=>{text('alert',msg);show('alert',!!msg)}
let state,busy=false,reading=false,display=null,mode='ios',timer=0,stamp=0,owner=''
const worker=()=>state?.computers.find(r=>r.name===$('host').value)
const clearCode=()=>{clearTimeout(timer);text('digits','');show('digits',false);$('pin').value=''}
function privacy(){clearCode();if($('modal').open)$('modal').close();resetPreview()}
document.addEventListener('visibilitychange',()=>{if(document.hidden){clearCode()}else refresh()})
window.addEventListener('pagehide',()=>{privacy();display=null})
async function request(data){
 const r=await fetch('/api',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',referrerPolicy:'same-origin',headers:{'Content-Type':'application/json','X-RoamRun':'1'},body:JSON.stringify(data),signal:AbortSignal.timeout(6000)})
 if(r.status===401||r.status===403){privacy();display=null;throw Error(lost)}
 const j=await r.json()
 if(!r.ok)throw Error(errors[j.error]||lost)
 return j
}
function options(id,values){
 const el=$(id),key=JSON.stringify(values)
 if(el.dataset.key===key)return
 const prev=el.value
 el.replaceChildren(...values.map(([value,name])=>new Option(name,value)))
 if(values.some(([v])=>v===prev))el.value=prev
 el.dataset.key=key
}
const records={missing:'No pairing saved on this computer',saved:'Test the connection or choose Replace pairing below. A nearby computer only helps with pairing.',blocked:'Record inaccessible',conflict:'Existing alias or address differs',locked:'Passphrase required locally',unknown:'Checking local record…'}
const appleAction=a=>['pair','local-pair','test','test-wifi'].includes(a?.action)
function controls(){
 const h=worker(),active=state?.attempt?.active
 const stop=busy||!state||active||state.review
 const available=!stop&&h?.online
 const candidates=state?.computers.filter(c=>c.online&&c.name!==h?.name&&c.near)??[]
 const local=!!(h?.online&&h.near&&h.canLocal)
 const choices=candidates.map(c=>[c.name,label(c.name)])
 if(local)choices.unshift([':self','This computer · Wi-Fi'])
 if(!choices.length)choices.push(['','No discovery computer available'])
 if(owner!==h?.name){$('near').value='';delete $('near').dataset.key;$('terms').checked=false}
 options('near',choices)
 const here=$('near').value===':self'
 const forward=!!(h?.canForward&&candidates.find(c=>c.name===$('near').value)?.canForward)
 const changed=$('lan').value!==state?.device.lan
 text('nearHint',changed?'Update the Wi-Fi address to check available computers.':
   here?'This computer will advertise on Wi-Fi and accept only the configured phone during pairing.':
   forward?label($('near').value)+' accepts the configured iPhone on Wi-Fi only for this attempt. '+label(h.name)+' receives the pairing through the coordinator and saves it locally.':
   candidates.length?'Update both workers to use Wi-Fi forwarding.':
   h?.near&&!h.canLocal?'Update the selected worker to pair directly on Wi-Fi.':'Check the iPhone’s Wi-Fi address and keep a worker on the same network.')
 const apple=mode==='ios', saved=apple&&h?.saved==='saved', ready=h?.online&&(apple?saved:h.adb)
 const phone=apple?label(state?.device?.name||'iphone'):'Android'
 const a=state?.attempt
 const relevant=!!a&&a.host===h?.name&&apple===appleAction(a)
 show('attempt',!!(state?.review||active||relevant))
 const localAttempt=relevant&&['test-wifi','local-pair'].includes(a.action)
 const path=apple?(localAttempt||(!relevant&&here)?'Wi-Fi':'VPN'):$('route').value==='zt'?'VPN':'Wi-Fi'
 text('device',phone);text('network',apple?'Device control':'Wireless debugging')
 text('from',h?label(h.name):'Computer');text('to',phone);text('transport',path)
 const verified=relevant&&a.phase==='connected'&&h?.online&&(!apple||saved)
 $('notice').className='info'+(verified?' verified':'');text('symbol',verified?'✓':'i')
 text('summary',!state?'Connecting…':!h?'Enroll a computer':!h.online?'Computer offline':verified?'Last connection verified':ready?(apple?'Pairing saved':'ADB available'):apple?'Set up device control':'ADB unavailable')
 text('record',!h?'Choose + to add a worker for this device.':!h.online?'Open the worker on '+label(h.name)+'.':apple?records[h.saved]:h.adb?'Use the ports shown under Wireless debugging.':h.canInstall?'Set up ADB below before requesting a phone code.':'Update the worker or install Android SDK Platform Tools on the selected computer.')
 $('transport').className=verified?'line verified':'line'
 for(const k of ['ios','android'])$(k).disabled=!!active
 $('enroll').disabled=busy||!state||active||!state.computers.some(r=>!r.enrolled)
 $('save').disabled=stop||!$('lan').value
 $('test').disabled=!available||h.saved!=='saved'
 show('wifiTest',local&&saved)
 $('wifiTest').disabled=!available||!local||!saved||changed
 $('host').disabled=$('near').disabled=$('lan').disabled=!!stop
 const reason=state?.review?'Check both devices before starting another round.':active?'Finish the current operation first.':
   !h?.online?'Choose an online computer.':changed?'Save the updated Wi-Fi address first.':
   !choices[0][0]?'A discovery computer is required.':!here&&!forward?'Update both workers to use Wi-Fi forwarding.':saved&&!h.canReplace?'Update the selected worker to replace a pairing.':
   !saved&&h.saved!=='missing'?(records[h.saved]||'Checking the local record…'):''
 text('setupTitle',saved?'Replace pairing':'Pair an iPhone')
 text('pairHint',reason||(saved?'The old record stays on '+label(h.name)+' until the new connection is verified. A local backup is kept. The phone can replace its trust during pairing.':''))
 text('pair',saved?'Replace pairing':here?'Start Wi-Fi pairing':'Start iPhone pairing')
 $('pair').disabled=!available||!!reason
 show('tools',!!h?.canInstall&&!h.adb)
 $('install').disabled=!available||!h.canInstall||h.adb||!$('terms').checked
 $('pairAndroid').disabled=$('reconnect').disabled=!available||!h.adb
 for(const id of ['cancel','review','open'])$(id).disabled=busy
 if(h&&owner!==h.name){
   owner=h.name
   const a=h.android
   $('address').value=a?.address??'';$('connect').value=a?.connect??''
   $('route').value=a?.overlay?'zt':'wifi'
   clearCode();route()
 }
}
function route(){text('addrLabel',$('route').value==='zt'?'Android VPN address':'Android Wi-Fi address')}
function enroll(name){
 resetPreview();$('getInstaller').open=!!name
 options('target',state.computers.filter(c=>!c.enrolled).map(c=>[c.name,label(c.name)]))
 if(name)$('target').value=name
 if($('target').value){$('modal').showModal();if(!name)$('workerPin').focus()}else alert('No computer is available for enrollment.')
}
function render(j){
 state=j
 text('health','Private · Online');$('health').className='pill on'
 const rows=j.computers
 text('count',rows.filter(r=>r.online).length+' online')
 const list=$('peers')
 const key=JSON.stringify(rows.map(({last,wrap,...rest})=>rest))
 if(key!==list.dataset.key){
   list.dataset.key=key
   list.replaceChildren(...rows.map(r=>{
     const row=make('div','','row'),top=make('div','','bar')
     top.append(make('strong',label(r.name)),make('span',r.online?'Online':r.enrolled?'Offline':r.awaitingCode?'Pending':'Not enrolled',r.online?'pill on':'pill'))
     row.append(top)
     if(r.platform)row.append(make('small',[r.platform,r.arch,r.revision?.slice(0,7),r.near?'Near iPhone':'',r.adb?'ADB':''].filter(Boolean).join(' · ')))
     const btn=make('button',r.enrolled?'Revoke':r.awaitingCode?'Enter PIN':'Enroll','small secondary')
     btn.onclick=()=>{
       if(r.enrolled){if(confirm('Revoke '+label(r.name)+'? Its saved phone pairings stay on that computer.'))act('revoke',{name:r.name})}
       else enroll(r.awaitingCode?undefined:r.name)
     }
     row.append(btn)
     return row
   }))
 }
 const hosts=rows.filter(c=>c.enrolled).sort((a,b)=>Number(b.online)-Number(a.online))
 options('host',hosts.length?hosts.map(c=>[c.name,label(c.name)+(c.online?'':' · offline')]):[['','Enroll a computer first']])

 if(!$('lan').value&&document.activeElement!==$('lan'))$('lan').value=j.device.lan
 const a=j.attempt
 if((!a||!a.active||display?.id!==a.id)&&display){clearCode();display=null}

 const failures={
   'wrong-source':'A connection came from another address. Check the iPhone’s current Wi-Fi address. Still waiting for the configured phone.',
   'listener-failed':'The nearby computer could not listen on its Wi-Fi address. Check its local connection.',
   'route-failed':'The Wi-Fi or VPN route changed. Check both connections and try again.',
   'bonjour-failed':'Bonjour registration failed. Allow Local Network access on the nearby computer and try again.',
   'relay-failed':'The nearby computer could not reach the pairing relay. Check its VPN connection.',
   'before-pin-closed':'The iPhone connection ended before a PIN was generated. Reopen Developer Mode and start a fresh attempt.',
   'before-pin-timeout':'The phone connected but did not request a PIN in time. Reopen Developer Mode and try again.',
   'display-failed':'The worker could not protect the PIN for this tab.',
   'verify-failed':'The worker could not verify and save the new pairing. Check the direct connection.'
 }
 const phases={verifying:'Verifying new pairing',installing:'Downloading Android tools',installed:'ADB installed',starting:'Starting workers',discovering:'Preparing discovery',ready:'Ready on Wi-Fi',contact:'Waiting for the iPhone to request a PIN',checking:'Checking connection',code:'Pairing code',connected:'Connection verified',failed:'Could not complete',review:'Check both devices',expired:'Round expired',cancelled:'Round ended'}
 const testFailed=a?.phase==='failed'&&['test','test-wifi'].includes(a.action)
 text('phase',j.review?'Check both devices':testFailed?(a.action==='test'?'VPN connection test failed':'Wi-Fi connection test failed'):phases[a?.phase]||'')
 text('timer',a?.active?Math.max(0,Math.ceil((a.ends-Date.now())/1000))+'s remaining':'')
 let hint=a?label(a.host)+(a.near?(a.forward?' · Wi-Fi via ':' · Discovery via ')+label(a.near):''):''
 if(j.review)hint=(failures[a?.reason]?failures[a.reason]+' ':'')+(a?.paired?'Android accepted the code. Check the connection port and reconnect. ':'')+'The result is uncertain. Check the phone and computer for a saved pairing before trying again.'
 else if(failures[a?.reason])hint+=' · '+failures[a.reason]
 else if(a?.phase==='contact')hint+=' · Keep Developer Mode open. A connection alone does not generate a code.'
 else if(a?.phase==='ready')hint+=' · Choose the worker in Developer Mode.'
 else if(a?.phase==='connected')hint+=' · Direct connection succeeded.'
 else if(testFailed)hint+=a.action==='test'?' · Unlock the iPhone and check its VPN. This test connects directly. To start fresh, use Replace pairing.':' · Check the phone’s Wi-Fi address, unlock it and try again.'
 else if(a?.phase==='failed'&&a.action==='install-adb')hint+=' · Check access to Google’s download server and available disk space.'
 else if(a?.phase==='failed')hint+=' · Check worker availability and device settings.'
 else if(a?.code&&display?.key)hint+=' · Select Show code once, then enter it on the iPhone.'
 else if(a?.code&&!display)hint+=' · Only the original tab can show the code. Reloading loses the key.'
 else if(a?.phase==='code'&&!a.code)hint+=' · Code consumed or expired.'
 text('hint',hint)
 show('open',!!a?.code&&display?.id===a?.id&&!!display?.key)
 show('cancel',!!a?.active);show('review',j.review)
 controls()
}
async function refresh(){
 if(reading||busy||document.hidden)return
 reading=true
 const before=stamp
 try{const j=await request({action:'status'});if(stamp===before){render(j);updatePreview();showScanned();if($('alert').textContent===lost)alert('')}}
 catch{if(stamp===before){state=null;privacy();show('open',false);controls();$('health').className='pill';text('health','Offline');alert(lost)}}
 finally{reading=false}
}
async function act(action,extra={}){
 if(busy)return
 busy=true;stamp++;alert('');controls()
 try{
   const body={action,...extra}
   const pairing=['forward','forward-replace','local-pair','local-replace'].includes(action)
   if(pairing||['test','test-wifi','install-adb','android','reconnect'].includes(action)){
     const h=worker()
     body.host=h.name;body.id=randomId()
     if(pairing){
       body.near=action.startsWith('local-')?h.name:$('near').value
       const key=await generate()
       display={id:body.id,key:key.privateKey,secret:randomId()}
       body.claim=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(display.secret))),n=>n.toString(16).padStart(2,'0')).join('')
       body.wrap=await pub(key)
     }
     if(action==='android'||action==='reconnect'){
       Object.assign(body,{address:$('address').value.trim(),overlay:$('route').value==='zt',connect:Number($('connect').value)})
       if(action==='android'){
         if(!/^\d{6}$/.test($('pin').value))throw Error('Enter the six digits displayed on Android.')
         const digits=enc.encode($('pin').value);$('pin').value=''
         body.pair=Number($('port').value);body.wrap=h.wrap;body.box=await encrypt(body.id,h.wrap,digits)
       }
     }
   }
   const j=await request(body)
   if(action==='open'){
     const key=display.key;display.key=null;show('open',false)
     const b=j.box,secret=await aes(body.id,key,b.pub)
     const v=new Uint8Array(await crypto.subtle.decrypt(alg(body.id,bytes(b.iv)),secret,bytes(b.data)))
     try{
       if(document.hidden||j.until<=Date.now()||v.length!==6||!v.every(n=>n>=48&&n<=57))throw Error('Code unavailable.')
       text('digits',new TextDecoder().decode(v));show('digits',true)
       timer=setTimeout(clearCode,Math.min(30000,j.until-Date.now()))
     }finally{v.fill(0)}
   }else{
     if(action==='confirm')$('modal').close()
     render(j)
     if(body.host)$('attempt').scrollIntoView({block:'nearest'})
   }
 }catch(e){if($('modal').open)$('modal').close();alert(e.message||lost)}
 finally{busy=false;controls();refresh()}
}
// The QR fragment stays in the browser. Scanning never approves a worker.
let scanned='',ticket=null,generation=0
function takeFragment(){
 const match=/^#enroll=(\d{6})$/.exec(location.hash)
 if(location.hash.startsWith('#enroll='))history.replaceState(null,'',location.pathname)
 scanned=match?.[1]||''
}
function showScanned(){
 if(!scanned||!state||state.attempt?.active)return
 const code=scanned;scanned=''
 enroll()
 if($('modal').open){$('workerPin').value=code;lookupCode()}
}
takeFragment()
window.addEventListener('hashchange',()=>{takeFragment();showScanned()})
function resetPreview(){
 generation++;ticket=null
 $('workerPin').value=''
 text('workerFingerprint','');text('workerName','');text('workerPlatform','')
 show('preview',false);show('choose',true);show('enrollError',false)
 $('lookup').disabled=false;$('confirmWorker').disabled=false
}
function enrollmentError(message){text('enrollError',message);show('enrollError',true)}
function updatePreview(){
 if(!ticket)return
 const remaining=Math.ceil((ticket.until-Date.now())/1000)
 if(remaining<=0||!state?.computers.some(r=>r.name===ticket.name&&r.awaitingCode)){
   resetPreview();enrollmentError('Code expired or worker disconnected. Check the computer.');return
 }
 text('workerExpiry','Expires in '+remaining+' seconds')
}
async function lookupCode(){
 const pin=$('workerPin').value.replace(/\s/g,'')
 resetPreview()
 if(!/^\d{6}$/.test(pin))return enrollmentError('Enter the six digits on the worker screen.')
 const current=generation
 $('lookup').disabled=true
 try{
    const j=await request({action:'lookup',pin})
    if(current!==generation||!$('modal').open)return
    ticket=j
    text('workerName',label(j.name));text('workerPlatform',j.platform)
    text('workerFingerprint',j.fingerprint)
    show('preview',true);show('choose',false)
 }catch(e){if(current===generation)enrollmentError(e.message)}
 finally{if(current===generation)$('lookup').disabled=false}
}
$('lookupForm').onsubmit=e=>{e.preventDefault();lookupCode()}
$('back').onclick=()=>{resetPreview();$('workerPin').focus()}
$('confirmWorker').onclick=async()=>{
 if(!ticket||busy||ticket.until<=Date.now())return
 const {name,ticket:proof}=ticket
 $('confirmWorker').disabled=true
 await act('confirm',{name,ticket:proof})
}
function instructions(){
 const windows=$('platform').value==='windows-x64'
 text('installHelp','Extract the ZIP on the selected computer and run '+(windows?'Install RoamRun.cmd':'worker-mac.command')+'. Keep the window open until you approve it. This package contains private network settings.')
}
$('platform').onchange=instructions
instructions()
$('download').onclick=async()=>{
 const name=$('target').value,target=$('platform').value
 const current=generation
 $('download').disabled=true;show('enrollError',false)
 text('download','Preparing installer…')
 try{
    const r=await fetch('/installer',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',referrerPolicy:'same-origin',
      headers:{'Content-Type':'application/json','X-RoamRun':'1'},body:JSON.stringify({name,target}),signal:AbortSignal.timeout(60000)})
    if(!r.ok||!r.headers.get('content-type')?.startsWith('application/zip'))throw Error()
    const blob=await r.blob()
    if(current!==generation)return
    const a=make('a','Download')
    a.href=URL.createObjectURL(blob);a.download='RoamRun-'+name+'-'+target+'.zip'
    document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),60000)
 }catch{if(current===generation)enrollmentError('Package unavailable. Check your sign-in and the worker files on the server.')}
 finally{$('download').disabled=false;text('download','Download private installer')}
}

$('enroll').onclick=()=>enroll()
$('close').onclick=()=>$('modal').close()
$('modal').onclose=resetPreview
$('host').onchange=controls
$('route').onchange=()=>{route();$('address').value='';clearCode();controls()}
$('lan').oninput=controls
$('save').onclick=()=>act('lan',{lan:$('lan').value.trim()})
for(const id of ['ios','android'])$(id).onclick=()=>{
 mode=id;clearCode();controls()
 for(const k of ['ios','android'])$(k).setAttribute('aria-pressed',String(mode===k))
 show('apple',mode==='ios');show('droid',mode==='android')
}
$('near').onchange=controls
$('terms').onchange=controls
$('install').onclick=()=>act('install-adb',{accepted:$('terms').checked})
$('wifiTest').onclick=()=>act('test-wifi')
$('pair').onclick=()=>{
 const action=worker()?.saved==='saved'?'replace':'pair'
 act($('near').value===':self'?'local-'+action:action==='replace'?'forward-replace':'forward')
}
for(const id of ['test','reconnect','pairAndroid'])$(id).onclick=()=>act(id==='pairAndroid'?'android':id)
$('review').onclick=()=>act('review',{confirm:true})
$('cancel').onclick=()=>act('cancel',{id:state.attempt.id})
$('open').onclick=()=>act('open',{id:state.attempt.id,secret:display.secret})
controls();refresh();setInterval(refresh,2000)
