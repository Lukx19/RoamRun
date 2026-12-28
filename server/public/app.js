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
const errors={busy:'Finish or review the previous attempt first.',offline:'The selected computer is offline.',denied:'Request refused. Check the current enrollment and try again.',
  'already-saved':'This worker already has a device record. Test it first.','no-nearby':'No other enrolled worker has a direct route to the Wi-Fi address.',
  'no-record':'No matching unencrypted local record.','no-adb':'Install Android SDK Platform Tools on the selected worker first.',
  'check-network':'Check the selected Wi-Fi or ZeroTier network.','check-address':'Check the phone’s private IPv4 address and connection port.',
  'check-ports':'Use two different current wireless debugging ports. Reopen the pairing sheet if its code expired.'}
const lost='Dashboard unavailable. Check your connection and sign in again.'
const alert=msg=>{text('alert',msg);show('alert',!!msg)}
let state,busy=false,reading=false,display=null,mode='ios',timer=0,stamp=0,inviteUntil=0,shownFingerprint='',owner=''
const worker=()=>state?.computers.find(r=>r.name===$('host').value)
const clearCode=()=>{clearTimeout(timer);text('digits','');show('digits',false);$('pin').value=''}
function clearInvite(){inviteUntil=0;$('invite').value='';show('invited',false);show('choose',true);shownFingerprint='';text('copy','Copy invitation')}
function privacy(){clearCode();if($('modal').open)$('modal').close();clearInvite()}
document.addEventListener('visibilitychange',()=>{if(document.hidden){clearCode()}else refresh()})
window.addEventListener('pagehide',()=>{privacy();display=null})
async function request(data){
 const r=await fetch('/api',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',referrerPolicy:'same-origin',headers:{'Content-Type':'application/json','X-RoamRun':'1'},body:JSON.stringify(data),signal:AbortSignal.timeout(6000)})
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
const records={missing:'No pairing saved on this computer',saved:'Pairing saved · test to verify reachability',blocked:'Record inaccessible',conflict:'Existing alias or address differs',locked:'Passphrase required locally',unknown:'Checking local record…'}
function controls(){
 const h=worker(),active=state?.attempt?.active
 const stop=busy||!state||active||state.review
 const available=!stop&&h?.online
 const candidates=state?.computers.filter(c=>c.online&&c.name!==h?.name&&c.near)??[]
 options('near',[['auto','Automatic'],...candidates.map(c=>[c.name,label(c.name)])])
 text('nearHint',candidates.length?'Local Wi-Fi route detected on '+candidates.map(c=>label(c.name)).join(', ')+'.':'No nearby computer detected. Check the iPhone’s Wi-Fi address.')
 const apple=mode==='ios', saved=apple&&h?.saved==='saved', ready=h?.online&&(apple?saved:h.adb)
 const phone=apple?label(state?.device?.name||'iphone'):'Android'
 const path=apple||$('route').value==='zt'?'ZeroTier':'Wi-Fi'
 text('device',phone);text('network',apple?'Device control':'Wireless debugging')
 text('from',h?label(h.name):'Computer');text('to',phone);text('transport',path)
 const verified=state?.attempt?.phase==='connected'&&state.attempt.host===h?.name&&apple===['pair','test'].includes(state.attempt.action)&&h?.online&&(!apple||saved)
 $('notice').className='info'+(verified?' verified':'');text('symbol',verified?'✓':'i')
 text('summary',!state?'Connecting…':!h?'Enroll a computer':!h.online?'Computer offline':verified?'Last connection verified':ready?(apple?'Pairing saved':'ADB available'):apple?'Set up device control':'ADB unavailable')
 text('record',!h?'Choose + to add a worker for this device.':!h.online?'Open the worker on '+label(h.name)+'.':apple?records[h.saved]:h.adb?'Use the ports shown under Wireless debugging.':'Install Android SDK Platform Tools on the selected computer.')
 $('transport').className=verified?'line verified':'line'
 for(const k of ['ios','android'])$(k).disabled=!!active
 $('enroll').disabled=busy||!state||active||!state.computers.some(r=>!r.enrolled)
 $('save').disabled=stop||!$('lan').value
 $('test').disabled=!available||h.saved!=='saved'
 $('pair').disabled=!available||!candidates.length||h.saved!=='missing'||$('lan').value!==state.device.lan
 $('pairAndroid').disabled=$('reconnect').disabled=!available||!h.adb
 for(const id of ['cancel','review','open','approve','issue'])$(id).disabled=busy
 if(h&&owner!==h.name){
   owner=h.name
   const a=h.android
   $('address').value=a?.address??'';$('connect').value=a?.connect??''
   $('route').value=a?.overlay?'zt':'wifi'
   clearCode();route()
 }
}
function route(){text('addrLabel',$('route').value==='zt'?'Android ZeroTier address':'Android Wi-Fi address')}
function enroll(name){
 clearInvite()
 options('target',state.computers.filter(c=>!c.enrolled).map(c=>[c.name,label(c.name)]))
 if(name)$('target').value=name
 if($('target').value)$('modal').showModal()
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
     top.append(make('strong',label(r.name)),make('span',r.online?'Online':r.enrolled?'Offline':r.pending?'Pending':'Not enrolled',r.online?'pill on':'pill'))
     row.append(top)
     if(r.platform)row.append(make('small',[r.platform,r.arch,r.revision?.slice(0,7),r.near?'Near iPhone':'',r.adb?'ADB':''].filter(Boolean).join(' · ')))
     const btn=make('button',r.enrolled?'Revoke':r.pending?'Review fingerprint':'Enroll','small secondary')
     btn.onclick=()=>{
       if(r.enrolled){if(confirm('Revoke '+label(r.name)+'? Its saved phone pairings stay on that computer.'))act('revoke',{name:r.name})}
       else if(r.pending){if(confirm('Does this match the fingerprint on '+label(r.name)+'?\n\n'+r.pending))act('approve',{name:r.name,fingerprint:r.pending})}
       else enroll(r.name)
     }
     row.append(btn)
     return row
   }))
 }
 const hosts=rows.filter(c=>c.enrolled).sort((a,b)=>Number(b.online)-Number(a.online))
 options('host',hosts.length?hosts.map(c=>[c.name,label(c.name)+(c.online?'':' · offline')]):[['','Enroll a computer first']])

 if(!$('lan').value&&document.activeElement!==$('lan'))$('lan').value=j.device.lan
 if(inviteUntil){
   const pending=rows.find(c=>c.name===$('target').value)?.pending
   if(inviteUntil<=Date.now()){clearInvite();$('modal').close();alert('Invitation expired. Create a new one.')}
   else{
     shownFingerprint=pending??''
     text('approval',pending?'Compare on the computer — '+pending:'Waiting for the worker…')
     show('approve',!!pending)
   }
 }
 const a=j.attempt
 if((!a||!a.active||display?.id!==a.id)&&display){clearCode();display=null}
 show('attempt',!!a||j.review)
 const phases={starting:'Starting workers',discovering:'Preparing discovery',ready:'Ready on Wi-Fi',contact:'Phone connected',checking:'Checking connection',code:'Pairing code',connected:'Connection verified',failed:'Could not complete',review:'Check both devices',expired:'Round expired',cancelled:'Round ended'}
 text('phase',j.review?'Check both devices':phases[a?.phase]||'')
 text('timer',a?.active?Math.max(0,Math.ceil((a.ends-Date.now())/1000))+'s remaining':'')
 let hint=a?label(a.host)+(a.near?' · Discovery via '+label(a.near):''):''
 if(j.review)hint=(a?.paired?'Android accepted the code. Check the connection port and reconnect. ':'')+'The result is uncertain. Check the phone and computer for a saved pairing before trying again.'
 else if(a?.phase==='ready')hint+=' · Choose the worker in Developer Mode.'
 else if(a?.phase==='connected')hint+=' · Direct connection succeeded.'
 else if(a?.phase==='failed')hint+=' · Check worker availability and device settings.'
 else if(a?.code&&!display)hint+=' · Open the original tab to see the code.'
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
 try{const j=await request({action:'status'});if(stamp===before){render(j);if($('alert').textContent===lost)alert('')}}
 catch{if(stamp===before){state=null;privacy();display=null;controls();$('health').className='pill';text('health','Offline');alert(lost)}}
 finally{reading=false}
}
async function act(action,extra={}){
 if(busy)return
 busy=true;stamp++;alert('');controls()
 try{
   const body={action,...extra}
   if(['pair','test','android','reconnect'].includes(action)){
     const h=worker()
     body.host=h.name;body.id=randomId()
     if(action==='pair'){
       const key=await generate()
       display={id:body.id,key:key.privateKey,secret:randomId()}
       body.claim=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(display.secret))),n=>n.toString(16).padStart(2,'0')).join('')
       body.wrap=await pub(key);body.near=$('near').value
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
   if(action==='invite'){
     inviteUntil=j.until;$('invite').value=j.invitation
     show('choose',false);show('invited',true);show('approve',false);text('approval','Waiting for the worker…')
   }else if(action==='open'){
     const key=display.key;display.key=null;show('open',false)
     const b=j.box,secret=await aes(body.id,key,b.pub)
     const v=new Uint8Array(await crypto.subtle.decrypt(alg(body.id,bytes(b.iv)),secret,bytes(b.data)))
     try{
       if(document.hidden||j.until<=Date.now()||v.length!==6||!v.every(n=>n>=48&&n<=57))throw Error('Code unavailable.')
       text('digits',new TextDecoder().decode(v));show('digits',true)
       timer=setTimeout(clearCode,Math.min(30000,j.until-Date.now()))
     }finally{v.fill(0)}
   }else{
     if(action==='approve')$('modal').close()
     render(j)
     if(body.host)$('attempt').scrollIntoView({block:'nearest'})
   }
 }catch(e){if($('modal').open)$('modal').close();alert(e.message||lost)}
 finally{busy=false;controls();refresh()}
}
$('enroll').onclick=()=>enroll()
$('close').onclick=()=>$('modal').close()
$('modal').onclose=clearInvite
$('issue').onclick=()=>act('invite',{name:$('target').value})
$('approve').onclick=()=>act('approve',{name:$('target').value,fingerprint:shownFingerprint})
$('copy').onclick=async()=>{try{await navigator.clipboard.writeText($('invite').value);text('copy','Copied')}catch{$('invite').select()}}
$('host').onchange=controls
$('route').onchange=()=>{route();$('address').value='';clearCode();controls()}
$('lan').oninput=controls
$('save').onclick=()=>act('lan',{lan:$('lan').value.trim()})
for(const id of ['ios','android'])$(id).onclick=()=>{
 mode=id;clearCode();controls()
 for(const k of ['ios','android'])$(k).setAttribute('aria-pressed',String(mode===k))
 show('apple',mode==='ios');show('droid',mode==='android')
}
for(const id of ['test','reconnect','pair','pairAndroid'])$(id).onclick=()=>act(id==='pairAndroid'?'android':id)
$('review').onclick=()=>act('review',{confirm:true})
$('cancel').onclick=()=>act('cancel',{id:state.attempt.id})
$('open').onclick=()=>act('open',{id:state.attempt.id,secret:display.secret})
controls();refresh();setInterval(refresh,2000)
