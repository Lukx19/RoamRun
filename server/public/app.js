const $=id=>document.getElementById(id)
const text=(id,value)=>{if($(id).textContent!==value)$(id).textContent=value}
// Apply visibility once per render so polling never blurs fields being edited.
let visibility=null
const show=(id,yes)=>{
 if(visibility)visibility.set(id,!!yes)
 else $(id).hidden=!yes
}
const make=(tag,content,cls='')=>{const el=document.createElement(tag);el.className=cls;el.textContent=content;return el}
const label=name=>name==='iphone'?'iPhone':name.replaceAll('-',' ')
const profile=()=>state?.profiles?.find(d=>d.id===selected)
const targetName=()=>profile()?.label||label(state.device.name||'iphone')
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
const errors={
  'computer-name':'Choose a unique computer name. Start with a letter and use letters, numbers or hyphens.',
  'computer-address':'Use a unique private VPN IPv4 address. Check the addresses of other computers and phones.',
  'computer-limit':'The server supports up to 32 computers.',
  'device-name':'Choose a unique, short device name with letters and numbers.',
  'device-address':'Use distinct private addresses. Check the VPN range and other device profiles.',
  'device-limit':'This server supports eight profiles of each type.',
  'unknown-device':'The device profile is unavailable. Reload the dashboard.',
  'worker-profile':'Wait for the updated worker to report this phone’s status.',
  'invalid-code':'Invalid or expired PIN. Check the worker screen.','rate-limited':'Too many incorrect codes. Wait five minutes and reopen the installer.',busy:'Finish or review the previous attempt first.',offline:'The selected computer is offline.',denied:'Request refused. Check the current enrollment and try again.',
  'already-saved':'A pairing was saved. Check the selected computer and choose Pair again.','no-nearby':'No other enrolled worker has a direct route to the Wi-Fi address.',
  'no-record':'No matching unencrypted local record.','no-adb':'Install Android SDK Platform Tools on the selected worker first.',
  'check-network':'Check the selected Wi-Fi or VPN network.','check-address':'Check the phone’s private IPv4 address and connection port.',
  'check-ports':'Use two different current wireless debugging ports. Reopen the pairing sheet if its code expired.'}
const lost='Dashboard unavailable. Check your connection and sign in again.'
const alert=msg=>{text('alert',msg);show('alert',!!msg)}
let selected='ios',editing=null
let state,busy=false,reading=false,display=null,mode='ios',timer=0,stamp=0,owner='',page='home',expectedRecord=null,lanDirty=false
const worker=()=>state?.computers.find(r=>r.name===$('host').value)
const clearCode=()=>{clearTimeout(timer);text('digits','');show('digits',false);$('pin').value=''}
function privacy(){if($('deviceDialog').open)$('deviceDialog').close();clearCode();$('port').value='';$('terms').checked=false;if($('modal').open)$('modal').close();resetPreview()}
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
function availableComputers(){
 return state.computers.filter(c=>!c.enrolled)
}
function computerStep(create,name){
 resetPreview()
 const available=availableComputers()
 const atLimit=state.computers.length>=state.computerLimit
 show('newComputer',create&&!atLimit)
 show('computerLimit',create&&atLimit)
 show('existingComputer',!!available.length)
 show('choose',!create)
 show('newComputerButton',!atLimit)
 text('computerTitle',create?'Add computer':'Enroll computer')
 if(create){
   text('computerLimit','All '+state.computers.length+' computer places are in use. Remove an unused dashboard entry to make room.')
   if(!atLimit)$('computerName').focus()
   return
 }
 options('target',available.map(c=>[c.name,label(c.name)+(c.enrollmentIp?' · '+c.enrollmentIp:'')]))
 if(name)$('target').value=name
 $('getInstaller').open=!!name
 if(name)$('platform').focus()
 else $('workerPin').focus()
}
function enroll(name){
 if(!state||busy||state.review||state.attempt?.active)return
 clearCode()
 $('newComputer').reset()
 if(!$('modal').open)$('modal').showModal()
 computerStep(!availableComputers().length,name)
}
$('newComputerButton').onclick=()=>computerStep(true)
$('existingComputer').onclick=()=>computerStep(false)
$('newComputer').onsubmit=e=>{
 e.preventDefault()
 const name=$('computerName').value.trim().toLowerCase().replace(/ +/g,'-')
 if(!/^[a-z][a-z0-9-]{0,47}$/.test(name))return enrollmentError('Start with a letter. Use letters, numbers, spaces or hyphens.')
 act('add-computer',{name,ip:$('computerIp').value.trim()})
}
async function refresh(){
 if(reading||busy||document.hidden)return
 reading=true
 const before=stamp
 try{const j=await request(state?.profiles||selected!=='ios'?{action:'status',deviceId:selected}:{action:'status'});if(stamp===before){render(j);updatePreview();showScanned();if($('alert').textContent===lost)alert('')}}
 catch{if(stamp===before){state=null;privacy();show('open',false);controls();$('health').className='pill';text('health','Offline');alert(lost)}}
 finally{reading=false}
}
async function act(action,extra={}){
 if(busy||!state)return
 busy=true;stamp++;alert('');controls()
 try{
   const body={action,...extra}
   if(state.profiles&&!['add-device','confirm','revoke'].includes(action))body.deviceId=selected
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
       if(document.hidden||display?.id!==body.id||j.until<=Date.now()||v.length!==6||!v.every(n=>n>=48&&n<=57))throw Error('Code unavailable.')
       text('digits',new TextDecoder().decode(v));show('digits',true)
       timer=setTimeout(clearCode,Math.min(30000,j.until-Date.now()))
     }finally{v.fill(0)}
   }else{
     if(action==='confirm')$('modal').close()
     if(action==='add-device'||action==='rename-device')$('deviceDialog').close()
     if(action==='lan'){
       lanDirty=false
       if(page==='address')resetFlow()
     }
     if(body.host||action==='review'||action==='cancel')resetFlow()
     if(['confirm','revoke'].includes(action)&&state.profiles&&selected!=='ios'){
       render(await request({action:'status',deviceId:selected}))
     }else render(j)
     if(action==='add-computer'&&$('modal').open){
       $('newComputer').reset()
       computerStep(false,body.name)
     }
     if(action==='confirm'){ $('host').value=body.name; controls() }
     if(body.host||action==='review')focusStep()
   }
 }catch(e){
   if($('deviceDialog').open&&e.message!==lost){
     text('deviceError',e.message||lost);show('deviceError',true);return
   }
   if($('modal').open&&e.message!==lost){
     if(action==='confirm')resetPreview()
     enrollmentError(e.message||lost)
     return
   }
   if($('modal').open)$('modal').close()
   if(e.message===lost){state=null;privacy();display=null;text('health','Offline');$('health').className='pill'}
   alert(e.message||lost)
 }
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
 if(!scanned||!state||state.attempt?.active||state.review)return
 const code=scanned;scanned=''
 enroll()
 if($('modal').open&&!$('choose').hidden){$('workerPin').value=code;lookupCode()}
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
 text('joinHelp','Download the installer below or use an installed worker to join this dashboard. Then enter the PIN above.')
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
$('modal').onclose=()=>{resetPreview();$('newComputer').reset()}

const records={
 blocked:'The worker cannot read this pairing. Check file access on the computer.',
 conflict:'The saved name or address differs. Check the device on the computer before continuing.',
 locked:'Unlock the saved pairing locally on the computer.',
 unknown:'Waiting for the worker to check its saved pairing.'
}
const failures={
 'wrong-source':'A different address connected. Check the iPhone’s Wi-Fi address. Still waiting for the configured phone.',
 'listener-failed':'The nearby computer could not listen on Wi-Fi. Check its local network connection.',
 'route-failed':'The Wi-Fi or VPN route changed. Check both connections.',
 'bonjour-failed':'Allow Local Network access on the nearby computer and check Bonjour.',
 'relay-failed':'The nearby computer could not reach the coordinator. Check its VPN.',
 'before-pin-closed':'The connection ended before a PIN was generated. Reopen Developer Mode and check incoming connections on the nearby computer.',
 'before-pin-timeout':'The phone did not request a PIN in time. Reopen Developer Mode and check the nearby computer’s firewall.',
 'display-failed':'The worker could not protect the PIN for this tab.',
 'verify-failed':'Verification failed. Check whether each device kept the pairing.'
}
const phases={
 starting:'Starting workers',discovering:'Preparing discovery',ready:'Ready on Wi-Fi',
 contact:'Waiting for the iPhone to request a PIN',code:'Pairing code',verifying:'Verifying new pairing',
 checking:'Checking connection',connected:'Connection verified',installing:'Downloading Android tools',
 installed:'ADB installed',cancelled:'Attempt ended',expired:'Attempt expired',failed:'Could not complete'
}
const appleAction=a=>['pair','local-pair','test','test-wifi'].includes(a?.action)
function resetFlow(){
 page='home'
 expectedRecord=null
 clearCode()
 $('port').value=''
 $('terms').checked=false
}
function focusStep(){
 $('summary').focus({preventScroll:true})
 $('summary').scrollIntoView({block:'nearest'})
}
function navigate(next){
 clearCode()
 $('port').value=''
 page=next
 alert('')
 controls()
 focusStep()
}
function heading(title,body,step=0,total=4){
 text('summary',title)
 text('record',body)
 show('progress',!!step)
 if(step){
   text('step','Step '+step+' of '+total)
   $('meter').max=total
   $('meter').value=step
 }
}
function selectComputer(h){
 resetFlow()
 owner=h?.name||''
 const last=h?.android
 $('address').value=last?.address||''
 $('connect').value=last?.connect||''
 $('route').value=last?.overlay?'zt':'wifi'
 for(const id of ['near','method']){
   $(id).value=''
   delete $(id).dataset.key
 }
 lanDirty=false
 $('lan').value=state.device.lan
}
function nearby(h){
 const local=h.near&&h.canLocal
 const helpers=state.computers.filter(c=>c.enrolled&&c.online&&c.name!==h.name&&c.near)
 const choices=helpers.filter(c=>c.canForward&&h.canForward).map(c=>[c.name,label(c.name)])
 if(local)choices.unshift([':self','This computer · Wi-Fi'])
 options('near',choices.length?choices:[['','No compatible computer available']])
 const here=$('near').value===':self'
 const helper=here?h:helpers.find(c=>c.name===$('near').value)
 const changed=$('lan').value.trim()!==state.device.lan
 const reason=changed?'Save the updated address to check available computers.':
   helper?'':h.near&&!h.canLocal?'Update this worker for direct Wi-Fi pairing.':
   helpers.length?'Update both workers for remote pairing.':
   'Confirm the iPhone’s Wi-Fi address and start a worker on the same network.'
 const name=label(h.name)
 const how=reason||(here?name+' will pair directly on Wi-Fi. No helper is needed.':
   label(helper.name)+' helps the iPhone find '+name+' and forwards the pairing connection during setup only.')
 text('plan',changed?'Review the phone’s Wi-Fi address in the next step.':how)
 text('nearHint',how)
 text('via',helper?(here?'Direct Wi-Fi':label(helper.name)+' · helps once'):'Check Wi-Fi')
 text('after',helper?(here?'Direct Wi-Fi':'Direct VPN'):'Depends on route')
 show('save',changed)
 $('save').disabled=busy||!$('lan').value.trim()
 $('near').disabled=busy||changed||!choices.length
 $('pair').disabled=busy||!!reason
 text('pairHint',reason?'':'Keep this tab visible on a second screen. The nearby worker listens temporarily for this iPhone only.')
 text('pair',expectedRecord==='saved'?'Start pairing again':here?'Start Wi-Fi pairing':'Start iPhone pairing')
}
function iphone(h){
 const name=label(h.name),saved=h.saved==='saved'
 show('apple',true)
 show('targetRow',true)
 text('phoneTarget',targetName()+' · '+state.device.lan)
 text('identityHelp','Check this address on '+targetName()+(state.device.ip?' (VPN '+state.device.ip+')':'')+'. Update it only for this phone. Other iPhones may see the offer too.')
 if(expectedRecord!==null&&expectedRecord!==h.saved){
   resetFlow()
   alert('The saved pairing changed. Check its current status before continuing.')
 }
 if(selected!=='ios'&&!h.multiPhone){
   heading('Update the worker on '+name,'This worker supports the original iPhone only. Update it to check the selected profile.')
   return
 }
 if(!saved&&h.saved!=='missing'){
   heading(!h.saved||h.saved==='unknown'?'Checking pairing':'Check the pairing on '+name,records[h.saved]||records.unknown)
   return
 }
 if(page==='address'){
   heading('Update this iPhone’s Wi-Fi address','Check Settings → Wi-Fi → ⓘ on the target iPhone. This changes the address for every worker.')
   show('checks',true)
   show('pairOptions',false)
   show('pair',false)
   show('save',true)
   $('save').disabled=busy||!$('lan').value.trim()||$('lan').value.trim()===state.device.lan
   return
 }
 if(page==='confirm'){
   heading('Pair again with '+name+'?','Use this if the iPhone forgot this computer or you need to renew trust.',1)
   show('confirm',true)
   return
 }
 if(page==='checks'){
   if(saved&&!h.canReplace){
     resetFlow()
     alert('The worker changed. Update it before pairing again.')
     return iphone(h)
   }
   heading('Check the Wi-Fi setup','On the iPhone, open Settings → Wi-Fi and check the address under the current network.',2)
   show('checks',true)
   show('pairOptions',true)
   show('pair',true)
   nearby(h)
   return
 }
 if(saved){
   heading('iPhone pairing saved','The pairing is stored on '+name+'. You can test it directly without a helper.')
   show('saved',true)
   const methods=[['test','VPN']]
   if(h.near&&h.canLocal)methods.unshift(['test-wifi','Wi-Fi'])
   options('method',methods)
   text('testHint',$('method').value==='test-wifi'?
     'Unlock the iPhone. The test uses '+state.device.lan+' on Wi-Fi.':
     'Unlock the iPhone and connect it to the VPN.')
   $('again').disabled=busy||!h.canReplace
   if(!h.canReplace)text('testHint','Update the selected worker to pair again. You can still test the saved connection.')
   return
 }
 heading('Choose a computer','Choose where to save the iPhone pairing. This computer connects directly after setup.',1)
 show('viaRow',true);show('afterRow',true);show('chooseRoute',true)
 nearby(h)
}
function android(h){
 const name=label(h.name)
 show('droid',true)
 if(!h.adb){
   heading('Prepare Android on '+name,h.canInstall?'Install Android Debug Bridge (ADB) before requesting a code.':'Install Android Platform-Tools locally or update the worker. Then restart it.',1,3)
   show('tools',h.canInstall)
   $('install').disabled=busy||!$('terms').checked
   return
 }
 if(page==='androidCode'){
   heading('Open the pairing sheet','On Android, choose Pair device with pairing code. Enter the port and code shown together.',3,3)
   show('androidCode',true)
   return
 }
 const known=!!h.android
 heading(known?'Reconnect Android':'Find the connection port',
   'On Android, open Developer options → Wireless debugging. Use the address and port on the main screen.',known?0:2,3)
 show('androidAddress',true)
 const vpn=$('route').value==='zt'
 text('addrLabel',vpn?'Android VPN address':'Android Wi-Fi address')
 text('routeHint',vpn?'Use the phone’s VPN address. Some devices only accept Wi-Fi.':'Keep both devices on the same Wi-Fi network.')
 text('reconnect',known?'Reconnect':'Already paired? Reconnect')
 text('nextAndroid',known?'Pair again…':'Continue to pairing')
 $('reconnect').className=known?'':'quiet'
 $('nextAndroid').className=known?'quiet':''
 const first=known?$('reconnect'):$('nextAndroid')
 if(first.previousElementSibling)first.parentElement.prepend(first)
}
function attempt(a,review){
 const test=a?.action==='test'||a?.action==='test-wifi'
 const path=a?.action==='test-wifi'||a?.action==='local-pair'?'Wi-Fi':'VPN'
 const name=a?label(a.host):'the computer'
 const nearby=a?label(a.near||a.host):''
 const code=!!a?.code&&display?.id===a.id&&!!display?.key
 const fault=failures[a?.reason]
 let title=phases[a?.phase]||'Current operation'
 let hint=fault||''
 if(review){
   title='Check both devices'
   hint=(fault?fault+' ':'')+(a?.paired?'Android accepted the code. Check the connection port and reconnect after review.':
     'The result is uncertain. Check the phone and '+name+' for a saved pairing before trying again.')
 }else if(a.active){
   const pairing=['pair','local-pair'].includes(a.action)
   if(pairing){
     const n=a.phase==='verifying'?4:['ready','contact','code'].includes(a.phase)?3:2
     heading(n===4?'Checking the new pairing':n===3?'Finish on the iPhone':'Setting up Wi-Fi',
       a.near?name+' keeps the pairing. '+nearby+' is helping over Wi-Fi.':name+' is pairing directly on Wi-Fi.',n)
   }else heading(test?'Testing '+path:a.action==='install-adb'?'Setting up ADB':'Connecting Android',name+' is handling this request.')
   if(a.phase==='code')hint=code?'Show the code once and enter it on the iPhone. Keep this tab visible.':
     a.code?'Only the original tab can show the code. Reloading loses the key.':
     !$('digits').hidden?'Enter the code on the iPhone now.':'The code has been shown or expired. Wait for verification.'
   else if(!fault){
     if(a.phase==='ready')hint='On '+targetName()+' ('+state.device.lan+'), open Settings → Privacy & Security → Developer Mode and select “'+a.host+'”. If no code appears, check incoming connections on '+nearby+'.'
     else if(a.phase==='contact')hint='Keep Developer Mode open. Enter your unlock passcode only on the iPhone. Wait here for the pairing code.'
     else if(a.phase==='verifying')hint='Wait for the connection test before leaving this page.'
     else hint='Keep the worker running and this tab visible.'
   }
 }else if(a.phase==='connected')hint=name+' verified a direct connection'+(appleAction(a)?' over '+path:'')+'.'
 else if(a.phase==='failed'&&test){
   title=path+' connection test failed'
   hint='Unlock the iPhone and check '+(path==='VPN'?'the VPN on both devices.':'the phone’s Wi-Fi address.')+' Try the test again before changing your pairing.'
 }else if(a.phase==='failed'&&!fault)hint=a.action==='install-adb'?'Check disk space and access to Google’s download server.':
   appleAction(a)?'Check Wi-Fi and incoming connections on '+nearby+'.':'Check the current Wireless debugging address and ports.'
 else if(a.phase==='expired')hint=appleAction(a)?'Check the workers and incoming connections before trying again.':'Check the selected worker and its network connection.'
 else if(a.phase==='installed')hint='You can now connect Android.'
 else if(a.phase==='cancelled')hint='No more requests will be sent for this attempt.'
 show('attempt',true)
 $('attempt').className=a?.phase==='connected'?'verified':''
 text('phase',title)
 text('hint',hint)
 text('timer',a?.active?Math.max(0,Math.ceil((a.ends-Date.now())/1000))+'s remaining':'')
 show('open',code&&a?.active&&!review)
 show('cancel',!!a?.active)
 show('review',review)
}
function controls(){
 visibility=new Map()
 try{draw()}finally{
   for(const [id,visible] of visibility)$(id).hidden=!visible
   visibility=null
 }
}
function draw(){
 const a=state?.attempt
 const locked=!!(a?.active||state?.review)
 const stop=busy||!state||locked
 const h=worker()
 const apple=mode==='ios'
 const name=h?label(h.name):''
 const relevant=a&&h?.name===a.host&&apple===appleAction(a)
 for(const button of $('deviceList').querySelectorAll('button')){
   button.disabled=stop
   button.setAttribute('aria-pressed',String((button.dataset.id||button.id)===(state?.profiles?selected:mode)))
 }
 show('addDevice',!!state?.profiles)
 show('renameDevice',!!state?.profiles)
 $('addDevice').disabled=$('renameDevice').disabled=stop
 $('deviceSave').disabled=stop
 if($('glyph').dataset.mode!==mode){
   $('glyph').replaceChildren($(mode).querySelector('svg').cloneNode(true))
   $('glyph').dataset.mode=mode
 }
 text('context',(profile()?.label||(apple?'iPhone':'Android'))+(name?' · '+name:''))
 for(const id of ['first','ownerPanel','lastRow','targetRow','viaRow','afterRow','attempt','saved','confirm','chooseRoute','checks','apple','droid','tools','androidAddress','androidCode'])show(id,false)
 for(const input of document.querySelectorAll('.detail button,.detail select,.detail input,#peers button'))input.disabled=stop
 $('enroll').disabled=stop
 $('saveComputer').disabled=$('existingComputer').disabled=$('newComputerButton').disabled=stop
 if(!state){
   resetFlow()
   heading('Waiting for the dashboard','Checking the connection…')
   return
 }
 if(owner!==(h?.name||''))selectComputer(h)
 if(page!=='home'&&(!h?.online||(!apple&&!h.adb)))resetFlow()
 if(locked){
   if(state.review)heading('Review the last attempt','Pairing is paused until you confirm what happened.')
   attempt(a,state.review)
   for(const id of ['open','cancel','review'])$(id).disabled=busy
   return
 }
 if(!h){
   heading('Add your first computer','Save its VPN address, start the worker and approve its PIN here.')
   show('first',true)
   return
 }
 show('ownerPanel',true)
 text('hostLabel',apple&&h.saved==='missing'?'Save pairing on':'Computer')
 if(!h.online){
   $('terms').checked=false
   heading(name+' is offline','Open Dashboard Worker on '+name+' or run roamrunctl worker run. Check the VPN. This page updates automatically.')
   return
 }
 if(h.lastResult&&!relevant&&page==='home'){
   show('lastRow',true)
   text('lastResult',(phases[h.lastResult.phase]||'Check both devices')+' · '+new Date(h.lastResult.at).toLocaleString())
 }
 if(apple)iphone(h)
 else android(h)
 if(relevant&&page==='home')attempt(a,false)
}

function render(j){
 if(j.profiles){
   const next=j.profiles.find(p=>p.id===j.selected)
   if(!next)throw Error(lost)
   if(selected!==next.id){
     resetFlow();owner='';lanDirty=false;display=null
     delete $('host').dataset.key
     $('host').value=''
     alert('')
   }
   selected=next.id
   mode=next.kind
   renderProfiles(j.profiles)
 }
 state=j
 text('health','Server online');$('health').className='pill on'
 const rows=j.computers
 text('count',rows.filter(r=>r.online).length+' online')
 const list=$('peers')
 const key=mode+JSON.stringify(rows.map(({last,wrap,...rest})=>rest))
 if(key!==list.dataset.key){
   const expanded=new Set([...list.querySelectorAll('details[open]')].map(el=>el.dataset.name))
   list.dataset.key=key
   list.replaceChildren(...rows.map(r=>{
     const row=make('div','','row'),top=make('div','','bar')
     top.append(make('strong',label(r.name)),make('span',r.online?'Online':r.enrolled?'Offline':r.awaitingCode?'Pending':'Not enrolled',r.online?'pill on':'pill'))
     row.append(top)
     if(r.enrolled){
       const status=mode==='ios'?({saved:'Pairing saved',missing:'No pairing',locked:'Locked',conflict:'Check record',blocked:'Check access'}[r.saved]||'Checking profile'):(r.android?'Connection saved':'No saved connection')
       if(r.online||r.android&&mode==='android')row.append(make('small',status,'deviceState'))
       const info=make('details','')
       info.dataset.name=r.name
       info.open=expanded.has(r.name)
       info.append(make('summary','Manage computer'),make('small',[r.platform,r.arch,r.revision?.slice(0,7),mode==='ios'&&r.near?'iPhone Wi-Fi route':'',r.adb?'ADB available':''].filter(Boolean).join(' · ')))
       const revoke=make('button','Revoke access','small secondary')
       revoke.onclick=()=>{
         if(confirm('Revoke access for '+label(r.name)+'? Saved phone pairings stay on that computer.'))act('revoke',{name:r.name})
       }
       info.append(revoke);row.append(info)
     }else{
       const add=make('button',r.awaitingCode?'Enter PIN':'Get installer','small secondary')
       add.onclick=()=>enroll(r.awaitingCode?undefined:r.name)
       row.append(add)
       if(r.managed&&!r.awaitingCode&&!r.pending){
         const remove=make('button','Remove','small quiet')
         remove.onclick=()=>{
           if(confirm('Remove '+label(r.name)+' from the list of computers waiting to enroll?'))act('remove-computer',{name:r.name,ip:r.enrollmentIp})
         }
         row.append(remove)
       }
     }
     return row
   }))
 }
 const known=c=>mode==='ios'?c.saved==='saved':!!c.android
 const hosts=rows.filter(c=>c.enrolled).sort((a,b)=>Number(b.online)-Number(a.online)||Number(known(b))-Number(known(a)))
 options('host',hosts.map(c=>[c.name,label(c.name)+(c.online?'':' · offline')]))
 if(!lanDirty&&document.activeElement!==$('lan'))$('lan').value=j.device.lan
 const a=j.attempt
 if(a?.active||j.review){
   if($('deviceDialog').open)$('deviceDialog').close()
   if($('modal').open)$('modal').close()
   if(a){
     if(!j.profiles)mode=appleAction(a)?'ios':'android'
     if(hosts.some(h=>h.name===a.host))$('host').value=a.host
   }
   if(page!=='home')resetFlow()
 }
 if(display&&(!a?.active||a.id!==display.id||a.phase==='verifying')){
   clearCode();display=null
 }
 controls()
}

function validPort(value){
 return /^\d{5}$/.test(value)&&Number(value)>=30000&&Number(value)<=65535&&!['38443','41830'].includes(value)
}
function checkAddress(){
 const address=$('address').value.trim().split('.')
 if(address.length!==4||!address.every(v=>/^(0|[1-9]\d{0,2})$/.test(v)&&Number(v)<=255)){
   alert('Enter the phone’s IPv4 address without a port.');$('address').focus();return false
 }
 if(!validPort($('connect').value)){
   alert('Enter the current connection port from the main Wireless debugging screen.');$('connect').focus();return false
 }
 return true
}
$('host').onchange=()=>{alert('');controls()}
$('method').onchange=controls
$('first').onclick=()=>enroll()
$('route').onchange=()=>{$('address').value='';clearCode();controls()}
$('lan').oninput=()=>{lanDirty=true;controls()}
$('save').onclick=()=>act('lan',{lan:$('lan').value.trim()})
function renderProfiles(profiles){
 const key=JSON.stringify(profiles)
 const list=$('deviceList')
 if(list.dataset.key===key)return
 const templates={ios:$('ios'),android:$('android')}
 const buttons=profiles.map(d=>{
   const node=templates[d.kind].cloneNode(true)
   node.id=d.id===d.kind?d.kind:'device-'+d.id
   node.dataset.id=d.id
   const platform=d.kind==='ios'?'iPhone':'Android'
   const name=node.querySelector('span')
   name.textContent=d.label
   if(!d.label.toLowerCase().includes(platform.toLowerCase()))name.append(make('small',platform,'platform'))
   node.title=platform+' · '+d.label
   return node
 })
 list.replaceChildren(...buttons)
 list.dataset.key=key
}
$('deviceList').onclick=async e=>{
 const button=e.target.closest('button')
 if(!button||button.disabled||!state||busy)return
 const id=button.dataset.id||button.id
 if(!state.profiles){mode=id;resetFlow();alert('');controls();return}
 if(id===selected)return
 busy=true;stamp++;alert('');controls()
 try{
   render(await request({action:'status',deviceId:id}))
   focusStep()
 }catch(err){
   if(err.message===lost){state=null;privacy();display=null;text('health','Offline')}
   alert(err.message||lost)
 }finally{busy=false;controls()}
}
function deviceFields(){
 const ios=$('kind').value==='ios'
 show('newAddresses',ios&&!editing)
 $('newIp').required=$('newLan').required=ios&&!editing
 text('deviceHelp',editing?'Renaming keeps this device’s saved pairings and addresses.':ios?
   'Check both addresses on this iPhone. Each profile needs its own VPN address and Wi-Fi address. Adding a device does not start pairing.':
   'You’ll enter the address and ports when connecting. Each computer remembers its own connection for this phone.')
}
function deviceDialog(rename){
 clearCode()
 editing=rename?selected:null
 $('deviceForm').reset()
 $('kind').value=mode
 $('nickname').value=rename?profile().label:''
 show('kindField',!rename)
 show('deviceError',false)
 text('deviceTitle',rename?'Rename device':'Add device')
 text('deviceSave',rename?'Save name':'Add device')
 deviceFields()
 $('deviceDialog').showModal()
 $('nickname').focus()
}
$('addDevice').onclick=()=>deviceDialog(false)
$('renameDevice').onclick=()=>deviceDialog(true)
$('kind').onchange=deviceFields
$('deviceClose').onclick=()=>$('deviceDialog').close()
$('deviceDialog').onclose=()=>{$('deviceForm').reset();editing=null}
$('deviceForm').onsubmit=e=>{
 e.preventDefault()
 if(!state||busy||state.review||state.attempt?.active)return
 const label=$('nickname').value.trim(),kind=$('kind').value
 if(editing){
   if(editing===selected)act('rename-device',{label})
 }else{
   const addresses=kind==='ios'?{ip:$('newIp').value.trim(),lan:$('newLan').value.trim()}:{}
   act('add-device',{kind,label,...addresses})
 }
}
$('near').onchange=controls
$('terms').onchange=controls
$('install').onclick=()=>act('install-adb',{accepted:$('terms').checked})
$('test').onclick=()=>act($('method').value==='test-wifi'?'test-wifi':'test')
$('again').onclick=()=>{expectedRecord='saved';navigate('confirm')}
$('editLan').onclick=()=>{expectedRecord='saved';navigate('address')}
$('keep').onclick=$('goBack').onclick=()=>{
 expectedRecord=null;lanDirty=false;$('lan').value=state.device.lan
 navigate('home')
}
$('check').onclick=()=>{expectedRecord='missing';navigate('checks')}
$('continue').onclick=()=>navigate('checks')
$('pair').onclick=()=>{
 if(page!=='checks'||!expectedRecord||worker()?.saved!==expectedRecord)return
 const replace=expectedRecord==='saved'
 act($('near').value===':self'?(replace?'local-replace':'local-pair'):(replace?'forward-replace':'forward'))
}
$('reconnect').onclick=()=>{if(checkAddress())act('reconnect')}
$('nextAndroid').onclick=()=>{if(checkAddress())navigate('androidCode')}
$('addressBack').onclick=()=>navigate('home')
$('pairAndroid').onclick=()=>{
 if(!validPort($('port').value)||$('port').value===$('connect').value){
   alert('Use the separate pairing port shown with the six-digit code.');$('port').focus();return
 }
 act('android')
}
$('review').onclick=()=>act('review',{confirm:true})
$('cancel').onclick=()=>act('cancel',{id:state.attempt.id})
$('open').onclick=()=>act('open',{id:state.attempt.id,secret:display.secret})
controls();refresh();setInterval(refresh,2000)
