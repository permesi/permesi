// Compiled console against real PostgreSQL, OPAQUE and admission verification.
// Only static assets/proxy faults are simulated. No password/transcript/cookie is logged.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {spawn} from 'node:child_process';
import assert from 'node:assert/strict';
import {createBrowserWorkspace,devToolsListUrl,devToolsReady} from './browser_files.mjs';
const api=process.env.PERMESI_DELETION_TEST_API;
const session=process.env.PERMESI_DELETION_TEST_SESSION;
const otherSession=process.env.PERMESI_DELETION_TEST_OTHER_SESSION;
const password=process.env.PERMESI_DELETION_TEST_PASSWORD;
const application=process.env.PERMESI_DELETION_TEST_APPLICATION;
assert(api&&session&&otherSession&&password&&application,'Run through just web-test-browser');
const root=path.resolve(process.env.PERMESI_WEB_TEST_DIST||path.join(import.meta.dirname,'../dist'));
assert(fs.existsSync(path.join(root,'index.html')),'Build WASM first');
const endpoint='/v1/applications/'+application;
const route='/console/applications/'+application;
let fault=0;let deletes=0;let finishing=false;const statuses=[];
const server=http.createServer(async(req,res)=>{
 try {
  const p=new URL(req.url,'http://localhost').pathname;
  if(p==='/config.js') {res.writeHead(200,{'Content-Type':'application/javascript'});res.end("window.PERMESI_CONFIG={api_base_url:location.origin,token_base_url:location.origin,client_id:'00000000-0000-0000-0000-000000000000',opaque_server_id:'auth.permesi.dev'};");return;}
  if(p.startsWith('/v1/')||p.startsWith('/test/')||p==='/token') {
   if(p===endpoint&&req.method==='DELETE')deletes++;
   if(p.endsWith('/reauth/start')&&fault) {const status=fault;fault=0;res.writeHead(status,{'Content-Type':'application/json'});res.end(JSON.stringify({error:{code:status===429?'rate_limited':'unavailable',message:status===429?'Too many attempts. Please try again.':'Service unavailable. Please try again.'}}));return;}
   if(p.endsWith('/reauth/finish')){finishing=true;await new Promise(resolve=>setTimeout(resolve,350));}
   const chunks=[];for await(const chunk of req)chunks.push(chunk);
   const headers={...req.headers};delete headers.host;delete headers.connection;delete headers['content-length'];
   const response=await fetch(api+(p==='/token'?'/test/admission':req.url),{method:req.method,headers,body:['GET','HEAD'].includes(req.method)?undefined:Buffer.concat(chunks)});
   statuses.push({path:p,status:response.status});
   res.writeHead(response.status,Object.fromEntries(response.headers));res.end(Buffer.from(await response.arrayBuffer()));return;
  }
  const target=path.resolve(root,'.'+p);
  assert(target.startsWith(root+path.sep),'Static fixture path outside dist');
  const file=fs.existsSync(target)&&fs.statSync(target).isFile()?target:path.join(root,'index.html');
  res.writeHead(200,{'Content-Type':file.endsWith('.wasm')?'application/wasm':file.endsWith('.js')?'application/javascript':file.endsWith('.css')?'text/css':file.endsWith('.svg')?'image/svg+xml':'text/html'});fs.createReadStream(file).pipe(res);
 } catch {res.writeHead(500);res.end('Fixture unavailable');}
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const origin=`http://127.0.0.1:${server.address().port}`;
const workspace=createBrowserWorkspace('permesi-application-deletion-');
const profile=workspace.profile;
const browser=spawn('chromium',['--headless','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE ::1, EXCLUDE [::1]','--remote-debugging-port=0',`--user-data-dir=${profile}`,'about:blank'],{stdio:'ignore'});
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));let socket;
try {
 for(let i=0;i<100&&!devToolsReady(profile);i++)await delay(100);
 const targets=await(await fetch(devToolsListUrl(profile))).json();
 socket=new WebSocket(targets.find(v=>v.type==='page').webSocketDebuggerUrl);
 await new Promise((resolve,reject)=>{socket.onopen=resolve;socket.onerror=reject;});
 let sequence=0;const pending=new Map();const exceptions=[];
 socket.onmessage=e=>{const v=JSON.parse(e.data);if(v.id){const cb=pending.get(v.id);pending.delete(v.id);v.error?cb.reject(v.error):cb.resolve(v.result);}if(v.method==='Runtime.exceptionThrown')exceptions.push(v.params.exceptionDetails.text);};
 const call=(method,params={})=>new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params}));});
 const evaluate=async expression=>{const r=await call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture:true});if(r.exceptionDetails)throw Error('Browser evaluation failed');return r.result.value;};
 const wait=async expression=>{for(let i=0;i<120;i++){if(await evaluate(`(()=>{try{return Boolean(${expression});}catch{return false;}})()`))return;await delay(80);}throw Error('Browser state timed out: '+expression+' '+JSON.stringify(statuses)+' '+await evaluate('document.body.innerText'));};
 const control=text=>`(()=>{const scope=document.querySelector('dialog[open]')||document;return [...scope.querySelectorAll('button')].find(e=>{const c=e.cloneNode(true);c.querySelectorAll('[aria-hidden=true]').forEach(n=>n.remove());return e.getClientRects().length&&!e.disabled&&c.textContent.trim()===${JSON.stringify(text)};});})()`;
 const click=async text=>{await wait(control(text));await evaluate(`(${control(text)}).click()`);};
 const fill=async(id,value)=>evaluate(`(()=>{const e=document.getElementById(${JSON.stringify(id)});Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,${JSON.stringify(value)});e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
 const fixture=async action=>{const r=await fetch(api+'/test/control',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action})});assert.equal(r.status,200);return r.json();};
 const cookie=async value=>call('Network.setCookie',{name:'permesi_session',value,url:origin,httpOnly:true,sameSite:'Lax'});
 const dialog="document.querySelector('#delete-application')",proof="document.querySelector('#delete-reauth')";
 const goto=async()=>{await call('Page.navigate',{url:origin+route});await wait("document.querySelector('#danger-title')");};
 const open=async()=>{await click('Delete application');await wait(`${dialog}.open`);await fill('delete-application-confirmation','Deletion browser');};
 const reauth=async()=>{await click('Delete application');await wait(`${proof}.open&&!${dialog}.open`);};
 const verify=async()=>{await fill('delete-reauth-password',password);await click('Verify Password');};
 await call('Runtime.enable');await call('Page.enable');await call('Network.enable');
 await call('Page.addScriptToEvaluateOnNewDocument',{source:"localStorage.setItem('permesi_logged_in','true');"});
 await cookie(session);await goto();await open();await reauth();
 const before=await fixture('status');const attempts=deletes;
 await fill('delete-reauth-password','wrong-password');await click('Verify Password');
 await wait("document.querySelector('#delete-reauth-error').innerText.includes('Unable to verify password')");
 const typedPassword="document.querySelector('#delete-reauth-password').value";
 assert.equal(await evaluate(typedPassword),'');assert.equal((await fixture('status')).confirmed_at,before.confirmed_at);assert.equal(deletes,attempts);
 for(const status of [429,503]) {fault=status;await verify();await wait("document.querySelector('#delete-reauth-error').innerText.toLowerCase().includes('try again')");assert.equal(await evaluate(typedPassword),'');assert.equal(deletes,attempts);}
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});
 await verify();await wait("document.querySelector('#delete-reauth button[type=submit]').disabled");await call('Input.dispatchKeyEvent',{type:'keyDown',key:'Escape',code:'Escape'});await call('Input.dispatchKeyEvent',{type:'keyUp',key:'Escape',code:'Escape'});assert(await evaluate(`${proof}.open`),'A running check must stay visible');
 // The proof brings the confirmation back with its draft, and deletes nothing.
 await wait(`${dialog}.open&&!${proof}.open`);
 assert.equal(await evaluate("document.querySelector('#delete-application-confirmation').value"),'Deletion browser');assert.equal(deletes,attempts);
 const after=await fixture('status');assert(after.active);assert(after.confirmed_at>before.confirmed_at);assert.equal(after.auth_time,before.auth_time,'Confirming is no new sign-in');
 assert.equal(await evaluate('document.activeElement.id'),'delete-application-confirmation');assert(await evaluate('document.documentElement.scrollWidth<=390'));
 assert(!await evaluate("Object.values(localStorage).some(v=>v.includes("+JSON.stringify(password)+"))"));
 const enter={key:'Enter',code:'Enter',windowsVirtualKeyCode:13,nativeVirtualKeyCode:13};
 const press=async autoRepeat=>{await call('Input.dispatchKeyEvent',{type:'keyDown',...enter,text:'\r',unmodifiedText:'\r',autoRepeat});await call('Input.dispatchKeyEvent',{type:'keyUp',...enter});};
 // A held Enter must not carry its auto-repeat into the confirmation.
 await press(true);await delay(200);
 assert.equal(deletes,attempts,'Auto-repeated Enter must require a new explicit confirmation');assert((await fixture('status')).active);
 // A proof that completes after its page was left must not submit anything.
 await fixture('stale');await reauth();finishing=false;await verify();
 for(let i=0;i<120&&!finishing;i++)await delay(80);assert(finishing,'Proof must reach the real finish handler');
 const left=deletes;await call('Page.navigate',{url:origin+'/account'});await wait("location.pathname==='/account' && document.querySelector('main h1')");await delay(500);
 assert.equal(deletes,left);assert(!await evaluate(proof));
 // An operator who loses that role during the proof cannot delete any more.
 await fixture('stale');await goto();await open();await reauth();await verify();await wait(`${dialog}.open`);
 await fixture('operator_lost');await click('Delete application');
 await wait("document.querySelector('#delete-application-error')?.innerText.length>0||!document.querySelector('#danger-title')");assert((await fixture('status')).active);
 await fixture('operator');await goto();await open();
 // Only this fresh explicit confirmation deletes, and it leads back to the list.
 await evaluate("document.querySelector('#delete-application-confirmation').focus()");await press(false);
 await wait("location.pathname==='/console/applications'");assert(!(await fixture('status')).active);
 // Signing everybody out, without an OpenBao token: the phrase and the operator's own password, checked by the real server.
 const everybody="document.querySelector('#sign-everybody-out')",everybodySubmit=`${everybody}.querySelector('button[type=submit]')`;
 await call('Page.navigate',{url:origin+'/account/security'});await click('Sign everybody out');await wait(`${everybody}.open`);
 assert(await evaluate(`${everybodySubmit}.disabled`));
 await fill('everybody-password',password);assert(await evaluate(`${everybodySubmit}.disabled`),'The phrase is required');
 await fill('everybody-phrase','sign everybody out');await fill('everybody-password','wrong-password');await click('Sign out all people');
 await wait("document.querySelector('#everybody-error').innerText.includes('Unable to verify password')");
 assert(await evaluate(`${everybody}.open&&document.querySelector('#everybody-password').value===''`));
 assert(await evaluate('document.documentElement.scrollWidth<=390'));
 if(process.env.PERMESI_WEB_TEST_SHOT)fs.writeFileSync(process.env.PERMESI_WEB_TEST_SHOT,Buffer.from((await call('Page.captureScreenshot',{format:'png'})).data,'base64'));
 await fill('everybody-password',password);await click('Sign out all people');
 await wait("location.pathname==='/login'");
 assert.deepEqual(exceptions,[]);
 console.log('Real OPAQUE/PostgreSQL deletion browser passed: wrong password, throttle/network failures, secret clearing, busy Escape, dark/mobile/focus, held Enter, abandoned proof, operator loss, explicit final deletion, signing everybody out.');
} finally {socket?.close();browser.kill('SIGTERM');await delay(500);fs.rmSync(workspace.directory,{recursive:true,force:true});await new Promise(resolve=>server.close(resolve));}
