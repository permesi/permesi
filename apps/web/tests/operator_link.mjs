// The one-time link in the compiled web app, against the real server, PostgreSQL and a passkey
// device that Chromium simulates. The code, the cookie and the passkey are never logged.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {spawn} from 'node:child_process';
import assert from 'node:assert/strict';
import {createBrowserWorkspace,devToolsListUrl} from './browser_files.mjs';
const api=process.env.PERMESI_OPERATOR_TEST_API;
const port=Number(process.env.PERMESI_OPERATOR_TEST_PORT);
const session=process.env.PERMESI_OPERATOR_TEST_SESSION;
const code=process.env.PERMESI_OPERATOR_TEST_CODE;
const admission=process.env.PERMESI_OPERATOR_TEST_ADMISSION;
assert(api&&port&&session&&code&&admission,'Run through just web-test-browser');
const root=path.resolve(process.env.PERMESI_WEB_TEST_DIST||path.join(import.meta.dirname,'../dist'));
assert(fs.existsSync(path.join(root,'index.html')),'Build WASM first');
const statuses=[];const addresses=[];
const server=http.createServer(async(req,res)=>{
 try {
  addresses.push(req.url+' '+(req.headers.referer||''));
  const p=new URL(req.url,'http://localhost').pathname;
  if(p==='/config.js') {res.writeHead(200,{'Content-Type':'application/javascript'});res.end("window.PERMESI_CONFIG={api_base_url:location.origin,token_base_url:location.origin,client_id:'00000000-0000-0000-0000-000000000000',opaque_server_id:'auth.permesi.dev'};");return;}
  if(p==='/token') {res.writeHead(200,{'Content-Type':'application/json'});res.end(JSON.stringify({token:admission}));return;}
  if(p.startsWith('/v1/')) {
   const chunks=[];for await(const chunk of req)chunks.push(chunk);
   const headers={...req.headers};delete headers.host;delete headers.connection;delete headers['content-length'];
   const response=await fetch(api+req.url,{method:req.method,headers,body:['GET','HEAD'].includes(req.method)?undefined:Buffer.concat(chunks)});
   statuses.push({path:p,status:response.status});
   const back=Object.fromEntries(response.headers);delete back['content-encoding'];delete back['content-length'];
   res.writeHead(response.status,back);res.end(Buffer.from(await response.arrayBuffer()));return;
  }
  const target=path.resolve(root,'.'+p);
  assert(target.startsWith(root+path.sep),'Static fixture path outside dist');
  const file=fs.existsSync(target)&&fs.statSync(target).isFile()?target:path.join(root,'index.html');
  res.writeHead(200,{'Content-Type':file.endsWith('.wasm')?'application/wasm':file.endsWith('.js')?'application/javascript':file.endsWith('.css')?'text/css':file.endsWith('.svg')?'image/svg+xml':'text/html'});fs.createReadStream(file).pipe(res);
 } catch {res.writeHead(500);res.end('Fixture unavailable');}
});
await new Promise(resolve=>server.listen(port,'127.0.0.1',resolve));
const origin=`http://localhost:${port}`;
const workspace=createBrowserWorkspace('permesi-operator-link-');
const profile=workspace.profile;
const browser=spawn('chromium',['--headless','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE ::1, EXCLUDE [::1]','--remote-debugging-port=0',`--user-data-dir=${profile}`,'about:blank'],{stdio:'ignore'});
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));let socket;
try {
 for(let i=0;i<100&&!fs.existsSync(`${profile}/DevToolsActivePort`);i++)await delay(100);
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
 const text=value=>`document.body.innerText.includes(${JSON.stringify(value)})`;
 const link=origin+'/operator#token='+code;
 // A new document each time, as when somebody opens the link from a message.
 const open=async()=>{await call('Page.navigate',{url:'about:blank'});await call('Page.navigate',{url:link});await wait("document.querySelector('h1')?.innerText==='Run this instance'");assert.equal(await evaluate('location.href'),origin+'/operator','The code must leave the address bar');};
 await call('Runtime.enable');await call('Page.enable');await call('Network.enable');await call('WebAuthn.enable');
 await open();await wait(text('Open the link again.'));
 // Pasted into the same tab only the fragment changes: the page starts again and clears it.
 await evaluate(`window.before=true;location.hash='#token='+${JSON.stringify(code)};`);
 await wait(`!window.before&&location.hash===''&&${text('Open the link again.')}`);
 assert(!statuses.some(entry=>entry.path.startsWith('/v1/auth/admin')),'Opening the link must change and ask nothing');
 await call('Page.addScriptToEvaluateOnNewDocument',{source:"if(location.protocol==='http:')localStorage.setItem('permesi_logged_in','true');"});
 for(const name of ['permesi_session','__Host-permesi_session'])await call('Network.setCookie',{name,value:session,url:origin,path:'/',httpOnly:true,secure:name.startsWith('__Host-'),sameSite:'Lax'});
 await open();await wait(text('You need a passkey.'));
 await call('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 await call('Page.navigate',{url:origin+'/account/security'});await wait(text('Passkeys'));
 const stored=()=>statuses.some(entry=>entry.path==='/v1/me/webauthn/register/finish'&&entry.status<300);
 // The first press may only prepare the request.
 for(let i=0;i<5&&!stored();i++) {await click('Create passkey');for(let n=0;n<20&&!stored();n++)await delay(80);}
 assert(stored(),'The passkey must be stored '+JSON.stringify(statuses)+' '+await evaluate('document.body.innerText'));
 await open();await wait(control('Confirm with passkey'));
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});
 assert(await evaluate('document.documentElement.scrollWidth<=390'));
 if(process.env.PERMESI_WEB_TEST_SHOT)fs.writeFileSync(process.env.PERMESI_WEB_TEST_SHOT,Buffer.from((await call('Page.captureScreenshot',{format:'png'})).data,'base64'));
 await call('Emulation.clearDeviceMetricsOverride');
 await click('Confirm with passkey');await wait("location.pathname==='/console/admin'");
 // Used once: the same link says so and offers nothing.
 await open();await wait(text('You already run this instance.'));assert(!await evaluate(`Boolean(${control('Confirm with passkey')})`));
 // A new document knows no elevation; the same passkey opens the pages again.
 await call('Page.navigate',{url:origin+'/console/admin/claim'});await click('Use passkey');await wait("location.pathname==='/console/admin'");
 // The owner ends that. It closes the pages, and the passkey still belongs to the account.
 await call('Page.navigate',{url:origin+'/account/security'});await wait(text('Opens the admin pages'));
 await click('Stop');await click('Stop using it');await wait(`!${text('Opens the admin pages')}&&${text('Passkeys')}`);
 assert(statuses.some(entry=>entry.path.endsWith('/trust')&&entry.status===204));
 // With a token and the same passkey it opens them again, now and next time. All of this took one
 // second, so the pause gives the limit on requests from one address time to refill.
 await delay(2000);
 await call('Page.navigate',{url:origin+'/console/admin/claim'});await wait("document.querySelector('#trust_passkey')");
 assert(!await evaluate(`Boolean(${control('Use passkey')})`),'A passkey without trust opens nothing');
 await evaluate("(()=>{const token=document.querySelector('#openbao_token');token.value='s.operator';token.dispatchEvent(new Event('input',{bubbles:true}));document.querySelector('#trust_passkey').click();})()");
 if(process.env.PERMESI_WEB_TEST_SHOT)fs.writeFileSync(process.env.PERMESI_WEB_TEST_SHOT+'.trust.png',Buffer.from((await call('Page.captureScreenshot',{format:'png'})).data,'base64'));
 await click('Elevate');await wait("location.pathname==='/console/admin'&&"+text('Next time, your passkey opens these pages.'));
 // Offered again. A fourth attempt within ten minutes would be refused, so it is not used here.
 await call('Page.navigate',{url:origin+'/console/admin/claim'});await wait(control('Use passkey'));
 assert(!await evaluate(`Object.values(localStorage).concat(Object.values(sessionStorage)).some(v=>v.includes(${JSON.stringify(code)}))`));
 assert(!addresses.some(address=>address.includes(code)),'The code must not reach a server in an address');
 assert.deepEqual(exceptions,[]);
 console.log('operator link browser passed: not signed in, no passkey, passkey added, confirmed, used up, opened again, trust ended, trusted with a token.');
} finally {socket?.close();browser.kill('SIGTERM');await delay(500);fs.rmSync(workspace.directory,{recursive:true,force:true});await new Promise(resolve=>server.close(resolve));}
