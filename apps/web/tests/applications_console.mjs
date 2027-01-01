// Compiled WASM against the production router and PostgreSQL. Only OpenBao step-up is a fixture.
// Profiles, cookies, OpenBao tokens and captured request/response bodies are never reported.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {spawn} from 'node:child_process';
import assert from 'node:assert/strict';
import {createBrowserWorkspace,devToolsListUrl,devToolsReady} from './browser_files.mjs';

const api=process.env.PERMESI_APPLICATIONS_TEST_API;
const session=process.env.PERMESI_APPLICATIONS_TEST_SESSION;
const other=process.env.PERMESI_APPLICATIONS_TEST_OTHER_SESSION;
const application=process.env.PERMESI_APPLICATIONS_TEST_APPLICATION;
// The address the server trusts. The proxy stands for it, and only for pages of this console.
const trustedOrigin=process.env.PERMESI_APPLICATIONS_TEST_ORIGIN;
assert(api&&session&&other&&application&&trustedOrigin,'Run through just web-test-browser');
const root=path.resolve(process.env.PERMESI_WEB_TEST_DIST||path.join(import.meta.dirname,'../dist'));
assert(fs.existsSync(path.join(root,'index.html')),'Build WASM first');
const statuses=[];
const server=http.createServer(async(req,res)=>{
 try {
  const p=new URL(req.url,'http://localhost').pathname;
  if(p==='/config.js') {
   res.writeHead(200,{'Content-Type':'application/javascript'});
   res.end("window.PERMESI_CONFIG={api_base_url:location.origin,token_base_url:location.origin,client_id:'00000000-0000-0000-0000-000000000000',opaque_server_id:'auth.permesi.dev'};");return;
  }
  if(p.startsWith('/v1/')) {
   const chunks=[];for await(const chunk of req)chunks.push(chunk);
   const headers={...req.headers};delete headers.host;delete headers.connection;delete headers['content-length'];
   if(headers.origin===origin)headers.origin=trustedOrigin;
   const response=await fetch(api+req.url,{method:req.method,headers,body:['GET','HEAD'].includes(req.method)?undefined:Buffer.concat(chunks)});
   statuses.push({path:p,status:response.status});
   res.writeHead(response.status,Object.fromEntries(response.headers));res.end(Buffer.from(await response.arrayBuffer()));return;
  }
  const target=path.resolve(root,'.'+p);assert(target.startsWith(root+path.sep),'Invalid asset path');
  const file=fs.existsSync(target)&&fs.statSync(target).isFile()?target:path.join(root,'index.html');
  res.writeHead(200,{'Content-Type':file.endsWith('.wasm')?'application/wasm':file.endsWith('.js')?'application/javascript':file.endsWith('.css')?'text/css':file.endsWith('.svg')?'image/svg+xml':'text/html'});
  fs.createReadStream(file).pipe(res);
 } catch {res.writeHead(500);res.end('Fixture unavailable');}
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const origin=`http://127.0.0.1:${server.address().port}`;
const workspace=createBrowserWorkspace('permesi-applications-');
const profile=workspace.profile;
const browser=spawn('chromium',['--headless','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE ::1, EXCLUDE [::1]','--remote-debugging-port=0',`--user-data-dir=${profile}`,'about:blank'],{stdio:'ignore'});
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
let socket;
try {
 for(let i=0;i<100&&!devToolsReady(profile);i++)await delay(100);
 const targets=await(await fetch(devToolsListUrl(profile))).json();
 socket=new WebSocket(targets.find(value=>value.type==='page').webSocketDebuggerUrl);
 await new Promise((resolve,reject)=>{socket.onopen=resolve;socket.onerror=reject;});
 let sequence=0;const pending=new Map();const exceptions=[];
 socket.onmessage=event=>{const value=JSON.parse(event.data);if(value.id){const callback=pending.get(value.id);pending.delete(value.id);value.error?callback.reject(Error('DevTools request failed')):callback.resolve(value.result);}if(value.method==='Runtime.exceptionThrown')exceptions.push(value.params.exceptionDetails.text);};
 const call=(method,params={})=>new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params}));});
 const evaluate=async expression=>{const result=await call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture:true});if(result.exceptionDetails)throw Error('Browser evaluation failed');return result.result.value;};
 const wait=async expression=>{for(let i=0;i<120;i++){if(await evaluate(`(()=>{try{return Boolean(${expression});}catch{return false;}})()`))return;await delay(80);}throw Error('Applications browser state timed out: '+expression+' '+JSON.stringify(statuses)+' '+await evaluate('location.href+document.body.innerText'));};
 const text=expression=>`document.body.innerText.includes(${JSON.stringify(expression)})`;
 const button=label=>`[...document.querySelectorAll('button')].find(e=>e.getClientRects().length&&!e.disabled&&e.textContent.trim().endsWith(${JSON.stringify(label)}))`;
 const clickButton=async label=>{await wait(button(label));await evaluate(`(${button(label)}).click()`);};
 const link=href=>`[...document.querySelectorAll('a')].find(e=>new URL(e.href).pathname===${JSON.stringify(href)}&&e.getClientRects().length)`;
 const clickLink=async href=>{await wait(link(href));await evaluate(`(${link(href)}).click()`);};
 const cookie=value=>call('Network.setCookie',{name:'permesi_session',value,url:origin,httpOnly:true,sameSite:'Lax'});
 await call('Runtime.enable');await call('Page.enable');await call('Network.enable');
 await call('Page.addScriptToEvaluateOnNewDocument',{source:"localStorage.setItem('permesi_logged_in','true');"});
 await cookie(session);
 await call('Page.navigate',{url:origin+'/console/admin/claim'});
 await wait("document.querySelector('input[placeholder=\"s.xxxxx\"]')");
 await evaluate("(()=>{const e=document.querySelector('input[placeholder=\"s.xxxxx\"]');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,'fixture-step-up');e.dispatchEvent(new Event('input',{bubbles:true}));})()");
 await clickButton('Elevate');await wait("location.pathname==='/console/admin'");await wait(text('Admin Dashboard'));await wait(text('Connections of this replica'));
 // The list and the pages of an application whose name looks like HTML.
 const card="[...document.querySelectorAll('a')].find(e=>e.querySelector('h2')?.textContent==='Applications')";
 await wait(card);await evaluate(`(${card}).click()`);
 await wait(`location.pathname==='/console/applications'&&${text('Application <img')}`);
 assert.equal(await evaluate("document.querySelectorAll('main img').length"),0,'An application name must stay text');
 await clickLink('/console/applications/'+application);await wait(`${text('Delete application')}&&document.querySelector('main h1').textContent.includes('Application <img')`);
 // Creating an application with the real server, and the values it answers with.
 const input=(id,value)=>evaluate(`(()=>{const e=document.getElementById(${JSON.stringify(id)});Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,${JSON.stringify(value)});e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
 const content=id=>evaluate(`document.getElementById(${JSON.stringify(id)}).textContent`);
 await clickLink('/console/applications');await clickLink('/console/applications/new');await wait("document.querySelector('#create-application')");
 await input('application-name','Browser shop');await input('application-redirect','https://shop.example/callback#fragment');
 await evaluate("document.querySelector('input[name=access][value=assigned]').click()");
 await evaluate("document.querySelector('input[name=scope][value=email]').click()");
 await clickButton('Create application');await wait("document.querySelector('#create-application-error').innerText.length>0");
 assert(!await evaluate("document.querySelector('#one-time-client-secret')"),'A refused return address creates nothing');
 await input('application-redirect','https://shop.example/callback');await clickButton('Create application');
 await wait("document.querySelector('#one-time-client-secret')");
 const uuid='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
 const audience=await content('created-audience');
 assert.match(audience,new RegExp(`^https://issuer\\.example/apps/${uuid}$`));
 assert.equal(await content('created-issuer'),'https://issuer.example');
 assert.match(await content('created-client-id'),new RegExp(`^${uuid}$`));
 assert.match(await content('one-time-client-secret'),/^pcs\./);
 const created='/console/applications/'+audience.split('/').at(-1);
 // Only a person with an account can be added, and the entry decides about them alone.
 await clickLink(created+'/people');await wait(text('Nobody added yet'));
 await wait(text('Nobody is connected'));
 await input('add-person','nobody@applications.test');await clickButton('Add person');await clickButton('Confirm');await wait(text('Let the address in without an account below'));await clickButton('Cancel');
 await input('add-person','person@applications.test');await clickButton('Add person');await clickButton('Confirm');
 await wait("document.querySelector('ul[aria-label=People]')?.innerText.includes('Allowed')");
 // Redirects and scopes of the first client come from the form.
 await clickLink(created+'/clients');await wait(text('Browser shop'));
 const newClient=`[...document.querySelectorAll('a')].find(e=>new URL(e.href).pathname.startsWith(${JSON.stringify(created+'/clients/')}))`;
 await wait(newClient);await evaluate(`(${newClient}).click()`);
 const checked=name=>`[...document.querySelectorAll('input[type=checkbox]')].find(e=>e.closest('label')?.textContent.startsWith('${name}'))?.checked`;
 await wait(`${text('https://shop.example/callback')}&&${checked('openid')}===true&&${checked('email')}===true&&${checked('profile')}===false`);
 // A machine: its permission is one that people can get too, and the server has the last word.
 await clickLink(created+'/scopes');await clickButton('+ Create Scope');await input('scope-resource','metrics');await input('scope-action','write');await evaluate("(()=>{const e=document.querySelector('#scope-description');e.value='Send metrics';e.dispatchEvent(new Event('input',{bubbles:true}));})()");await evaluate("document.querySelector('#create-oauth-scope button[type=submit]').click()");await wait("!document.querySelector('#create-oauth-scope').open&&document.body.innerText.includes('metrics:write')");
 await clickLink(created+'/clients');await wait(newClient);await evaluate(`(${newClient}).click()`);
 const box="[...document.querySelectorAll('input[type=checkbox]')].find(e=>e.closest('label')?.innerText.includes('metrics:write'))";
 await wait(box);await evaluate(`(${box}).click()`);await clickButton('Save Allowed Scopes');
 await wait(`!${text('Unsaved changes')}`);
 await clickLink(created+'/machines');await wait(text('No machines'));await clickButton('+ Add a machine');await wait("document.querySelector('input[name=machine-permission]')");
 await input('machine-name','Agent of server 12');await evaluate("document.querySelector('input[name=machine-permission]').click()");
 await wait("document.querySelector('#add-machine-error-shared')");await evaluate("document.querySelector('#add-machine-error-shared').click()");
 await clickButton('Add machine');await wait("document.querySelector('#one-time-machine-secret')");
 const machineId=await content('new-machine-id');
 assert.match(await content('one-time-machine-secret'),new RegExp(`^pms\\.${uuid}\\..{43}$`));
 await clickButton('I saved the secret');await wait(`location.pathname===${JSON.stringify(created+'/machines/'+machineId)}&&${text('No network got a token in the last 30 days.')}`);
 assert(!await evaluate("document.documentElement.innerHTML.includes('pms.')"),'The secret is gone with its window');
 const working="document.querySelectorAll('ul[aria-label=\"Secrets that work\"] > li').length";
 await clickButton('Create a new secret');await clickButton('Create secret');await wait("document.querySelector('#one-time-machine-secret')");await clickButton('I saved the secret');
 await wait(`${working}===2&&${text('Works until')}`);
 await clickButton('Stop machine');await evaluate("[...document.querySelectorAll('#machine-status button')].at(-1).click()");await wait(`${working}===0&&${text('Secrets that no longer work (2)')}`);
 await clickLink(created+'/clients');await wait(newClient);await evaluate(`(${newClient}).click()`);await wait(text('A machine has this too.'));
 // Sign-in activity of one application, then of everybody.
 const rows="document.querySelectorAll('ul[aria-label=\"Activity\"] > li').length";
 const unfinished='Sign-in with a password started but not completed';
 await clickLink('/console/applications');await clickLink('/console/applications/'+application);await wait("document.querySelector('#rename-application')");
 await evaluate("document.querySelector('nav[aria-label=Application] a[href*=\"/console/admin/activity?\"]').click()");await wait(`${rows}===1&&location.search===${JSON.stringify('?application='+application)}`);
 assert(await evaluate(text('Signed in to Application <img')));
 await clickLink('/console/admin/activity');await wait(`${rows}===50`);
 assert(await evaluate(text('Signed in to Application <img')));
 assert.equal(await evaluate("document.querySelectorAll('ul[aria-label=\"Activity\"] img').length"),0,'Application names must stay text');
 await clickButton('Older');await wait(`${rows}===12`);await clickButton('Newer');await wait(`${rows}===50`);
 await clickButton('Older');await wait(`${rows}===12`);
 await evaluate("(()=>{const e=document.querySelector('#activity-outcome');e.value='incomplete';e.dispatchEvent(new Event('change',{bubbles:true}));})()");
 await clickButton('Apply');await wait(`${rows}===1&&location.search==='?outcome=incomplete'`);
 assert(await evaluate(text('203.0.113.5'))&&await evaluate(text(unfinished)),'New filters start at the newest page');
 await evaluate("[...document.querySelectorAll('ul[aria-label=\"Activity\"] a')].find(e=>e.textContent==='person@applications.test').click()");
 await wait(`${text('Showing one account.')}&&location.search.includes('outcome=incomplete')&&!location.search.includes('@')`);
 await clickButton('Clear filters');await wait(`${rows}===50&&location.search===''&&${text(unfinished)}`);
 for(const width of [1280,390]) {
  await call('Emulation.setDeviceMetricsOverride',{width,height:950,deviceScaleFactor:1,mobile:false});await delay(150);
  assert(await evaluate(`document.documentElement.scrollWidth<=${width}`),'Activity must wrap without horizontal scrolling');
  if(process.env.PERMESI_WEB_TEST_KEEP)fs.writeFileSync(path.join(process.env.PERMESI_WEB_TEST_KEEP,`activity-${width}.png`),Buffer.from((await call('Page.captureScreenshot',{format:'png'})).data,'base64'));
 }
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 // Somebody who is not an operator sees none of it, and the server refuses the same.
 await cookie(other);
 for(const hidden of ['/console/admin/activity','/console/applications','/console/applications/'+application,created+'/people']) {
  await call('Page.navigate',{url:origin+hidden});await wait(`location.pathname===${JSON.stringify(hidden)}&&${text('404')}`);
  assert(!await evaluate(text('Application <img'))&&!await evaluate(text('Browser shop')));
 }
 for(const hidden of ['/v1/applications','/v1/applications/'+application,'/v1/admin/activity']) {
  const refused=await fetch(api+hidden,{headers:{Cookie:`permesi_session=${other}`}});
  assert([403,404].includes(refused.status),`${hidden} answered ${refused.status}`);
 }
 assert(!await evaluate("window.__applicationXss===true"),'Other users metadata must be rendered as escaped text');
 assert.equal(exceptions.length,0,'No browser runtime exceptions');
 console.log('applications browser passed');
 console.log('Applications screenshots: '+workspace.directory);
} finally {
 socket?.close();browser.kill('SIGTERM');await delay(150);if(browser.exitCode===null)browser.kill('SIGKILL');
 await new Promise(resolve=>browser.exitCode!==null?resolve():browser.once('exit',resolve));
 await new Promise(resolve=>server.close(resolve));fs.rmSync(workspace.directory,{recursive:true,force:true});
}
