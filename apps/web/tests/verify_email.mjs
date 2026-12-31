// Browser regression for the verify-email route, and for the human check on it, on signup and on
// password reset, against isolated loopback fixtures. The check's provider is a stand-in script.
// The page, the API and the admission service are three owned origins, as in production,
// so the credentialed verification POST and the admission fetch are really cross-origin.
// Every request is paused before it leaves the browser and anything outside those three
// origins is failed and reported. Requires Node 22+ (built-in WebSocket) and Chromium.
// All values are synthetic; the fixtures record booleans, never the values themselves.

import http from 'node:http';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {createBrowserWorkspace} from './browser_files.mjs';

const root = process.env.PERMESI_WEB_TEST_DIST
  ? path.resolve(process.env.PERMESI_WEB_TEST_DIST)
  : path.resolve(import.meta.dirname, '..', 'dist');
assert(fs.existsSync(path.join(root, 'index.html')), 'Run just web-build first');

const capability = 'synthetic-verification-capability';
const binding = 'synthetic-signup-binding';
// Names what it was requested for, as Genesis signs it: Permesi refuses it for another step.
const admission = purpose => `fixture-admission-${purpose}`;
const TIMEOUT_MS = 15000;

/** Reject when an awaited browser or fixture signal does not arrive; never a synchronization. */
const bounded = (promise, label) => {
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Error(`Timed out waiting for ${label}`)), TIMEOUT_MS);
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
};

const listen = async handler => {
  const server = http.createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {server, origin: `http://127.0.0.1:${server.address().port}`};
};

// Stands in for the provider's script: the case calls `solve` where a person would tick the box.
const provider = 'https://challenges.cloudflare.com';
const siteKey = 'fixture-site-key';
const widgetScript = `window.widgets=[];window.turnstile={
  render(place,options){window.widgets.push({options,removed:false,visible:place.isConnected});return String(window.widgets.length-1);},
  remove(id){window.widgets[Number(id)].removed=true;},
};
window.solve=token=>{const open=window.widgets.filter(widget=>!widget.removed);if(open.length!==1)throw Error('expected one widget, found '+open.length);open[0].options.callback(token);};`;
// Any two valid group elements are a well-formed registration response.
const element = Buffer.from('e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76', 'hex');
const registrationResponse = Buffer.concat([element, element]).toString('base64');
const checked = {
  '/v1/auth/resend-verification': 204,
  '/v1/auth/opaque/password-reset/request': 204,
  '/v1/auth/opaque/signup/start': 200,
};

// What the API fixture answers and what reached it. `gate` holds the verification reply.
const fixture = {session: null, reply: {status: 204}, gate: null, submissions: [], admissions: 0, settings: 0, presented: [], onSubmission() {}};
const resetFixture = (overrides = {}) =>
  Object.assign(fixture, {session: null, reply: {status: 204}, gate: null, submissions: [], admissions: 0, settings: 0, mintFails: false, raisable: false, requests: [], check: false, puzzle: null, refuse: false, checks: [], tickets: [], presented: [], onSubmission() {}}, overrides);

// Checks a solution as the server does, written from the description in the API document.
const solves = token => {
  const {puzzle, parts, bits} = fixture.puzzle;
  if (fixture.refuse || !token?.startsWith(`${puzzle}.`)) return false;
  const numbers = Buffer.from(token.slice(puzzle.length + 1), 'base64url');
  return numbers.length === parts * 8 && Array.from({length: parts}, (_, part) => {
    const hash = createHash('sha256').update(puzzle).update(Buffer.from([part])).update(numbers.subarray(part * 8, part * 8 + 8)).digest();
    return BigInt(`0x${hash.toString('hex')}`) >> BigInt(256 - bits) === 0n;
  }).every(Boolean);
};

const web = await listen((req, res) => {
  const pathname = new URL(req.url, 'http://fixture').pathname;
  if (pathname === '/config.js') {
    res.writeHead(200, {'Content-Type': 'application/javascript'});
    return res.end(`window.PERMESI_CONFIG=${JSON.stringify({api_base_url: api.origin, token_base_url: genesis.origin, client_id: '00000000-0000-0000-0000-000000000000', opaque_server_id: 'auth.permesi.dev'})};`);
  }
  const target = path.join(root, pathname);
  const file = target.startsWith(root + path.sep) && fs.existsSync(target) && fs.statSync(target).isFile() ? target : path.join(root, 'index.html');
  const types = {'.wasm': 'application/wasm', '.js': 'application/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.ico': 'image/x-icon'};
  res.writeHead(200, {'Content-Type': types[path.extname(file)] ?? 'text/html'});
  fs.createReadStream(file).pipe(res);
});
const api = await listen(async (req, res) => {
  const cors = {'Access-Control-Allow-Origin': web.origin, 'Access-Control-Allow-Credentials': 'true', 'Access-Control-Expose-Headers': 'retry-after,x-permesi-network-limited', Vary: 'Origin'};
  const pathname = new URL(req.url, 'http://fixture').pathname;
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {...cors, 'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': 'content-type,x-permesi-zero-token'});
    return res.end();
  }
  if (req.method === 'POST') fixture.presented.push(req.headers['x-permesi-zero-token']);
  if (req.method === 'GET' && pathname === '/v1/auth/session') {
    res.writeHead(fixture.session ? 200 : 401, {...cors, 'Content-Type': 'application/json'});
    return res.end(fixture.session ? JSON.stringify(fixture.session) : '');
  }
  if (req.method === 'POST' && pathname === '/v1/auth/verify-email') {
    let body = '';
    for await (const chunk of req) body += chunk;
    fixture.submissions.push({
      capability: JSON.parse(body).token === capability,
      admitted: req.headers['x-permesi-zero-token'] === admission('signup'),
      bound: (req.headers.cookie ?? '').split('; ').includes(`permesi_signup=${binding}`),
    });
    fixture.onSubmission();
    await fixture.gate;
    res.writeHead(fixture.reply.status, {...cors, ...fixture.reply.headers, 'Content-Type': 'application/json'});
    return res.end(fixture.reply.body ? JSON.stringify(fixture.reply.body) : '');
  }
  if (req.method === 'GET' && pathname === '/v1/auth/settings') {
    fixture.settings += 1;
    res.writeHead(200, {...cors, 'Content-Type': 'application/json'});
    return res.end(JSON.stringify({password_reset_enabled: true, email_registration_enabled: true}));
  }
  if (fixture.check && req.method === 'POST' && checked[pathname]) {
    let body = '';
    for await (const chunk of req) body += chunk;
    const token = JSON.parse(body).challenge_token ?? null;
    fixture.checks.push(token);
    const code = token ? 'challenge_failed' : 'challenge_required';
    const accepted = fixture.puzzle ? solves(token) : token === 'good';
    res.writeHead(accepted ? checked[pathname] : 403, {...cors, 'Content-Type': 'application/json'});
    if (!accepted) return res.end(JSON.stringify({error: {code, message: 'Fixture refusal.'}, human_check: fixture.puzzle ? {provider: 'proof_of_work', ...fixture.puzzle} : {provider: fixture.check === 'unknown' ? 'other' : 'turnstile', site_key: siteKey}}));
    return res.end(checked[pathname] === 200 ? JSON.stringify({registration_response: registrationResponse, signup_ticket: 'fixture-ticket'}) : '');
  }
  if (fixture.check && req.method === 'POST' && pathname === '/v1/auth/opaque/signup/finish') {
    let body = '';
    for await (const chunk of req) body += chunk;
    fixture.tickets.push(JSON.parse(body).signup_ticket);
    res.writeHead(201, {...cors, 'Content-Type': 'application/json'});
    return res.end(JSON.stringify({message: 'accepted'}));
  }
  if (req.method === 'POST' && pathname === '/v1/auth/resend-verification') {
    res.writeHead(429, {...cors, 'Retry-After': '1781', ...(fixture.raisable && {'X-Permesi-Network-Limited': '1'})});
    return res.end();
  }
  if (req.method === 'POST' && pathname === '/v1/auth/network-limit-requests') {
    let body = '';
    for await (const chunk of req) body += chunk;
    fixture.requests.push([JSON.parse(body), req.headers['x-permesi-zero-token'] === admission('limit')]);
    res.writeHead(204, cors);
    return res.end();
  }
  res.writeHead(404, cors);
  res.end();
});
const genesis = await listen((req, res) => {
  const {pathname, searchParams} = new URL(req.url, 'http://fixture');
  if (req.method !== 'GET' || pathname !== '/token') {
    res.writeHead(404);
    return res.end();
  }
  if (fixture.mintFails) {
    res.writeHead(503, {'Access-Control-Allow-Origin': web.origin});
    return res.end();
  }
  fixture.admissions += 1;
  res.writeHead(200, {'Access-Control-Allow-Origin': web.origin, 'Content-Type': 'application/json'});
  res.end(JSON.stringify({token: admission(searchParams.get('purpose'))}));
});
const owned = new Set([web.origin, api.origin, genesis.origin]);

const workspace = createBrowserWorkspace('permesi-verify-email-');
const browser = spawn('chromium', ['--headless', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE ::1, EXCLUDE [::1]', '--remote-debugging-port=0', `--user-data-dir=${workspace.profile}`, 'about:blank'], {stdio: ['ignore', 'ignore', 'pipe']});
// `close` follows the last Chromium process that shares the stderr pipe, not only the main one:
// a helper can still be flushing network state into the profile after `exit`.
const closed = once(browser, 'close');
let socket;
try {
  // Chromium prints its loopback DevTools endpoint once it listens; only that exact shape is accepted.
  const endpoint = await bounded(new Promise((resolve, reject) => {
    readline.createInterface({input: browser.stderr}).on('line', line => {
      const match = /^DevTools listening on (ws:\/\/127\.0\.0\.1:[0-9]{1,5}\/devtools\/browser\/[0-9a-f-]{36})$/.exec(line);
      if (match) resolve(match[1]);
    });
    closed.then(() => reject(Error('Chromium exited before DevTools was ready')));
  }), 'the Chromium DevTools endpoint');
  socket = new WebSocket(endpoint);
  await bounded(new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; }), 'the DevTools connection');
  let sequence = 0;
  const pending = new Map();
  const subscribers = new Set();
  socket.onmessage = event => {
    const message = JSON.parse(event.data);
    if (!message.id) return subscribers.forEach(subscriber => subscriber(message));
    const callback = pending.get(message.id);
    pending.delete(message.id);
    message.error ? callback.reject(Error(`${callback.method}: ${message.error.message}`)) : callback.resolve(message.result);
  };
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++sequence;
    pending.set(id, {resolve, reject, method});
    socket.send(JSON.stringify({id, method, params, sessionId}));
  });

  /** Open the route in a new browser context: no cookies, storage or history from another case. */
  const openPage = async ({route = '/verify-email', fragment = '', signedIn = false, fragmentRemovalFails = false} = {}) => {
    const {browserContextId} = await send('Target.createBrowserContext');
    const {targetId} = await send('Target.createTarget', {url: 'about:blank', browserContextId});
    const {sessionId} = await send('Target.attachToTarget', {targetId, flatten: true});
    const call = (method, params) => send(method, params, sessionId);
    const requests = [];
    const exceptions = [];
    const lostRequests = [];
    let onLoad = () => {};
    const subscriber = message => {
      if (message.sessionId !== sessionId) return;
      if (message.method === 'Runtime.exceptionThrown') exceptions.push(message.params.exceptionDetails.text);
      if (message.method === 'Page.loadEventFired') onLoad();
      if (message.method !== 'Fetch.requestPaused') return;
      const url = new URL(message.params.request.url);
      requests.push({method: message.params.request.method, origin: url.origin, path: url.pathname});
      const {requestId} = message.params;
      // The decision is not awaited, so a refusal is recorded here and fails the case when it closes.
      const scripted = fixture.check === 'loads' && url.origin === provider;
      (owned.has(url.origin) ? call('Fetch.continueRequest', {requestId})
        : scripted ? call('Fetch.fulfillRequest', {requestId, responseCode: 200, responseHeaders: [{name: 'Content-Type', value: 'application/javascript'}], body: Buffer.from(widgetScript).toString('base64')}) : call('Fetch.failRequest', {requestId, errorReason: 'BlockedByClient'}))
        .catch(error => lostRequests.push(error.message));
    };
    subscribers.add(subscriber);
    await call('Runtime.enable');
    await call('Page.enable');
    await call('Fetch.enable', {patterns: [{urlPattern: '*'}]});
    await call('Network.setCookie', {name: 'permesi_signup', value: binding, url: api.origin, httpOnly: true, sameSite: 'Lax'});
    if (signedIn) await call('Page.addScriptToEvaluateOnNewDocument', {source: "localStorage.setItem('permesi_logged_in','true');"});
    // Refuse any history rewrite that would drop the fragment, as a browser that denies it would.
    if (fragmentRemovalFails) await call('Page.addScriptToEvaluateOnNewDocument', {source: "History.prototype.replaceState=function(state,unused,url){if(location.hash&&!String(url??location.href).includes('#'))throw new DOMException('fixture refusal','SecurityError');};"});

    const evaluate = async expression => {
      const result = await call('Runtime.evaluate', {expression, returnByValue: true, awaitPromise: true});
      if (result.exceptionDetails) throw Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text);
      return result.result.value;
    };
    const load = async action => {
      const loaded = bounded(new Promise(resolve => { onLoad = resolve; }), 'the page load event');
      await action();
      await loaded;
    };
    const buttons = async name => {
      const {root: document} = await call('DOM.getDocument', {depth: 0});
      const {nodes} = await call('Accessibility.queryAXTree', {backendNodeId: document.backendNodeId, role: 'button', accessibleName: name});
      return nodes.filter(node => !node.ignored).map(node => ({backendNodeId: node.backendDOMNodeId, disabled: node.properties?.some(property => property.name === 'disabled' && property.value.value) ?? false}));
    };
    const page = {
      evaluate, buttons,
      open: () => load(() => call('Page.navigate', {url: `${web.origin}${route}${fragment}`})),
      reload: () => load(() => call('Page.reload')),
      /** Resolve when the document reaches a state; a DOM mutation drives the check, not a clock. */
      reach: (label, predicate) => evaluate(`new Promise((resolve,reject)=>{const holds=()=>{try{return Boolean(${predicate});}catch{return false;}};if(holds())return resolve(true);const observer=new MutationObserver(()=>{if(holds()){observer.disconnect();clearTimeout(timer);resolve(true);}});const timer=setTimeout(()=>{observer.disconnect();reject(new Error(${JSON.stringify(`Timed out waiting for ${label}`)}));},${TIMEOUT_MS});observer.observe(document,{subtree:true,childList:true,attributes:true,characterData:true});})`),
      /** Requests leave the browser in the order they were issued, so everything asked for before this one is already recorded. */
      settle: () => evaluate("fetch('/request-boundary').then(response=>response.status)"),
      verificationTraffic: () => requests.filter(request => (request.origin === genesis.origin) || (request.origin === api.origin && request.path === '/v1/auth/verify-email')),
      offOrigin: () => requests.filter(request => !owned.has(request.origin)),
      history: async () => (await call('Page.getNavigationHistory')).entries.map(entry => new URL(entry.url)),
      async pressWithPointer(button) {
        await call('DOM.scrollIntoViewIfNeeded', {backendNodeId: button.backendNodeId});
        const {model} = await call('DOM.getBoxModel', {backendNodeId: button.backendNodeId});
        const [left, top, , , right, bottom] = model.border;
        assert(right > left && bottom > top, 'The control must have a visible box');
        const point = {x: (left + right) / 2, y: (top + bottom) / 2, button: 'left', clickCount: 1};
        await call('Input.dispatchMouseEvent', {type: 'mousePressed', ...point});
        await call('Input.dispatchMouseEvent', {type: 'mouseReleased', ...point});
      },
      async pressWithKeyboard(button) {
        await call('DOM.focus', {backendNodeId: button.backendNodeId});
        const key = {key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13};
        await call('Input.dispatchKeyEvent', {type: 'keyDown', text: '\r', ...key});
        await call('Input.dispatchKeyEvent', {type: 'keyUp', ...key});
      },
      /** Nothing may have asked for admission or submitted, and nothing may have left the owned origins. */
      async assertNoVerificationTraffic(context) {
        await page.settle();
        assert.deepEqual(page.verificationTraffic(), [], `${context}: no admission or verification request`);
        assert.deepEqual([fixture.admissions, fixture.submissions.length], [0, 0], `${context}: nothing reached the fixtures`);
      },
      /** Every case ends here: nothing left the owned origins, no request was lost, the page raised no exception. */
      async close(outside = []) {
        assert.deepEqual([page.offOrigin().map(request => request.origin + request.path), lostRequests, exceptions], [outside, [], []], 'No off-origin request, lost request or page exception');
        subscribers.delete(subscriber);
        await send('Target.disposeBrowserContext', {browserContextId});
      },
    };
    return page;
  };
  const heading = "document.querySelector('h1')?.textContent.trim()==='Verify your email'";
  const alert = "document.querySelector('[role=alert]')";
  const holdsCapability = "JSON.stringify([location.href,{...localStorage},{...sessionStorage},document.cookie]).includes(" + JSON.stringify(capability) + ")";

  // Opening the mailed link is passive: the fragment is removed at once and nothing is sent.
  // One press then submits exactly once, with this browser's signup binding.
  {
    let release;
    resetFixture({gate: new Promise(resolve => { release = resolve; })});
    const page = await openPage({fragment: `#token=${capability}`});
    await page.open();
    await page.reach('the verify-email page', heading);
    const [verify, ...others] = await page.buttons('Verify email');
    assert(verify && !verify.disabled && others.length === 0, 'One enabled Verify email button is offered');
    assert.equal(await page.evaluate('location.pathname+location.search+location.hash'), '/verify-email', 'The fragment is removed at mount');
    assert.equal(await page.evaluate(holdsCapability), false, 'The capability stays out of the URL and browser storage');
    const entries = await page.history();
    assert(entries.every(entry => entry.hash === ''), 'No history entry keeps the fragment');
    assert.equal(entries.filter(entry => entry.pathname === '/verify-email').length, 1, 'The fragment is replaced, not pushed');
    await page.assertNoVerificationTraffic('passive mount');
    assert.deepEqual(await page.evaluate("[...document.querySelectorAll('link,script,img')].filter(node=>/preconnect|dns-prefetch/.test(node.rel??'')||new URL(node.href||node.src||location.href,location.href).origin!==location.origin).length"), 0, 'The shipped shell names no other origin');

    const arrived = bounded(new Promise(resolve => { fixture.onSubmission = resolve; }), 'the verification request');
    await page.pressWithPointer(verify);
    await arrived;
    assert.deepEqual(await page.buttons('Verify email'), [{backendNodeId: verify.backendNodeId, disabled: true}], 'The pending action is locked in place');
    await page.pressWithPointer(verify);
    await page.settle();
    release();
    await page.reach('the verified state', `${alert}&&!document.querySelector('#resend_email')`);
    assert.equal((await page.buttons('Continue to sign in')).length, 1);
    assert.deepEqual(await page.buttons('Verify email'), []);
    assert.deepEqual(fixture.submissions, [{capability: true, admitted: true, bound: true}], 'Exactly one credentialed submission');
    assert.equal(fixture.admissions, 1);
    await page.close();
  }

  // A refused link reports the server's answer, keeps resend, and cannot be submitted again:
  // the capability lived only in memory, so neither a second press nor a reload resends it.
  {
    const message = 'Fixture refused this link.';
    resetFixture({reply: {status: 400, body: {error: {code: 'invalid_token', message}}}});
    const page = await openPage({fragment: `#token=${capability}`});
    await page.open();
    await page.reach('the verify-email page', heading);
    const [verify] = await page.buttons('Verify email');
    assert(verify, 'Verify email is offered');
    await page.pressWithKeyboard(verify);
    await page.reach('the refusal', `${alert}?.textContent.includes(${JSON.stringify(message)})`);
    assert.deepEqual(await page.buttons('Verify email'), []);
    assert.equal((await page.buttons('Resend verification')).length, 1);
    await page.reload();
    await page.reach('the reloaded page', alert);
    assert.deepEqual(await page.buttons('Verify email'), []);
    await page.settle();
    assert.deepEqual([fixture.submissions.length, fixture.admissions], [1, 1], 'A reload sends nothing');
    await page.close();
  }

  // A blocked network sees how long to wait. The button is locked until then, and the link, which
  // the server did not look at, still works afterwards.
  {
    const body = {error: {code: 'rate_limited', message: 'Rate limited'}};
    resetFixture({reply: {status: 429, headers: {'Retry-After': '3'}, body}});
    const page = await openPage({fragment: `#token=${capability}`});
    await page.open();
    await page.reach('the verify-email page', heading);
    const [verify] = await page.buttons('Verify email');
    await page.pressWithPointer(verify);
    await page.reach('the countdown', `/Try again in 0:0[123]/.test(${alert}?.textContent)&&${alert}.querySelector('svg')`);
    const [locked] = await page.buttons('Verify email');
    assert.equal(locked.disabled, true, 'Nothing can be sent while the network is blocked');
    await page.pressWithPointer(locked);
    fixture.reply = {status: 204};
    await page.reach('the end of the wait', `!${alert}`);
    assert.equal(fixture.submissions.length, 1, 'The countdown sends nothing by itself');
    const [again] = await page.buttons('Verify email');
    assert.equal(again.disabled, false);
    await page.pressWithPointer(again);
    await page.reach('the verified state', `${alert}?.textContent.includes('Email verified')`);
    assert.deepEqual(fixture.submissions.map(submission => submission.capability), [true, true]);
    await page.close();
  }

  // A refusal for now, with no time worth counting down, keeps the link too.
  for (const headers of [{}, {'Retry-After': '1'}]) {
    resetFixture({reply: {status: 429, headers, body: {error: {code: 'rate_limited', message: 'Rate limited'}}}});
    const page = await openPage({fragment: `#token=${capability}`});
    await page.open();
    await page.reach('the verify-email page', heading);
    await page.pressWithPointer((await page.buttons('Verify email'))[0]);
    await page.reach('the refusal', `${alert}?.textContent.includes('Your link still works')`);
    fixture.reply = {status: 204};
    await page.pressWithPointer((await page.buttons('Verify email'))[0]);
    await page.reach('the verified state', `${alert}?.textContent.includes('Email verified')`);
    assert.deepEqual(fixture.submissions.map(submission => submission.capability), [true, true]);
    await page.close();
  }

  // Without an admission token nothing was sent, so the link is kept for another press.
  {
    resetFixture({mintFails: true});
    const page = await openPage({fragment: `#token=${capability}`});
    await page.open();
    await page.reach('the verify-email page', heading);
    await page.pressWithPointer((await page.buttons('Verify email'))[0]);
    await page.reach('the failure', `${alert}?.textContent.includes('Your link still works')`);
    assert.equal(fixture.submissions.length, 0);
    assert.deepEqual(await page.buttons('Resend verification'), []);
    fixture.mintFails = false;
    await page.pressWithPointer((await page.buttons('Verify email'))[0]);
    await page.reach('the verified state', `${alert}?.textContent.includes('Email verified')`);
    assert.deepEqual([fixture.submissions.length, fixture.admissions], [1, 1]);
    await page.close();
  }

  // Asking for a higher limit is offered only when the whole network is blocked, and sends the
  // note once.
  for (const raisable of [false, true]) {
    resetFixture({raisable});
    const page = await openPage({fragment: ''});
    await page.open();
    await page.reach('the resend form', "document.querySelector('input[type=email]')");
    const type = (selector, value) => page.evaluate(`(()=>{const e=document.querySelector('${selector}');e.value='${value}';e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
    await type('input[type=email]', 'alice@example.com');
    await page.pressWithPointer((await page.buttons('Resend verification'))[0]);
    await page.reach('the countdown', "/Try again in 29:/.test(document.querySelector('.wait-notice')?.textContent)");
    const [ask] = await page.buttons('Request a higher limit');
    assert.equal(Boolean(ask), raisable);
    if (raisable) {
      await page.pressWithPointer(ask);
      await page.reach('the note', "document.querySelector('.wait-notice textarea')");
      await type('.wait-notice textarea', ' An office ');
      await page.pressWithPointer((await page.buttons('Send request'))[0]);
      await page.reach('the confirmation', "document.querySelector('.wait-notice').textContent.includes('Request received')");
      assert.deepEqual(fixture.requests, [[{note: 'An office'}, true]]);
      assert.deepEqual(await page.buttons('Send request'), []);
    }
    await page.close();
  }

  // The human check: its script loads only when the server asks, a refused token starts a fresh
  // check, and the token goes out once. Signup then returns the ticket of its start.
  const fill = (page, fields) => page.evaluate(`(()=>{for(const [id,value] of ${JSON.stringify(fields)}){const e=document.getElementById(id);e.value=value;e.dispatchEvent(new Event('input',{bubbles:true}));}})()`);
  const apiScript = `${provider}/turnstile/v0/api.js`;
  const email = 'alice@example.com', password = 'a long enough password';
  for (const {route, action, button, fields, done} of [
    {route: '/verify-email', action: 'resend', button: 'Resend verification', fields: [['resend_email', email]], done: 'a new link is on the way'},
    {route: '/forgot-password', action: 'reset', button: 'Send reset link', fields: [['forgot_email', email]], done: 'a reset link is on the way'},
    {route: '/signup', action: 'signup', button: 'Create account', fields: [['email', email], ['password', password], ['confirm_password', password]], done: 'Check your email to verify your account'},
  ]) {
    resetFixture({check: 'loads'});
    const page = await openPage({route});
    await page.open();
    await page.reach('the form', `document.getElementById('${fields[0][0]}')`);
    await fill(page, fields);
    await page.settle();
    assert.deepEqual(page.offOrigin(), [], 'Nothing is loaded before the server asks');
    await page.pressWithPointer((await page.buttons(button))[0]);
    await page.reach('the check', 'window.widgets?.length===1');
    assert.deepEqual(await page.evaluate('(({options,visible})=>[options.sitekey,options.action,visible])(window.widgets[0])'), [siteKey, action, true]);
    await page.evaluate("window.solve('bad')");
    await page.reach('a fresh check', 'window.widgets.length===2&&window.widgets[0].removed');
    assert.match(await page.evaluate("document.querySelector('.human-check').textContent"), /was not accepted/);
    await page.evaluate("window.solve('good')");
    await page.reach('the result', `document.querySelector('main').textContent.includes('${done}')`);
    assert.equal(await page.evaluate("document.querySelector('.human-check')===null&&window.widgets.every(widget=>widget.removed)"), true);
    assert.deepEqual(fixture.checks, [null, 'bad', 'good']);
    assert.deepEqual([...new Set(fixture.presented)], [admission(action === 'reset' ? 'reset' : 'signup')], 'Every request names its step');
    // Signup and reset read their availability once. The refusal brings the site key.
    assert.equal(fixture.settings, action === 'resend' ? 0 : 1);
    assert.deepEqual(fixture.tickets, action === 'signup' ? ['fixture-ticket'] : []);
    await page.close([apiScript]);
  }

  // The puzzle instead of a widget: the browser solves it alone and sends the form once more.
  const box = "document.querySelector('.human-check')";
  const boxSays = text => `${box}?.textContent.includes(${JSON.stringify(text)})`;
  for (const {route, button, fields, done} of [
    {route: '/verify-email', button: 'Resend verification', fields: [['resend_email', email]], done: 'a new link is on the way'},
    {route: '/forgot-password', button: 'Send reset link', fields: [['forgot_email', email]], done: 'a reset link is on the way'},
    {route: '/signup', button: 'Create account', fields: [['email', email], ['password', password], ['confirm_password', password]], done: 'Check your email to verify your account'},
  ]) {
    resetFixture({check: 'puzzle', puzzle: {puzzle: 'first-puzzle', parts: 16, bits: 8}});
    const page = await openPage({route});
    await page.open();
    await page.reach('the form', `document.getElementById('${fields[0][0]}')`);
    await fill(page, fields);
    await page.pressWithPointer((await page.buttons(button))[0]);
    await page.reach('the result', `document.querySelector('main').textContent.includes('${done}')`);
    assert.equal(fixture.checks.length, 2);
    assert(solves(fixture.checks[1]));
    // Nothing but this site and its two services was asked.
    await page.close();
  }

  // One that takes long: the form keeps what it will send, and the visitor can stop and go on.
  {
    resetFixture({check: 'puzzle', puzzle: {puzzle: 'long-puzzle', parts: 16, bits: 22}});
    const page = await openPage({route: '/forgot-password'});
    await page.open();
    await page.reach('the form', "document.getElementById('forgot_email')");
    await fill(page, [['forgot_email', email]]);
    await page.pressWithPointer((await page.buttons('Send reset link'))[0]);
    await page.reach('the box', boxSays('Solving a short puzzle'));
    const field = "document.getElementById('forgot_email').disabled";
    assert.equal(await page.evaluate(field), true);
    assert.equal(await page.evaluate(`${box}.querySelector('[role=progressbar]').getAttribute('aria-valuemax')`), '16');
    await page.reach('the keyboard on Cancel', "document.activeElement.textContent.trim()==='Cancel'");
    // The page draws and answers while it computes.
    assert(await page.evaluate("new Promise(done=>{let frames=0;const until=performance.now()+500;const next=()=>{frames+=1;performance.now()<until?requestAnimationFrame(next):done(frames);};requestAnimationFrame(next);})") > 8);
    await page.pressWithPointer((await page.buttons('Cancel'))[0]);
    await page.reach('the stop', boxSays('Stopped. Nothing was sent.'));
    assert.equal(await page.evaluate(field), false);
    await page.reach('the keyboard on Start again', "document.activeElement.textContent.trim()==='Start again'");
    await page.pressWithPointer((await page.buttons('Start again'))[0]);
    await page.reach('the box again', boxSays('Solving a short puzzle'));
    await page.pressWithPointer((await page.buttons('Cancel'))[0]);
    await page.reach('the stop', boxSays('Stopped. Nothing was sent.'));
    assert.deepEqual(fixture.checks, [null]);

    // Coming back to a puzzle that is too old asks for another one instead of solving it.
    fixture.puzzle = {puzzle: 'fresh-puzzle', parts: 16, bits: 22};
    await page.evaluate("(()=>{const now=Date.now;window.unshift=()=>{Date.now=now;};Date.now=()=>now()+600000;})()");
    await page.pressWithPointer((await page.buttons('Start again'))[0]);
    await page.reach('a new puzzle', `document.getElementById('forgot_email').disabled&&${boxSays('Solving a short puzzle')}`);
    assert.deepEqual(fixture.checks, [null, '']);
    await page.pressWithPointer((await page.buttons('Cancel'))[0]);
    await page.reach('the stop', boxSays('Stopped. Nothing was sent.'));
    fixture.checks = [null];
    await page.evaluate('window.unshift()');

    // The form's own button asks anew. A refused solution then waits for a click.
    fixture.puzzle = {puzzle: 'short-puzzle', parts: 2, bits: 4};
    fixture.refuse = true;
    await page.pressWithPointer((await page.buttons('Send reset link'))[0]);
    await page.reach('the refusal', boxSays('The solution was not accepted.'));
    await page.settle();
    assert.equal(fixture.checks.length, 3, 'A refused solution starts nothing by itself');
    fixture.refuse = false;
    await page.pressWithPointer((await page.buttons('Try again'))[0]);
    await page.reach('the result', "document.querySelector('main').textContent.includes('a reset link is on the way')");
    assert.equal(fixture.checks.length, 4);
    await page.close();
  }

  // A puzzle that would take for ever is not started.
  {
    resetFixture({check: 'puzzle', puzzle: {puzzle: 'endless-puzzle', parts: 16, bits: 60}});
    const page = await openPage({route: '/forgot-password'});
    await page.open();
    await page.reach('the form', "document.getElementById('forgot_email')");
    await fill(page, [['forgot_email', email]]);
    await page.pressWithPointer((await page.buttons('Send reset link'))[0]);
    await page.reach('the explanation', `${alert}?.textContent.includes('cannot show the check')`);
    assert.deepEqual(fixture.checks, [null]);
    await page.close();
  }

  // A check this page does not know is explained, and nothing is loaded for it.
  {
    resetFixture({check: 'unknown'});
    const page = await openPage({route: '/forgot-password'});
    await page.open();
    await page.reach('the form', "document.getElementById('forgot_email')");
    await fill(page, [['forgot_email', email]]);
    await page.pressWithPointer((await page.buttons('Send reset link'))[0]);
    await page.reach('the explanation', `${alert}?.textContent.includes('cannot show the check')`);
    assert.deepEqual(await page.buttons('Try again'), []);
    await page.close();
  }

  // A blocked script is explained, and trying again loads it.
  {
    resetFixture({check: 'blocked'});
    const page = await openPage({route: '/forgot-password'});
    await page.open();
    await page.reach('the form', "document.getElementById('forgot_email')");
    await fill(page, [['forgot_email', email]]);
    await page.pressWithPointer((await page.buttons('Send reset link'))[0]);
    await page.reach('the explanation', `${alert}?.textContent.includes('could not be loaded')`);
    fixture.check = 'loads';
    await page.pressWithPointer((await page.buttons('Try again'))[0]);
    await page.reach('the check', 'window.widgets?.length===1');
    await page.evaluate("window.solve('good')");
    await page.reach('the result', "document.querySelector('main').textContent.includes('a reset link is on the way')");
    assert.deepEqual(fixture.checks, [null, 'good']);
    await page.close([apiScript, apiScript]);
  }

  // Without a usable capability there is nothing to press and nothing is sent.
  for (const fragment of ['', '#token=', '#other=1']) {
    resetFixture();
    const page = await openPage({fragment});
    await page.open();
    await page.reach('the verify-email page', heading);
    assert.deepEqual(await page.buttons('Verify email'), [], `fragment "${fragment}" offers no verification`);
    assert(await page.evaluate(`Boolean(${alert})`), `fragment "${fragment}" is reported as unusable`);
    assert.equal(await page.evaluate('location.pathname+location.search+location.hash'), '/verify-email');
    assert.equal((await page.buttons('Resend verification')).length, 1);
    await page.assertNoVerificationTraffic(`fragment "${fragment}"`);
    await page.close();
  }

  // A signed-in browser is not offered verification, and the fragment is still removed.
  {
    resetFixture({session: {user_id: 'a4ce5e44-b738-48dd-8c2e-0eb930aa0c8b', email: 'ui@example.test', is_operator: false, session_kind: 'full', totp_enabled: false, webauthn_enabled: false}});
    const page = await openPage({fragment: `#token=${capability}`, signedIn: true});
    await page.open();
    await page.reach('the signed-in page', "document.querySelector('h1')&&!document.querySelector('[role=status]')");
    assert.equal(await page.evaluate(heading), false, 'The verification page is withheld from a signed-in browser');
    assert.deepEqual(await page.buttons('Verify email'), []);
    assert.equal(await page.evaluate(holdsCapability), false);
    await page.assertNoVerificationTraffic('signed-in browser');
    await page.close();
  }

  // When the browser refuses to rewrite history the page fails closed: no action is offered,
  // nothing is sent, and it does not navigate, which would leave the fragment in history.
  {
    resetFixture();
    const page = await openPage({fragment: `#token=${capability}`, fragmentRemovalFails: true});
    await page.open();
    await page.reach('the verify-email page', heading);
    assert.deepEqual(await page.buttons('Verify email'), [], 'No verification is offered while the fragment stays in the URL');
    assert(await page.evaluate(`Boolean(${alert})`), 'The refusal is reported');
    await page.assertNoVerificationTraffic('refused history rewrite');
    assert.equal((await page.history()).filter(entry => entry.pathname === '/verify-email').length, 1, 'No navigation is attempted');
    await page.close();
  }
  console.log('Verify-email browser passed: 17 cases (passive mount and single press, refusal and reload, wait and retry, 2 refusals for now, no admission token, 2 blocked networks, 4 human checks, 5 puzzles, 3 unusable fragments, signed-in gating, refused history rewrite).');
} finally {
  // A DevTools close lets Chromium remove the files it keeps outside the profile; a signal
  // leaves them in the temporary directory. A browser that will not go is killed.
  if (socket?.readyState === WebSocket.OPEN) {
    // Whatever the browser still reports while it shuts down belongs to no case.
    socket.onmessage = null;
    socket.send(JSON.stringify({id: 0, method: 'Browser.close'}));
  } else browser.kill('SIGTERM');
  await bounded(closed, 'Chromium to exit').catch(() => {
    browser.kill('SIGKILL');
    return closed;
  });
  fs.rmSync(workspace.directory, {recursive: true, force: true});
  for (const {server} of [web, api, genesis]) server.close();
}
