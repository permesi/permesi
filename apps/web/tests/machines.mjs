// Machines of an application: adding one, its secrets, permissions, networks and its end.
import assert from 'node:assert/strict';

const time = '2026-10-05T07:04:00Z';
const day = 24 * 60 * 60 * 1000;
const inDays = days => new Date(Date.now() + days * day).toISOString();
const id = (group, number) => `${group}0000000-0000-4000-8000-${String(number).padStart(12, '0')}`;
const secretText = secret => `pms.${secret}.${'S'.repeat(43)}`;
const hostile = '<img src=x onerror="window.machineXss=true"> agent';

// What the server holds, and what it does next.
let active = false, machines = [], scopes = [], made = 0, recent = true, drop = false, hold = null, refuse = null;
const addresses = [];

const scope = (name, description, used_by_clients = false) => ({
  id: name, application_id: 'app', name, description, kind: 'application', created_at: time, updated_at: time, used_by_clients, used_by_machines: false,
});
const secret = (fields = {}) => ({id: id('5', ++made), created_at: time, expires_at: null, revoked_at: null, last_used_at: null, ...fields});
const machine = (name, names, fields = {}) => ({
  machine: {id: id('a', ++made), name, scopes: names, created_at: time, updated_at: time, disabled_at: null, last_used_at: null, ...fields},
  secrets: [secret()], seen_from: [],
});
const failure = (status, code, message) => [status, {error: {code, message}}];
const works = entry => !entry.revoked_at && (!entry.expires_at || Date.parse(entry.expires_at) > Date.now());

/** Answers the machine endpoints below `base`, or nothing. Browsers repeat a request whose connection broke, so a gateway that waited too long stands for a lost answer. */
export async function machineReply(method, url, input, base) {
  if (!active) return null;
  const path = url.pathname;
  if (method === 'GET' && path === `${base}/scopes`) return [200, scopes];
  if (path !== `${base}/machines` && !path.startsWith(`${base}/machines/`)) return null;
  addresses.push(url.pathname + url.search);
  const [machineId, part, secretId] = path.slice(`${base}/machines`.length + 1).split('/');
  if (method === 'GET' && !machineId) {
    const search = url.searchParams.get('q')?.toLowerCase();
    const state = url.searchParams.get('state');
    assert([null, 'active', 'stopped'].includes(state));
    const found = machines.filter(({machine, secrets}) => (!state || Boolean(machine.disabled_at) === (state === 'stopped')) && (!search || machine.name.toLowerCase().includes(search) || machine.id === search || secrets.some(entry => entry.id === search)));
    const start = url.searchParams.get('after') ? found.findIndex(({machine}) => machine.id === url.searchParams.get('after')) + 1 : 0;
    const items = found.slice(start, start + 50).map(({machine}) => machine);
    return [200, {items, next_cursor: start + 50 < found.length ? items.at(-1).id : null}];
  }
  const entry = machines.find(({machine}) => machine.id === machineId);
  if (machineId && !entry) return [404, ''];
  if (method === 'GET') return [200, {...entry, secrets: entry.secrets.toSorted((a, b) => works(b) - works(a))}];
  const old = failure(401, 'reauthentication_required', 'Recent authentication required.');
  const unconfirmed = (names, before) => {
    const shared = names.filter(name => !before.includes(name) && scopes.find(scope => scope.name === name).used_by_clients);
    return shared.length && !input.shared_with_people && failure(409, 'scope_shared_with_people', `People can get this scope too: ${shared.join(', ')}`);
  };
  if (method === 'POST' && !machineId) {
    assert.deepEqual(Object.keys(input).sort(), ['name', 'scopes', 'shared_with_people']);
    if (!recent) return old;
    if (refuse) return refuse;
    if (unconfirmed(input.scopes, [])) return unconfirmed(input.scopes, []);
    if (machines.some(({machine}) => machine.name === input.name)) return [409, 'This name or value is already in use.'];
    const created = machine(input.name, input.scopes);
    machines.unshift(created);
    if (drop) return [504, ''];
    return [201, {machine: created.machine, credential: {credential: created.secrets[0], client_secret: secretText(created.secrets[0].id), previous: null}}];
  }
  if (method === 'PATCH') {
    assert.equal(Object.keys(input).length, 1, 'One change at a time');
    if (input.disabled === false && !recent) return old;
    if (input.name !== undefined) entry.machine = {...entry.machine, name: input.name};
    if (input.disabled !== undefined) entry.machine = {...entry.machine, disabled_at: input.disabled ? time : null};
    if (input.disabled) entry.secrets = entry.secrets.map(value => ({...value, revoked_at: value.revoked_at ?? time}));
    return [200, entry.machine];
  }
  if (method === 'PUT' && part === 'scopes') {
    assert.deepEqual(Object.keys(input).sort(), ['scopes', 'shared_with_people']);
    if (input.scopes.some(name => !entry.machine.scopes.includes(name)) && !recent) return old;
    if (unconfirmed(input.scopes, entry.machine.scopes)) return unconfirmed(input.scopes, entry.machine.scopes);
    entry.machine = {...entry.machine, scopes: input.scopes};
    return [200, entry.machine];
  }
  if (method === 'POST' && part === 'secrets') {
    if (!recent) return old;
    await hold;
    const current = entry.secrets.find(value => !value.expires_at && !value.revoked_at);
    if (current?.id !== input.expected_current) return failure(409, 'secret_changed', 'The current secret is another one. Load the machine again.');
    if (current) current.expires_at = new Date(Date.now() + input.keep_old_seconds * 1000).toISOString();
    const created = secret();
    entry.secrets.unshift(created);
    if (drop) return [504, ''];
    return [201, {credential: created, client_secret: secretText(created.id), previous: current ?? null}];
  }
  assert.equal(method, 'DELETE');
  if (part) entry.secrets.find(value => value.id === secretId).revoked_at = time;
  else machines = machines.filter(value => value !== entry);
  return [204];
}

const says = text => `document.body.innerText.includes(${JSON.stringify(text)})`;
const dialog = name => `document.querySelector('#${name}')`;
const tick = name => `document.querySelector('input[name=machine-permission][value="${name}"]')`;
const shownSecret = "document.querySelector('#one-time-machine-secret')";
const rows = `document.querySelector('table[aria-label=Machines] tbody')`;
const list = label => `document.querySelector('ul[aria-label="${label}"]')`;

/** Uses the open application below `route`, whose API is at `base`. */
export async function checkMachines(tools) {
  active = true;
  await checkAdding(tools);
  await checkPermissions(tools);
  await checkSecrets(tools);
  await checkEnd(tools);
  await checkList(tools);
  assert(addresses.every(address => !/S{10}|pms\./.test(address)), 'A secret must never be part of an address');
  assert(!await tools.evaluate('window.machineXss===true'), 'A name must stay text');
  active = false;
}

/** Nothing the page keeps may have the secret after its window is closed. */
async function secretIsGone({evaluate}, text) {
  assert(!await evaluate(`[document.documentElement.innerHTML,location.href,JSON.stringify(localStorage),JSON.stringify(sessionStorage),JSON.stringify(history.state)].some(place=>place?.includes(${JSON.stringify(text)}))`), 'A closed window must leave no secret behind');
}

const posts = (requests, end) => requests.filter(({method, path}) => method === 'POST' && path.endsWith(end));

async function checkAdding(tools) {
  const {goto, wait, click, fill, evaluate, call, requests, screenshots, route} = tools;
  await goto(`${route}/machines`);
  await wait(says('No machines'));
  assert.equal(await evaluate("document.querySelector('nav[aria-label=Application] a[aria-current=page]').getAttribute('aria-label')"), 'Machines');
  assert(!await evaluate("document.querySelector('#machine-search')"), 'An empty list needs no search');
  await screenshots('machine-list-empty');
  await click('+ Add a machine');
  await wait(`${dialog('add-machine')}.open&&${says('This application has no permissions for machines yet.')}`);
  await screenshots('machine-add-without-permissions');
  assert.equal(await evaluate(`${dialog('add-machine')}.querySelector('a').getAttribute('href')`), `${route}/scopes`);
  await call('Input.dispatchKeyEvent', {type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27});
  await call('Input.dispatchKeyEvent', {type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27});
  await wait(`!${dialog('add-machine')}.open`);

  // A permission that was created meanwhile is there when the window opens again.
  scopes = [scope('metrics:read', 'Read metrics', true), scope('metrics:write', 'Send metrics'), scope('rules:read', 'Read the rules of alerts')];
  scopes.push({...scope('openid', 'OIDC openid scope'), kind: 'protocol'});
  await click('+ Add a machine');
  await wait(tick('metrics:write'));
  assert(!await evaluate(tick('openid')), 'A machine cannot have a scope about people');
  assert.equal(await evaluate('document.activeElement.id'), 'machine-name');
  const blocked = `${dialog('add-machine')}.querySelector('button[type=submit]').disabled`;
  assert(await evaluate(blocked), 'A machine needs a name');
  await fill('machine-name', hostile);
  await evaluate(`${tick('metrics:write')}.click()`);
  await wait(`!${blocked}`);
  await evaluate(`${tick('metrics:read')}.click()`);
  await wait(`${blocked}&&${says('I want both people and this machine to have it.')}`);
  await screenshots('machine-add-shared');
  await evaluate("document.querySelector('#add-machine-error-shared').click()");
  await wait(`!${blocked}`);
  await evaluate(`${tick('rules:read')}.click()`);
  await wait(blocked);
  await evaluate(`${tick('rules:read')}.click()`);
  await evaluate("document.querySelector('#add-machine-error-shared').click()");

  // An old sign-in keeps the draft, and nothing is sent again by itself.
  recent = false;
  await click('Add machine');
  await wait(`${dialog('add-machine-reauth')}.open&&!${dialog('add-machine')}.open`);
  await screenshots('machine-add-password');
  await click('Cancel');
  recent = true;
  await click('+ Add a machine');
  await wait(`document.querySelector('#machine-name').value===${JSON.stringify(hostile)}&&!${blocked}`);

  refuse = failure(409, 'machine_limit', 'The application has as many machines as this installation allows. Delete one that is not used any more.');
  await click('Add machine');
  await wait(says('as many machines as this installation allows'));
  await screenshots('machine-limit');
  refuse = null;
  await click('Add machine');
  await wait(shownSecret);
  const sent = posts(requests, '/machines');
  assert.equal(sent.length, 3, 'One refused for the sign-in, one for the limit, one that worked');
  assert.deepEqual(sent.at(-1).input, {name: hostile, scopes: ['metrics:write', 'metrics:read'], shared_with_people: true});
  const text = await evaluate(`${shownSecret}.textContent`);
  assert.equal(text, secretText(machines[0].secrets[0].id));
  await evaluate("Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{window.copiedValue=value;}}})");
  await click('Copy secret');
  await wait(says('Copied.'));
  assert.equal(await evaluate('window.copiedValue'), text);
  await evaluate('delete window.copiedValue');
  await wait(`!${says('Copied.')}`);
  await screenshots('machine-secret-once');
  await click('I saved the secret');
  await wait(`location.pathname===${JSON.stringify(`${route}/machines/${machines[0].machine.id}`)}&&document.querySelector('#machine-edit-name')`);
  await secretIsGone(tools, text);
  await call('Runtime.evaluate', {expression: 'history.back()'});
  await wait(`${rows}`);
  await secretIsGone(tools, text);

  // Without an answer the machine may exist, so the page says what to do and sends nothing.
  drop = true;
  await click('+ Add a machine');
  await wait(tick('metrics:write'));
  await fill('machine-name', 'Lost agent');
  await click('Add machine');
  await wait(says('No answer arrived.'));
  drop = false;
  assert.equal(posts(requests, '/machines').length, 4);
  await click('Close dialog');
  await click('Refresh');
  await wait(says('Lost agent'));
}

async function checkPermissions({goto, wait, click, fill, evaluate, requests, screenshots, route, pause}) {
  const agent = machine('Agent of server 12', ['metrics:write'], {last_used_at: inDays(-0.01)});
  agent.secrets[0].last_used_at = inDays(-0.01);
  const ended = secret({revoked_at: time});
  agent.secrets.push(ended);
  agent.seen_from = [
    {secret_id: agent.secrets[0].id, network: '203.0.113.9', first_seen: time, last_seen: inDays(-0.01), times: 1842},
    {secret_id: ended.id, network: '2001:db8:1234:5678::/64', first_seen: time, last_seen: time, times: 1},
    {secret_id: ended.id, network: null, first_seen: time, last_seen: time, times: 3},
  ];
  machines.unshift(agent);
  await goto(`${route}/machines/${agent.machine.id}`);
  await wait(list('Networks'));
  const networks = await evaluate(`${list('Networks')}.innerText`);
  for (const text of ['203.0.113.9', `Current secret ${agent.secrets[0].id.slice(0, 8)}, 1842 tokens`, 'Ended secret', '1 token\n', 'Unknown network']) assert(networks.includes(text), text);
  await screenshots('machine-page');

  // The ready texts have the real values and name only a file for the secret.
  await evaluate("document.querySelectorAll('details').forEach(details=>{details.open=true;})");
  const texts = await evaluate("[...document.querySelectorAll('pre')].map(text=>text.textContent)");
  assert.equal(texts.length, 3);
  assert(texts.every(text => !text.includes('pms.')));
  assert(texts[0].includes(`clientID=${agent.machine.id}\n`) && texts[2].includes('https://issuer.example.test/token'));
  await screenshots('machine-page-open');

  await fill('machine-edit-name', 'Agent of server 13');
  await wait(says('Unsaved changes'));
  await click('Save name');
  await wait(`${says('Name saved.')}&&!${says('Unsaved changes')}`);
  assert.equal(agent.machine.name, 'Agent of server 13');

  // A client got the permission after the page was loaded. Only the server knows, and the tick appears.
  scopes = scopes.map(value => value.name === 'rules:read' ? {...value, used_by_clients: true} : value);
  await evaluate(`${tick('rules:read')}.click()`);
  await click('Save permissions');
  await wait(says('I want both people and this machine to have it.'));
  assert.deepEqual(agent.machine.scopes, ['metrics:write']);
  await screenshots('machine-permissions-shared');
  await evaluate("document.querySelector('#machine-permissions-error-shared').click()");
  recent = false;
  await click('Save permissions');
  await wait(`${dialog('machine-permissions-reauth')}.open`);
  await click('Cancel');
  recent = true;
  await click('Save permissions');
  await wait(says('Permissions saved.'));
  assert.deepEqual(requests.at(-1).input, {scopes: ['metrics:write', 'rules:read'], shared_with_people: true});
  // Taking one away asks for nothing.
  recent = false;
  await evaluate(`${tick('rules:read')}.click()`);
  await click('Save permissions');
  await wait(`${says('Permissions saved.')}&&!${says('Unsaved changes')}`);
  assert.deepEqual(agent.machine.scopes, ['metrics:write']);
  recent = true;

  pause(true);
  await goto(`${route}/machines/${agent.machine.id}`);
  await wait(says('This application is paused.'));
  await screenshots('machine-paused');
  pause(false);
}

async function checkSecrets(tools) {
  const {goto, wait, click, evaluate, call, requests, screenshots, route} = tools;
  const agent = machines[0], first = agent.secrets[0].id;
  await goto(`${route}/machines/${agent.machine.id}`);
  await wait(list('Secrets that work'));
  await click('Create a new secret');
  await wait(`${dialog('new-machine-secret')}.open&&document.querySelector('#keep-old-secret').value==='86400'`);
  await screenshots('machine-secret-new');
  recent = false;
  await click('Create secret');
  await wait(`${dialog('new-machine-secret-reauth')}.open`);
  await click('Cancel');
  recent = true;
  await click('Create a new secret');
  // Neither a second click nor Escape changes anything while the request runs.
  let release;
  hold = new Promise(resolve => { release = resolve; });
  await click('Create secret');
  await wait(`${dialog('new-machine-secret')}.innerText.includes('Creating…')`);
  await call('Input.dispatchKeyEvent', {type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27});
  await call('Input.dispatchKeyEvent', {type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27});
  assert(await evaluate(`${dialog('new-machine-secret')}.open`));
  release();
  hold = null;
  await wait(shownSecret);
  const text = await evaluate(`${shownSecret}.textContent`);
  const sent = posts(requests, '/secrets').filter(({path}) => path.includes(agent.machine.id));
  assert.equal(sent.length, 2, 'One refused for the sign-in and one that worked');
  assert.deepEqual(sent.at(-1).input, {expected_current: first, keep_old_seconds: 86400});
  assert(await evaluate(says('The old secret works until')));
  await screenshots('machine-secret-new-once');
  await click('I saved the secret');
  await wait(`!${dialog('new-machine-secret')}.open&&!${shownSecret}`);
  await secretIsGone(tools, text);
  await wait(`${list('Secrets that work')}.children.length===2&&${says('Two secrets can work at the same time.')}`);
  assert(await evaluate("[...document.querySelectorAll('button')].find(button=>button.textContent==='Create a new secret').disabled"));
  await screenshots('machine-two-secrets');

  await evaluate(`[...${list('Secrets that work')}.children].find(row=>row.innerText.includes('Old')).querySelector('button[aria-label^="End secret"]').click()`);
  await wait(`${dialog('end-machine-secret')}.open&&${dialog('end-machine-secret')}.innerText.includes(${JSON.stringify(first)})`);
  await screenshots('machine-secret-end');
  await click('End secret');
  await wait(`!${dialog('end-machine-secret')}.open&&${list('Secrets that work')}.children.length===1&&${says('Secrets that no longer work (2)')}`);
  assert.equal(agent.secrets.find(value => value.id === first).revoked_at, time);

  // Another operator was faster.
  const before = agent.secrets.find(value => !value.revoked_at);
  await click('Create a new secret');
  await wait(`${dialog('new-machine-secret')}.open`);
  before.revoked_at = time;
  agent.secrets.unshift(secret());
  await click('Create secret');
  await wait(says('The current secret is another one.'));
  await click('Close dialog');
  // A lost answer leaves a secret that nobody saw. The page shows it and repeats nothing.
  drop = true;
  await click('Create a new secret');
  await click('Create secret');
  await wait(says('No answer arrived.'));
  drop = false;
  const tried = posts(requests, '/secrets').length;
  await click('Close dialog');
  await wait(`${list('Secrets that work')}.children.length===2`);
  assert.equal(posts(requests, '/secrets').length, tried);
}

async function checkEnd({wait, click, fill, evaluate, requests, screenshots, route}) {
  const agent = machines[0];
  await click('Stop machine');
  await wait(`${dialog('machine-status')}.open`);
  assert.equal(agent.machine.disabled_at, null, 'Opening the window stops nothing');
  await screenshots('machine-stop');
  recent = false;
  await click('Stop machine');
  await wait(`!${dialog('machine-status')}.open&&${says('No secret works, because the machine is stopped.')}`);
  assert(agent.machine.disabled_at, 'Stopping never waits for a password');
  assert(await evaluate("[...document.querySelectorAll('button')].find(button=>button.textContent==='Create a new secret').disabled"));
  await screenshots('machine-stopped');
  await click('Start machine');
  await click('Start machine');
  await wait(`${dialog('machine-status-reauth')}.open`);
  await click('Cancel');
  recent = true;
  await click('Start machine');
  await click('Start machine');
  await wait(says('No secret works. Create one, or the machine gets no tokens.'));
  await click('Create a new secret');
  await wait(`${dialog('new-machine-secret')}.open&&!document.querySelector('#keep-old-secret')`);
  await click('Create secret');
  await wait(shownSecret);
  assert.deepEqual(requests.findLast(({method, path}) => method === 'POST' && path.endsWith('/secrets')).input, {keep_old_seconds: 86400});
  await click('I saved the secret');

  await click('Delete machine');
  await wait(`${dialog('delete-machine')}.open`);
  const blocked = `${dialog('delete-machine')}.querySelector('button[type=submit]').disabled`;
  await fill('delete-machine-confirmation', 'agent of server 13');
  assert(await evaluate(blocked), 'The name must be exact');
  await screenshots('machine-delete');
  await fill('delete-machine-confirmation', 'Agent of server 13');
  await click('Delete machine');
  await wait(`location.pathname===${JSON.stringify(`${route}/machines`)}&&${rows}`);
  assert(!machines.includes(agent));
}

async function checkList({goto, wait, click, fill, evaluate, call, screenshots, route}) {
  const many = Array.from({length: 52}, (_, index) => machine(`Agent ${index + 1}`, ['metrics:write', 'metrics:read', 'rules:read', 'rules:write', 'jobs:read', 'jobs:write', 'runs:read'].slice(0, index % 8), index % 3 ? {last_used_at: time} : {disabled_at: time}));
  machines = [...many, ...machines];
  await goto(`${route}/machines`);
  await wait(`${rows}.children.length===50`);
  await wait(says('and 5 more'));
  const heights = `[...${rows}.children].map(row=>row.getBoundingClientRect().height)`;
  for (const [width, most] of [[1280, 56], [390, 100], [320, 100]]) {
    await call('Emulation.setDeviceMetricsOverride', {width, height: 950, deviceScaleFactor: 1, mobile: false});
    await wait(`Math.max(...${heights})<=${most}`);
  }
  await call('Emulation.setDeviceMetricsOverride', {width: 1280, height: 950, deviceScaleFactor: 1, mobile: false});
  // The whole row is the link, and the keyboard finds one link in it.
  assert(await evaluate(`[...${rows}.children].slice(0,5).every(row=>{const box=row.getBoundingClientRect(),link=row.querySelector('a');return row.querySelectorAll('a').length===1&&[0.02,0.5,0.98].every(part=>document.elementFromPoint(box.left+box.width*part,box.top+box.height/2)?.closest('a')===link);})`));
  await evaluate(`${rows}.querySelector('a').focus()`);
  await call('Input.dispatchKeyEvent', {type: 'keyDown', key: 'Enter', code: 'Enter', text: '\r', windowsVirtualKeyCode: 13});
  await call('Input.dispatchKeyEvent', {type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13});
  await wait(`location.pathname===${JSON.stringify(`${route}/machines/${many[0].machine.id}`)}`);
  await goto(`${route}/machines`);
  await wait(`${rows}.children.length===50`);
  await screenshots('machine-list');
  await click('Next');
  await wait(`${rows}.children.length===${machines.length - 50}`);

  // The state starts again at the first page and stays while searching.
  const show = state => evaluate(`(()=>{const select=document.querySelector('#machine-state');select.value='${state}';select.dispatchEvent(new Event('change',{bubbles:true}));})()`);
  const stopped = machines.filter(({machine}) => machine.disabled_at).length;
  await show('stopped');
  await wait(`${rows}.children.length===${stopped}&&!${rows}.innerText.includes('Active')`);
  await screenshots('machine-list-stopped');
  await fill('machine-search', 'agent 52');
  await click('Search');
  await wait(`${rows}.children.length===1&&${says('Agent 52')}`);
  await show('active');
  await wait(says('Nothing found'));
  await show('');
  await click('Search');
  await wait(`${rows}.children.length===1&&${says('Agent 52')}`);
  await fill('machine-search', many[3].secrets[0].id);
  await click('Search');
  await wait(`${rows}.children.length===1&&${says('Agent 4')}`);
  await fill('machine-search', 'nobody');
  await click('Search');
  await wait(says('Nothing found'));
  await screenshots('machine-search-empty');

  const reads = addresses.length;
  await fill('machine-search', ` ${secretText(many[3].secrets[0].id)}`);
  await click('Search');
  await wait(says('This looks like a secret, so it was not sent.'));
  assert.equal(await evaluate("document.querySelector('#machine-search').value"), '');
  assert.equal(addresses.length, reads, 'A secret in the search is not sent');
  await screenshots('machine-search-secret');
  await click('Clear');
  await wait(`${rows}.children.length===50`);
}
