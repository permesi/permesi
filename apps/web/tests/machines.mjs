// Machines of an application: adding one, its secrets, permissions, networks and its end.
import assert from 'node:assert/strict';

const time = '2026-10-05T07:04:00Z';
const day = 24 * 60 * 60 * 1000;
const inDays = days => new Date(Date.now() + days * day).toISOString();
const id = (group, number) => `${group}0000000-0000-4000-8000-${String(number).padStart(12, '0')}`;
const secretText = secret => `pms.${secret}.${'S'.repeat(43)}`;
const hostile = '<img src=x onerror="window.machineXss=true"> agent';

// What the server holds, and what it does next.
let active = false, machines = [], scopes = [], made = 0, recent = true, drop = false, cut = false, unreadable = false, lost = '', hold = null, refuse = null;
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

/** Answers the machine endpoints below `base`, or nothing. Browsers repeat a request whose connection broke, so a gateway that waited too long stands for a lost answer. `cut` breaks the connection once after the change, as 'broken' tells the caller. */
export async function machineReply(method, url, input, base) {
  if (!active) return null;
  const path = url.pathname;
  if (method === 'GET' && path === `${base}/scopes`) return [200, scopes];
  if (path !== `${base}/machines` && !path.startsWith(`${base}/machines/`)) return null;
  addresses.push(url.pathname + url.search);
  const [machineId, part, secretId] = path.slice(`${base}/machines`.length + 1).split('/');
  const broken = () => { cut = false; return 'broken'; };
  if (method === 'GET' && !machineId) {
    const search = url.searchParams.get('q')?.toLowerCase();
    const state = url.searchParams.get('state');
    assert([null, 'active', 'stopped'].includes(state));
    const found = machines.filter(({machine, secrets}) => (!state || Boolean(machine.disabled_at) === (state === 'stopped')) && (!search || machine.name.toLowerCase().includes(search) || machine.id === search || secrets.some(entry => entry.id === search)));
    if (url.searchParams.get('after') && !machines.some(({machine}) => machine.id === url.searchParams.get('after'))) return [400, 'Invalid cursor.'];
    const start = url.searchParams.get('after') ? found.findIndex(({machine}) => machine.id === url.searchParams.get('after')) + 1 : 0;
    const items = found.slice(start, start + 50).map(({machine}) => machine);
    return [200, {items, next_cursor: start + 50 < found.length ? items.at(-1).id : null}];
  }
  const entry = machines.find(({machine}) => machine.id === machineId);
  if (machineId && !entry) return [404, ''];
  if (method === 'GET' && unreadable) return [503, ''];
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
    if (cut) return broken();
    if (drop) return [504, ''];
    return [201, {machine: created.machine, credential: {credential: created.secrets[0], client_secret: secretText(created.secrets[0].id), previous: null}}];
  }
  // A lost answer comes after the change, or the request never arrived.
  const answered = reply => lost === 'after' ? [504, ''] : reply;
  if (method !== 'POST' && lost === 'before') return [504, ''];
  if (method === 'PATCH') {
    assert.equal(Object.keys(input).length, 1, 'One change at a time');
    if (input.disabled === false && !recent) return old;
    if (input.name !== undefined) entry.machine = {...entry.machine, name: input.name};
    if (input.disabled !== undefined) entry.machine = {...entry.machine, disabled_at: input.disabled ? time : null};
    if (input.disabled) entry.secrets = entry.secrets.map(value => ({...value, revoked_at: value.revoked_at ?? time}));
    return answered([200, entry.machine]);
  }
  if (method === 'PUT' && part === 'scopes') {
    assert.deepEqual(Object.keys(input).sort(), ['expected_scopes', 'scopes', 'shared_with_people']);
    if (input.expected_scopes.toSorted().join() !== entry.machine.scopes.toSorted().join()) return failure(409, 'scopes_changed', 'Somebody changed the permissions meanwhile. Load the machine again.');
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
    if (current && entry.secrets.filter(works).length > 1) return failure(409, 'two_valid_secrets', 'Two secrets are valid. End one first.');
    if (current) current.expires_at = new Date(Date.now() + input.keep_old_seconds * 1000).toISOString();
    const created = secret();
    entry.secrets.unshift(created);
    if (cut) return broken();
    if (drop) return [504, ''];
    return [201, {credential: created, client_secret: secretText(created.id), previous: current ?? null}];
  }
  assert.equal(method, 'DELETE');
  if (part) entry.secrets.find(value => value.id === secretId).revoked_at = time;
  else machines = machines.filter(value => value !== entry);
  return answered([204]);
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
  await checkTwoOperators(tools);
  await checkSecrets(tools);
  await checkEnd(tools);
  await checkLostAnswers(tools);
  await checkList(tools);
  assert(addresses.every(address => !/S{10}|pms\./.test(address)), 'A secret must never be part of an address');
  assert(!await tools.evaluate('window.machineXss===true'), 'A name must stay text');
  active = false;
}

/** Nothing the page keeps may have the secret after its window is closed. */
async function secretIsGone({evaluate}, text) {
  assert(!await evaluate(`[document.documentElement.innerHTML,location.href,JSON.stringify(localStorage),JSON.stringify(sessionStorage),JSON.stringify(history.state)].some(place=>place?.includes(${JSON.stringify(text)}))`), 'A closed window must leave no secret behind');
}

/** Escape as a person presses it. */
async function escape(call) {
  for (const type of ['keyDown', 'keyUp']) await call('Input.dispatchKeyEvent', {type, key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27});
}
const focused = text => `document.activeElement.textContent.trim()===${JSON.stringify(text)}&&document.activeElement.matches('h3')`;
const unsaved = says('You did not copy the secret yet.');

const posts = (requests, end) => requests.filter(({method, path}) => method === 'POST' && path.endsWith(end));

async function checkAdding(tools) {
  const {goto, wait, click, fill, evaluate, call, requests, screenshots, route, leaveAndReturn} = tools;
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
  await wait(focused(`${hostile} is added`));
  await escape(call);
  await wait(unsaved);
  assert.equal(await evaluate(`${shownSecret}.textContent`), text, 'Escape must not lose a secret without a word');
  await screenshots('machine-secret-unsaved');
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

  // The Back button of the browser can show a page again as it was, but not the secret.
  await click('+ Add a machine');
  await wait(tick('metrics:write'));
  await fill('machine-name', 'Agent before Back');
  await click('Add machine');
  await wait(shownSecret);
  const kept = await evaluate(`${shownSecret}.textContent`);
  await leaveAndReturn();
  await wait(`!${dialog('add-machine')}.open&&${says('Agent before Back')}`);
  await secretIsGone(tools, kept);

  // Without an answer the machine may exist, so the page says what to do and sends nothing.
  drop = true;
  await click('+ Add a machine');
  await wait(tick('metrics:write'));
  await fill('machine-name', 'Lost agent');
  await click('Add machine');
  await wait(says('No answer arrived.'));
  drop = false;
  assert.equal(posts(requests, '/machines').length, 5);
  await click('Close dialog');
  await click('Refresh');
  await wait(says('Lost agent'));

  // A connection that breaks after the change: the browser sends the request again by itself, and
  // the second one finds the name taken.
  cut = true;
  await click('+ Add a machine');
  await wait(tick('metrics:write'));
  await fill('machine-name', 'Cut agent');
  await click('Add machine');
  await wait(says('A machine with this name exists. If you just added it and saw no secret, open it and create a new secret. Otherwise choose another name.'));
  assert.equal(posts(requests, '/machines').length, 7, 'The browser repeats a request whose connection broke');
  assert.equal(machines.filter(({machine}) => machine.name === 'Cut agent').length, 1);
  await screenshots('machine-name-taken');
  await click('Close dialog');
  await click('Refresh');
  await wait(says('Cut agent'));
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
  assert(texts[0].endsWith(`'-remoteWrite.oauth2.scopes="metrics:write"'`), 'vmagent cuts a value at commas without the quotes');
  assert(await evaluate(says('it refuses machines that have fewer. Also remove x-identity')));
  assert(texts[0].includes(`clientID=${agent.machine.id}\n`) && texts[2].includes('https://issuer.example.test/token'));
  await screenshots('machine-page-open');

  // A text that would fail is not shown, only what to do instead.
  const own = agent.machine.scopes;
  agent.machine.scopes = [...own, 'rules:read;all'];
  await goto(`${route}/machines/${agent.machine.id}`);
  await wait(list('Networks'));
  await evaluate("document.querySelectorAll('details').forEach(details=>{details.open=true;})");
  await wait(says('let vmagent ask only for the other permissions that it needs.'));
  assert.equal(await evaluate("document.querySelectorAll('pre').length"), 2);
  agent.machine.scopes = own;
  await goto(`${route}/machines/${agent.machine.id}`);
  await wait(list('Networks'));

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
  assert.deepEqual(requests.at(-1).input, {expected_scopes: ['metrics:write'], scopes: ['metrics:write', 'rules:read'], shared_with_people: true});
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

async function checkTwoOperators({goto, wait, click, fill, evaluate, requests, screenshots, route, operator}) {
  scopes.push(scope('rules:write', 'Change the rules of alerts'));
  scopes = scopes.map(value => ({...value, used_by_clients: false}));
  const agent = machine('Shared agent', ['metrics:write', 'rules:read']);
  machines.push(agent);
  const change = fields => { agent.machine = {...agent.machine, ...fields}; };
  const puts = () => requests.filter(({method, path}) => method === 'PUT' && path.includes(agent.machine.id));
  const ticked = "[...document.querySelectorAll('input[name=machine-permission]:checked')].map(box=>box.value).join()";
  const save = "[...document.querySelectorAll('button')].find(button=>button.textContent==='Save permissions')";
  const meanwhile = says('Somebody changed this machine meanwhile.');
  await goto(`${route}/machines/${agent.machine.id}`);
  await wait(`${ticked}==='metrics:write,rules:read'`);

  // Without a draft everything follows what another operator did.
  change({name: 'Renamed agent', scopes: ['metrics:write']});
  await click('Refresh');
  await wait(`${ticked}==='metrics:write'&&document.querySelector('#machine-edit-name').value==='Renamed agent'`);
  assert(!await evaluate(meanwhile) && !await evaluate(says('Unsaved changes')));
  await evaluate(`${tick('rules:write')}.click()`);
  await click('Save permissions');
  await wait(says('Permissions saved.'));
  assert.deepEqual(puts().at(-1).input, {expected_scopes: ['metrics:write'], scopes: ['metrics:write', 'rules:write'], shared_with_people: false}, 'What was taken away stays away');

  // A draft stays and says what happened. It can't be saved over the newer permissions.
  await evaluate(`${tick('metrics:read')}.click()`);
  await fill('machine-edit-name', 'My name');
  change({name: 'Their name', scopes: ['metrics:write']});
  await click('Refresh');
  await wait(`${says('It now has: metrics:write.')}&&${says('It now has: the name Their name.')}`);
  assert.equal(await evaluate(ticked), 'metrics:read,metrics:write,rules:write');
  assert.equal(await evaluate("document.querySelector('#machine-edit-name').value"), 'My name');
  assert(await evaluate(`${save}.disabled`));
  await screenshots('machine-changed-meanwhile');
  for (let left = 2; left; left--) await click('Discard changes');
  await wait(`${ticked}==='metrics:write'&&document.querySelector('#machine-edit-name').value==='Their name'&&!${meanwhile}`);

  // Nobody pressed Refresh: the server knows better, and the page reads again.
  await evaluate(`${tick('metrics:read')}.click()`);
  change({scopes: []});
  const sent = puts().length;
  await click('Save permissions');
  await wait(`!${says('Load the machine again.')}&&${says('It now has: no permissions.')}`);
  assert.equal(puts().length, sent + 1);
  assert.deepEqual(agent.machine.scopes, []);
  await click('Discard changes');
  await wait(`${ticked}===''`);

  // Both wanted the same. Nothing is left to do, so nothing red stays.
  await evaluate(`${tick('metrics:read')}.click()`);
  change({scopes: ['metrics:read']});
  await click('Save permissions');
  await wait(`!${says('Unsaved changes')}&&!${says('Load the machine again.')}&&!${meanwhile}&&document.querySelector('#machine-permissions-error').innerText===''`);
  assert.equal(puts().length, sent + 2);
  assert.equal(await evaluate(ticked), 'metrics:read');

  // Somebody takes the operator right away while the page is open.
  operator(false);
  await click('Refresh');
  await wait("document.querySelector('#machine-error').innerText.length>0");
  await click('Create a new secret');
  await click('Create secret');
  await wait("document.querySelector('#new-machine-secret-error').innerText.length>0");
  assert(!await evaluate(shownSecret) && agent.secrets.length === 1);
  await screenshots('machine-right-lost');
  operator(true);
}

async function checkSecrets(tools) {
  const {goto, wait, click, evaluate, call, requests, screenshots, route, leaveAndReturn} = tools;
  const agent = machines[0], first = agent.secrets[0].id;
  await goto(`${route}/machines/${agent.machine.id}`);
  await wait(list('Secrets'));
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
  await wait(focused('The new secret'));
  await screenshots('machine-secret-new-once');
  await escape(call);
  await wait(unsaved);
  await escape(call);
  await wait(`!${dialog('new-machine-secret')}.open&&!${shownSecret}`);
  await secretIsGone(tools, text);
  await wait(`${list('Secrets')}.children.length===2&&${says('To tell them apart, look at when each was created and last used.')}&&${says('If nobody saved the new one, end the new one and create another.')}`);
  await screenshots('machine-two-secrets');
  // Only the server knows whether the time of the old one is over, so the page asks it.
  await click('Create a new secret');
  await click('Create secret');
  await wait(says("Two secrets already work, and there can't be a third."));
  assert(await evaluate(says("Don't end the one that the program still uses.")));
  await screenshots('machine-two-secrets-refused');
  await click('Close dialog');

  await evaluate(`[...${list('Secrets')}.children].find(row=>row.innerText.includes('Old')).querySelector('button[aria-label^="End secret"]').click()`);
  await wait(`${dialog('end-machine-secret')}.open&&${dialog('end-machine-secret')}.innerText.includes(${JSON.stringify(first)})`);
  await screenshots('machine-secret-end');
  await click('End secret');
  await wait(`!${dialog('end-machine-secret')}.open&&${list('Secrets')}.children.length===1&&${says('Ended secrets (2)')}`);
  assert.equal(agent.secrets.find(value => value.id === first).revoked_at, time);
  await wait(focused('Secrets'));

  // A secret whose time is over can still be ended, whatever the clock of this computer says.
  const over = secret({expires_at: inDays(-1)});
  agent.secrets.push(over);
  await click('Refresh');
  await wait(`${list('Secrets')}.children.length===2&&${list('Secrets')}.innerText.includes('Expired')`);
  await screenshots('machine-secret-expired');
  await evaluate(`[...${list('Secrets')}.children].find(row=>row.innerText.includes('Expired')).querySelector('button[aria-label^="End secret"]').click()`);
  await click('End secret');
  await wait(`${list('Secrets')}.children.length===1&&${says('Ended secrets (3)')}`);
  assert.equal(over.revoked_at, time);

  // Back from another site shows the page, but not the secret. After copying, Escape closes at once.
  await click('Create a new secret');
  await click('Create secret');
  await wait(shownSecret);
  const kept = await evaluate(`${shownSecret}.textContent`);
  await leaveAndReturn();
  await wait(`!${dialog('new-machine-secret')}.open&&${list('Secrets')}.children.length===2`);
  await secretIsGone(tools, kept);
  await evaluate(`[...${list('Secrets')}.children].find(row=>row.innerText.includes('Old')).querySelector('button[aria-label^="End secret"]').click()`);
  await click('End secret');
  await wait(`${list('Secrets')}.children.length===1`);
  await evaluate("Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{}}})");
  await click('Create a new secret');
  await click('Create secret');
  await click('Copy secret');
  await wait(says('Copied.'));
  await escape(call);
  await wait(`!${dialog('new-machine-secret')}.open&&!${shownSecret}`);
  agent.secrets.find(value => value.expires_at && !value.revoked_at).revoked_at = time;
  await click('Refresh');
  await wait(`${list('Secrets')}.children.length===1`);

  // Another operator was faster.
  const before = agent.secrets.find(value => !value.revoked_at);
  await click('Create a new secret');
  await wait(`${dialog('new-machine-secret')}.open`);
  before.revoked_at = time;
  agent.secrets.unshift(secret());
  await click('Create secret');
  await wait(says('There is a new secret. If nobody saw it, end that one, not the old one, and create another.'));
  await click('Close dialog');
  // A lost answer leaves a secret that nobody saw. The page shows it and repeats nothing.
  drop = true;
  await click('Create a new secret');
  await click('Create secret');
  await wait(says('No answer arrived.'));
  drop = false;
  const tried = posts(requests, '/secrets').length;
  await click('Close dialog');
  await wait(`${list('Secrets')}.children.length===2`);
  assert.equal(posts(requests, '/secrets').length, tried);

  // The same with a broken connection. The secret that the program uses is the old one.
  const [unseen, used] = agent.secrets.filter(works);
  unseen.revoked_at = time;
  used.expires_at = null;
  await click('Refresh');
  await wait(`${list('Secrets')}.children.length===1`);
  cut = true;
  await click('Create a new secret');
  await click('Create secret');
  await wait(says('There is a new secret. If nobody saw it, end that one, not the old one, and create another.'));
  assert.equal(posts(requests, '/secrets').length, tried + 2, 'The browser repeats a request whose connection broke');
  await screenshots('machine-secret-unseen');
  await click('Close dialog');
  await wait(`${list('Secrets')}.children.length===2`);
  assert(works(used));
}

async function checkEnd({wait, click, fill, evaluate, requests, screenshots, route}) {
  const agent = machines[0];
  await click('Stop machine');
  await wait(`${dialog('machine-status')}.open&&${dialog('machine-status')}.querySelector('h2').textContent.trim()==='Stop machine'`);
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

/** Nobody knows whether a change without an answer was made, so the page reads again. */
async function checkLostAnswers({goto, wait, click, fill, evaluate, requests, screenshots, route}) {
  const agent = machine('Two  spaces', ['metrics:write']);
  machines.unshift(agent);
  const look = says('No answer arrived. Look at the status.');
  const sent = method => requests.filter(request => request.method === method && request.path.includes(agent.machine.id)).length;
  await goto(`${route}/machines/${agent.machine.id}`);
  await wait(list('Secrets'));
  lost = 'after';
  await evaluate("document.querySelector('button[aria-label^=\"End secret\"]').click()");
  await click('End secret');
  await wait(`${look}&&!${dialog('end-machine-secret')}.open&&${says('Ended secrets (1)')}`);
  await wait(focused('Secrets'));
  await click('Stop machine');
  await wait(`!document.querySelector('#machine-secrets-error').innerText`);
  await click('Stop machine');
  await wait(`document.querySelector('#machine-end-error').innerText.includes('Look at the status.')&&!${dialog('machine-status')}.open&&${says('This machine is stopped')}`);
  assert.equal(sent('PATCH'), 1, 'Nothing is sent again');
  await screenshots('machine-lost-answer');

  // Even the read after it fails, so the page doesn't claim to know the status.
  const badges = "document.querySelector('dl').innerText";
  agent.machine = {...agent.machine, disabled_at: null};
  agent.secrets.push(secret());
  lost = '';
  await click('Refresh');
  await wait(`${badges}.includes('Active')&&${list('Secrets')}.innerText.includes('Current')`);
  lost = 'after';
  unreadable = true;
  await click('Stop machine');
  await click('Stop machine');
  await wait(says('No answer arrived. Refresh, then look at the status.'));
  assert(!await evaluate(look) && await evaluate(`${badges}.includes('Not known')&&!${badges}.includes('Active')&&!${list('Secrets')}.innerText.includes('Current')`));
  await screenshots('machine-status-unknown');
  unreadable = false;
  await click('Refresh');
  await wait(`${look}&&${badges}.includes('Stopped')`);

  lost = 'before';
  await click('Delete machine');
  assert(await evaluate(`${dialog('delete-machine')}.innerText.includes('Two  spaces')`), 'The name must be shown as it has to be typed');
  await fill('delete-machine-confirmation', 'Two  spaces');
  await click('Delete machine');
  await wait(`${look}&&!${dialog('delete-machine')}.open`);
  lost = 'after';
  await click('Delete machine');
  await fill('delete-machine-confirmation', 'Two  spaces');
  await click('Delete machine');
  await wait(`location.pathname===${JSON.stringify(`${route}/machines`)}`);
  lost = '';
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
  // Somebody deletes the machine after which the next page starts, so the list starts again.
  await click('Previous');
  await wait(`${rows}.children.length===50`);
  const [gone] = machines.splice(49, 1);
  await click('Next');
  await wait(`${rows}.children.length===50&&!${rows}.querySelector('a[href$="${gone.machine.id}"]')&&!${says('Invalid cursor')}&&!${says('Previous')}`);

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
