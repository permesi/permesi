// Servers that operators add themselves: the list, adding, editing and removing one, and the pages
// where people meet many of them. The API is a fixture; the refusals have the codes of the real one.
import assert from 'node:assert/strict';

const time = '2026-12-31T14:00:00Z';
const issuer = 'https://sso.linden.example.com/realms/staff';
const icon = 'data:image/svg+xml;base64,' + Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="8" cy="16" r="5" fill="none" stroke="#0f172a" stroke-width="2"/><path d="M11 12 20 3" stroke="#0f172a" stroke-width="2"/></svg>').toString('base64');
const reauthenticate = [401, {error: {code: 'reauthentication_required', message: 'Verify your password again.'}}];
const refusal = (status, code, headers) => [status, {error: {code, message: '<b>raw answer</b>'}}, headers];
const unbroken = 'W'.repeat(40);
const hostile = '<img src=x onerror=window.owned=1>';
const addresses = {
  issuer,
  authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
  token_endpoint: 'https://tokens.linden-cloud.example.net/realms/staff/protocol/openid-connect/token',
  jwks_uri: 'https://keys.linden-cloud.example.net/realms/staff/protocol/openid-connect/certs',
  userinfo_endpoint: `${issuer}/protocol/openid-connect/userinfo`,
  other_hosts: ['tokens.linden-cloud.example.net', 'keys.linden-cloud.example.net'],
  client_auth: 'basic', names_issuer: true, address_proof: 'email_verified',
};
const digest = 'd'.repeat(64);
const signup = {mode: 'restricted', allowed_domains: ['linden.example.com', 'harbor.example.com']};
const callback = id => `https://id.example.com/v1/auth/provider/${id}/callback`;
const google = {provider: 'google', name: 'Google', icon, summary: 'Personal Gmail accounts.', setup: ['Create a client.'], console: null, asks_address: false, address: null, enabled: true, client_id: 'google-client', has_secret: true, redirect_uri: callback('google'), entry_modes: ['nobody', 'listed', 'anyone'], entry: {new_people: 'listed', company_hours: 24}, signup};

let active = false;
let recent = true;
let servers = [];
let rules = [];
let ruleNumber = 0;
let revisions = 0;
// One answer for the next request of a kind, before the usual ones.
let next = {};
// What a check finds, changed by the steps.
let found = {};
// Buttons for people, on the sign-in and security pages.
let offered = [];
let linked = [];

function make(id, name, more = {}, custom = {}) {
  const domains = custom.domains ?? [];
  return {
    provider: id, name, icon, summary: '', setup: [], console: null, asks_address: false, address: issuer, enabled: true, client_id: 'permesi', has_secret: true, redirect_uri: callback(id),
    entry_modes: domains.length ? ['nobody', 'listed', 'anyone'] : [], entry: domains.length ? {new_people: 'listed', company_hours: 12} : null, signup: domains.length ? signup : null, ...more,
    custom: {domains, server: addresses, pairwise: false, checked_at: time, connected: 0, accounts: 0, rules: 0, application_rules: 0, revision: `r${++revisions}`, ...custom},
  };
}
const domain = (name, accounts = 0, count = 0) => ({domain: name, accounts, rules: count});
const take = kind => { const answer = next[kind]; delete next[kind]; return answer; };

/** Answers for these checks: status, body and headers. */
export function serverReply(method, path, input) {
  if (!active) return null;
  if (method === 'GET' && path === '/v1/admin/providers') return [200, [google, ...servers]];
  if (method === 'GET' && path === '/v1/auth/providers') return [200, {providers: offered}];
  if (method === 'GET' && path === '/v1/me/providers') return [200, linked];
  const ruled = /^\/v1\/(?:admin\/providers\/oidc_[a-z0-9_]+|applications\/[^/]+)\/rules/.test(path);
  if (method === 'GET' && ruled) return [200, rules];
  if (!/^\/v1\/admin\/providers/.test(path) && !ruled) return null;
  if (!recent) return reauthenticate;
  if (ruled) {
    if (method === 'DELETE') { rules = rules.filter(rule => !path.endsWith(`/${rule.id}`)); return [204]; }
    if (!input.value.endsWith('linden.example.com')) return refusal(400, 'domain_not_confirmed');
    const company = input.value.startsWith('@');
    rules = [{id: `rule-${++ruleNumber}`, provider: 'oidc_linden_tools', kind: company ? 'domain' : 'address', value: company ? input.value.slice(1) : input.value, used: false, created_at: time}, ...rules];
    return [200, rules[0]];
  }
  if (path === '/v1/admin/providers/check') return take('check') ?? [200, {...addresses, subjects: 'public', digest, ...found}];
  if (path === '/v1/admin/providers') {
    const answer = take('create');
    if (answer) return answer;
    const server = make(input.provider, input.name, {enabled: input.enabled, client_id: input.client_id, entry: input.entry ?? null}, {domains: input.domains.map(name => domain(name, 0, 1)), server: {...addresses, ...found}, rules: input.initial_rules.length});
    rules = input.initial_rules.map(value => ({id: `rule-${++ruleNumber}`, provider: input.provider, kind: 'domain', value: value.slice(1), used: false, created_at: time}));
    servers.push(server);
    return [201, server];
  }
  const server = servers.find(one => path === `/v1/admin/providers/${one.provider}`);
  if (!server) return null;
  if (method === 'DELETE') {
    const answer = take('remove');
    if (answer) return answer;
    servers = servers.filter(one => one !== server);
    return [204];
  }
  const answer = take('change');
  if (answer) return answer;
  assert(typeof input.enabled === 'boolean' && input.client_id, 'Every change says both');
  if (!input.revision) return refusal(400, 'provider_revision_required');
  if (input.revision !== server.custom.revision) return refusal(409, 'provider_changed');
  server.custom.revision = `r${++revisions}`;
  if (input.name) server.name = input.name;
  server.enabled = input.enabled;
  server.client_id = input.client_id;
  if (input.entry) server.entry = input.entry;
  if (input.domains) {
    server.custom.domains = input.domains.map(name => server.custom.domains.find(one => one.domain === name) ?? domain(name));
    rules = rules.filter(rule => input.domains.includes(rule.kind === 'domain' ? rule.value : rule.value.split('@')[1]));
    // The real one also stores nobody for later, whatever came with it.
    if (!input.domains.length) { server.entry = {new_people: 'nobody', company_hours: 12}; server.entry_modes = []; }
  }
  if (input.digest) server.custom = {...server.custom, server: {...addresses, ...found}, checked_at: '2027-01-01T08:00:00Z'};
  return [200, server];
}

const says = text => `document.body.innerText.includes(${JSON.stringify(text)})`;
const valueOf = id => `document.getElementById(${JSON.stringify(id)}).value`;
const chosen = choice => `document.querySelector('input[name=server-new-people]:checked')?.value===${JSON.stringify(choice)}`;
const dialog = id => `document.getElementById(${JSON.stringify(id)})`;

// Every refusal of a check, with a part of what the operator reads.
const refusals = [
  [400, 'invalid_provider_address', 'starts with https://'],
  [409, 'issuer_taken', 'set up here already'],
  [422, 'unreachable', 'could not reach this server'],
  [422, 'private_address', '--provider-private-host'],
  [422, 'certificate', '--provider-ca-file'],
  [422, 'document_not_found', 'Nothing was found at /.well-known/openid-configuration'],
  [422, 'not_a_document', 'not with a valid OpenID Connect discovery document'],
  [422, 'issuer_differs', 'copy the exact "issuer" value'],
  [422, 'placeholder_issuer', 'the ID of your own tenant'],
  [422, 'own_issuer', 'the address of this Permesi server'],
  [422, 'catalog_issuer', 'built in already'],
  [422, 'no_code_flow', 'authorization code flow'],
  [422, 'no_algorithm', 'RS256, ES256 or PS256'],
  [422, 'no_client_method', 'client_secret_basic or client_secret_post'],
  [422, 'no_s256', 'PKCE without S256'],
  [422, 'no_keys', 'usable signing key'],
  [429, 'rate_limited', 'Too many attempts'],
  [429, 'provider_check_busy', 'Too many attempts'],
];
// Refusals of a new server that leave the form open.
const unsaved = [
  [400, 'invalid_provider_domains', 'up to 50 domains'],
  [400, 'public_domain', 'public email domain'],
  [400, 'invalid_provider_settings', 'Check the client ID and the client secret'],
  [400, 'provider_confirms_no_addresses', 'Add an email domain first'],
  [400, 'invalid_company_hours', '1 to 720 hours'],
  [400, 'invalid_entry_rule', 'a company such as @example.com'],
  [400, 'domain_not_confirmed', 'not set up to confirm that domain'],
  [409, 'too_many_providers', '16 servers are set up already'],
  [409, 'account_exists', 'has an account here already'],
  [409, 'too_many_entry_rules', 'list of addresses and companies is full'],
  [422, 'unreachable', 'could not reach this server'],
  [503, 'dependency_unavailable', "can't store the settings right now"],
];
// And of a change of a stored one.
const unchanged = [
  [400, 'provider_address_fixed', "address of a server can't change"],
  [404, 'not_found', 'does not exist any more'],
  [409, 'client_secret_required', 'Enter the client secret again'],
  [409, 'provider_client_in_use', "client ID can't change while people are connected"],
  [409, 'provider_document_changed', 'changed since you looked at them'],
  [409, 'provider_name_taken', 'looks the same'],
];

/** Everything an operator does with these servers. */
export async function checkServers(tools) {
  active = true;
  recent = true;
  servers = [];
  rules = [];
  await checkList(tools);
  await checkAdding(tools);
  await checkEditing(tools);
  await checkRemoving(tools);
  active = false;
}

async function checkList({goto, wait, click, evaluate, screenshots}) {
  await goto('/console/providers');
  await wait(says('No custom servers yet'));
  assert(await evaluate(says('0 of 16 used')));
  await screenshots('server-list-empty');
  servers = [
    make('oidc_linden', 'Linden Tools', {}, {domains: ['linden.example.com', 'linden-tools.example.net', 'a.example.com', 'b.example.com', 'c.example.com'].map(name => domain(name))}),
    make('oidc_wide', unbroken, {address: `https://login.vesper.example.net/${'9f4a2c10'.repeat(12)}/v2.0`}),
    make('oidc_hostile', hostile, {enabled: false}),
  ];
  await goto('/console/providers');
  await wait(says('3 of 16 used'));
  assert(await evaluate(says(hostile)), 'A name is text');
  assert(await evaluate(says('Confirms linden.example.com, linden-tools.example.net, a.example.com and 2 more · Listed addresses and companies')));
  assert(await evaluate(says('No email domains · Existing accounts only')));
  assert.equal(await evaluate('window.owned'), undefined);
  await screenshots('server-list');
  // With all places taken nothing can be added, not even by its address.
  servers = Array.from({length: 16}, (_, index) => make(`oidc_n${index}`, `Server ${index}`));
  await goto('/console/providers');
  await wait(says('Maximum of 16 custom servers reached.'));
  assert(!await evaluate("[...document.querySelectorAll('a')].some(link=>link.textContent.trim()==='Add a server')"));
  await screenshots('server-list-full');
  await goto('/console/providers/new');
  await wait(says('Maximum of 16 custom servers reached.'));
  assert.equal(await evaluate("document.querySelector('form')"), null);
  // A built-in provider has no page of its own.
  servers = [];
  for (const id of ['google', 'oidc_unknown']) {
    await goto(`/console/providers/${id}`);
    await wait(says('This server does not exist here.'));
  }
  await click('Back to Sign-in providers');
  await wait(says('No custom servers yet'));
  await click('Add a server');
  await wait("location.pathname==='/console/providers/new'");
}

async function checkAdding({goto, wait, click, fill, evaluate, call, requests, screenshots}) {
  const sent = path => requests.filter(request => request.method === 'POST' && request.path === path).map(request => request.input);
  const checks = () => sent('/v1/admin/providers/check');
  const press = async key => { for (const type of ['keyDown', 'keyUp']) await call('Input.dispatchKeyEvent', {type, key, code: key, windowsVirtualKeyCode: {Tab: 9, Enter: 13}[key], ...(key === 'Enter' && type === 'keyDown' ? {text: '\r'} : {})}); };
  servers = [make('oidc_used', 'Used Name')];
  await goto('/console/providers/new');
  await fill('server-name', 'Linden Tools');
  assert.equal(await evaluate(valueOf('server-id')), 'linden_tools', 'The identifier follows the name');
  assert.equal(await evaluate("[...document.querySelectorAll('main input')].filter(input=>input.placeholder).length"), 0, 'No example text');
  const before = checks().length;
  // Refused here, before anything is sent.
  await fill('server-address', 'https://somebody@sso.linden.example.com');
  await click('Check server');
  await wait(says('starts with https://'));
  await fill('server-address', issuer);
  await fill('server-name', 'G o o g l e');
  await click('Check server');
  await wait(says('looks the same'));
  await fill('server-name', 'https://bank.example');
  await click('Check server');
  await wait(says("It can't contain /"));
  await fill('server-name', 'Linden Tools');
  await fill('server-id', 'used');
  await click('Check server');
  await wait(says('Another server has this identifier.'));
  await fill('server-id', 'linden_tools');
  await fill('server-name', 'Linden Tools GmbH');
  assert.equal(await evaluate(valueOf('server-id')), 'linden_tools', 'A typed identifier stays');
  await fill('server-name', 'Linden Tools');
  assert.equal(checks().length, before);

  // A copied document address loses its end.
  await fill('server-address', `${issuer}/.well-known/openid-configuration`);
  await wait(says('does not belong here'));
  await screenshots('server-add');
  await click('Remove it');
  await wait(`${valueOf('server-address')}===${JSON.stringify(issuer)}`);

  for (const [status, code, text] of refusals) {
    next.check = refusal(status, code, status === 429 ? {'Retry-After': '2'} : undefined);
    await click('Check server');
    await wait(`document.getElementById('server-check-error').innerText.includes(${JSON.stringify(text)})`);
    assert(!await evaluate(says('raw answer')), `${code} shows no answer of a server`);
    assert.deepEqual(await evaluate(`[${['server-name', 'server-id', 'server-address'].map(valueOf)}]`), ['Linden Tools', 'linden_tools', issuer], code);
    if (code === 'private_address') await screenshots('server-add-refused');
  }

  // The password question keeps the fields.
  recent = false;
  await click('Check server');
  await wait(`${dialog('server-reauth')}.open`);
  await click('Cancel');
  assert.equal(await evaluate(valueOf('server-address')), issuer);
  recent = true;
  found = {subjects: 'both', issuer: `${issuer}/`};
  await click('Check server');
  await wait(says('Look at the addresses we found'));
  assert.equal(await evaluate('document.activeElement.id'), 'server-review-heading', 'The new step gets the focus');
  assert.deepEqual(checks().at(-1), {address: issuer});
  assert(await evaluate(says(`The server writes its address as ${issuer}/.`)));
  assert(await evaluate(says('Other host: tokens.linden-cloud.example.net')));
  assert(await evaluate(says('The client secret is sent only to tokens.linden-cloud.example.net.')));
  assert(await evaluate(says('(pairwise)')));
  const forward = "[...document.querySelectorAll('button')].find(button=>button.textContent.trim()==='Confirm addresses and continue')";
  assert(await evaluate(`${forward}.disabled`), 'Other hosts need a tick');
  await screenshots('server-review');
  await click('Back');
  await wait("document.getElementById('server-address')");
  assert.equal(await evaluate(valueOf('server-name')), 'Linden Tools');
  await click('Check server');
  await wait("document.getElementById('server-hosts-confirmed')");
  assert(!await evaluate("document.getElementById('server-hosts-confirmed').checked"), 'A new check needs a new tick');
  // By keyboard: to the box, tick, on to the button.
  for (let tries = 0; tries < 10 && await evaluate("document.activeElement.id!=='server-hosts-confirmed'"); tries++) await press('Tab');
  await call('Input.dispatchKeyEvent', {type: 'keyDown', key: ' ', code: 'Space', windowsVirtualKeyCode: 32, text: ' '});
  await call('Input.dispatchKeyEvent', {type: 'keyUp', key: ' ', code: 'Space', windowsVirtualKeyCode: 32});
  await wait(`!${forward}.disabled`);
  await press('Tab');
  await press('Tab');
  assert(await evaluate(`document.activeElement===${forward}`));
  await press('Enter');

  await wait(says('Register Permesi at Linden Tools'));
  assert.equal(await evaluate("document.getElementById('provider-redirect').textContent"), callback('oidc_linden_tools'));
  assert.deepEqual(await evaluate("[...document.querySelectorAll('input[name=server-new-people]')].map(input=>[input.value,input.checked,input.disabled])"), [['nobody', true, false], ['listed', false, true], ['anyone', false, true]]);
  assert(await evaluate(says('Add an email domain above')));
  await screenshots('server-details-no-domains');
  await fill('server-client-id', 'permesi-client');
  await fill('server-client-secret', 'fixture-secret');
  await fill('server-domain', 'somebody@linden.example.com');
  await click('Add domain');
  await wait(says('Enter a domain such as example.com'));
  await fill('server-domain', '@Linden.Example.com');
  await evaluate("document.getElementById('server-domain').focus()");
  await press('Enter');
  await wait("document.querySelector('ul[aria-label=\"Email domains\"]').innerText.includes('linden.example.com')");
  assert.equal(sent('/v1/admin/providers').length, 0, 'Enter adds the domain and saves nothing');
  await evaluate("document.querySelector('input[name=server-new-people][value=listed]').click()");
  await wait(says('Nobody is listed yet.'));
  assert.equal(await evaluate("document.querySelector('input[name=server-company]').checked"), false, 'No company is listed unasked');
  const choose = async choice => {
    await evaluate(`document.querySelector('input[name=server-new-people][value=${choice}]').click()`);
    if (choice === 'listed') await evaluate("document.querySelector('input[name=server-company]').click()");
  };
  await evaluate("document.querySelector('input[name=server-company]').click()");
  // A choice that went with its domain doesn't come back unseen with one that is only typed when saving.
  for (const choice of ['listed', 'anyone']) {
    await click('Remove linden.example.com');
    await wait(chosen('nobody'));
    await fill('server-domain', 'linden.example.com');
    next.create = refusal(503, 'dependency_unavailable');
    await click('Save server');
    await wait("document.getElementById('server-save-error')?.innerText.includes('store the settings right now')");
    const {domains, entry, initial_rules} = sent('/v1/admin/providers').at(-1);
    assert.deepEqual([domains, entry.new_people, initial_rules], [['linden.example.com'], 'nobody', []], choice);
    await choose(choice === 'listed' ? 'anyone' : 'listed');
  }
  // Typed and not yet added: saving takes it along.
  await fill('server-domain', 'linden-tools.example.net');
  await screenshots('server-details');
  const kept = async why => {
    assert.deepEqual(await evaluate(`[${['server-client-id', 'server-client-secret', 'server-company-hours'].map(valueOf)}]`), ['permesi-client', 'fixture-secret', '24'], why);
    assert.equal(await evaluate("document.querySelectorAll('ul[aria-label=\"Email domains\"] li').length"), 2, why);
    assert(await evaluate("document.querySelector('input[name=server-new-people][value=listed]').checked"), why);
  };
  recent = false;
  await click('Save server');
  await wait(`${dialog('server-reauth')}.open`);
  await click('Cancel');
  await kept('The password question');
  recent = true;
  for (const [status, code, text] of unsaved) {
    next.create = refusal(status, code);
    await click('Save server');
    await wait(`document.getElementById('server-save-error').innerText.includes(${JSON.stringify(text)})`);
    await kept(code);
  }
  // Lost on the way: it may be stored, and saving again would only say that the name is taken.
  await evaluate("window.usualFetch=window.fetch;window.fetch=(...input)=>{window.fetch=window.usualFetch;return Promise.reject(new TypeError('Failed to fetch'));}");
  await click('Save server');
  await wait(says('Look at the list under Sign-in providers before you save again.'));
  await kept('A lost answer');
  // The server says something else than it was asked about: look again, then save.
  next.create = refusal(409, 'provider_document_changed');
  await click('Save server');
  await wait(says('addresses changed since you checked them'));
  await wait("document.getElementById('server-hosts-confirmed')?.checked===false");
  await evaluate("document.getElementById('server-hosts-confirmed').click()");
  await click('Confirm addresses and continue');
  await wait("document.getElementById('server-client-id')");
  await kept('Changed addresses');
  // Somebody took the identifier meanwhile.
  next.create = refusal(409, 'provider_id_taken');
  await click('Save server');
  await wait("document.getElementById('server-check-error')?.innerText.includes('It may be your own last save')");
  await click('Check server');
  await wait("document.getElementById('server-hosts-confirmed')");
  await evaluate("document.getElementById('server-hosts-confirmed').click()");
  await click('Confirm addresses and continue');
  await wait("document.getElementById('server-client-id')");
  await kept('A taken identifier');
  await click('Save server');
  await wait("location.pathname==='/console/providers/oidc_linden_tools'");
  await wait(says('The server was added.'));
  assert.deepEqual(sent('/v1/admin/providers').at(-1), {
    provider: 'oidc_linden_tools', name: 'Linden Tools', address: `${issuer}/`, digest, client_id: 'permesi-client', client_secret: 'fixture-secret', enabled: true,
    domains: ['linden.example.com', 'linden-tools.example.net'], entry: {new_people: 'listed', company_hours: 24}, initial_rules: ['@linden.example.com'],
  });
  assert.equal(await evaluate(valueOf('server-client-secret')), '', 'The secret left the page');
  found = {};
}

async function checkEditing({goto, wait, click, fill, evaluate, requests, screenshots}) {
  // The revision is checked by the fixture.
  const changes = () => requests.filter(request => request.method === 'PUT' && request.path === '/v1/admin/providers/oidc_linden_tools').map(({input: {revision, ...input}}) => input);
  const page = '/console/providers/oidc_linden_tools';
  servers = [make('oidc_linden_tools', 'Linden Tools', {}, {domains: [domain('linden.example.com', 12, 2), domain('linden-tools.example.net')], connected: 14, accounts: 12, rules: 1, application_rules: 1})];
  await goto(page);
  await wait(says('12 accounts came from it · 14 people connected it · 2 rules'));
  await wait("document.querySelector('ul[aria-label=\"People without an account\"]')");
  await screenshots('server-edit');

  // The same addresses, then a failed check, then others.
  await click('Check again');
  await wait(says('Everything matches what is stored.'));
  assert.deepEqual(requests.filter(request => request.path === '/v1/admin/providers/check').at(-1).input, {address: issuer, provider: 'oidc_linden_tools'});
  await fill('server-client-secret', 'half-typed');
  next.check = refusal(422, 'certificate');
  await click('Check again');
  await wait(says('Nothing was changed, and sign-in still uses the addresses below.'));
  assert(await evaluate(says('--provider-ca-file')));
  assert(await evaluate(says(addresses.token_endpoint)));
  recent = false;
  await click('Check again');
  await wait(`${dialog('server-reauth')}.open`);
  await click('Cancel');
  recent = true;
  assert.equal(await evaluate(valueOf('server-client-secret')), 'half-typed', 'A check leaves the form alone');
  await fill('server-client-secret', '');
  found = {token_endpoint: 'https://new-tokens.example.org/token', other_hosts: ['new-tokens.example.org', 'keys.linden-cloud.example.net'], userinfo_endpoint: null, digest: 'e'.repeat(64)};
  await click('Check again');
  await wait("document.getElementById('server-differences')");
  const differences = await evaluate("document.getElementById('server-differences').innerText");
  for (const text of [addresses.token_endpoint, 'https://new-tokens.example.org/token', 'Current (used now)', 'New (from the server)', 'None', 'Unchanged']) assert(differences.includes(text), text);
  assert(await evaluate(says('Client secret (needed, because the token address changed)')));
  await screenshots('server-check-again');
  const before = changes().length;
  await click('Save new values');
  assert(await evaluate("document.getElementById('server-client-secret').validity.valueMissing"), 'The stored secret does not go to a new address');
  await fill('server-client-secret', 'new-secret');
  await click('Save new values');
  await wait(says('Confirm the other hosts above first'));
  assert.equal(changes().length, before);
  await evaluate("document.getElementById('server-hosts-confirmed').click()");
  await click('Save new values');
  await wait(says('Saved.'));
  assert.deepEqual(changes().at(-1), {enabled: true, client_id: 'permesi', client_secret: 'new-secret', name: 'Linden Tools', entry: {new_people: 'listed', company_hours: 12}, digest: 'e'.repeat(64)});
  assert.equal(await evaluate(valueOf('server-client-secret')), '');
  assert.equal(await evaluate("document.getElementById('server-differences')"), null);

  // Only the name in its answers is gone. Unseen, every sign-in would be refused without a way to repair it.
  found = {...found, names_issuer: false, digest: 'f'.repeat(64)};
  await click('Check again');
  await wait("document.getElementById('server-differences')");
  const naming = await evaluate("[...document.querySelectorAll('#server-differences > div')].filter(row=>row.innerText.includes('Changed')).map(row=>row.innerText)");
  assert.equal(naming.length, 1);
  assert(naming[0].includes('Names itself when it sends people back (iss)') && naming[0].includes('refuses an answer without it'));
  await evaluate("document.getElementById('server-hosts-confirmed').click()");
  await click('Save new values');
  await wait("!document.getElementById('server-differences')");
  assert.equal(changes().at(-1).digest, 'f'.repeat(64));
  await click('Check again');
  await wait(says('Everything matches what is stored.'));

  // Every refusal keeps what was typed.
  await fill('server-name', 'Linden Staff');
  await fill('server-client-id', 'other-client');
  assert(await evaluate("document.getElementById('server-client-secret').required"), 'Another client ID needs its secret');
  await fill('server-client-secret', 'third-secret');
  await fill('server-domain', 'new.example.com');
  await click('Add domain');
  await wait(says('Pending add'));
  for (const [status, code, text] of unchanged) {
    next.change = refusal(status, code);
    await click('Save');
    await wait(`document.getElementById('server-save-error').innerText.includes(${JSON.stringify(text)})`);
    assert.deepEqual(await evaluate(`[${['server-name', 'server-client-id', 'server-client-secret'].map(valueOf)}]`), ['Linden Staff', 'other-client', 'third-secret'], code);
  }
  recent = false;
  await click('Save');
  await wait(`${dialog('server-reauth')}.open`);
  await click('Cancel');
  assert.equal(await evaluate(valueOf('server-client-secret')), 'third-secret');
  recent = true;

  // A stored domain goes by itself: the typed values stay, and are not saved with it.
  await click('Remove linden.example.com');
  await wait(`${dialog('server-domain-removal')}.innerText.includes('12 accounts at @linden.example.com')`);
  await screenshots('server-domain-removal');
  await click('Cancel');
  await click('Remove linden.example.com');
  await click('Remove domain and sign them out');
  await wait(`!${dialog('server-domain-removal')}.open`);
  assert.deepEqual(changes().at(-1), {enabled: true, client_id: 'permesi', entry: {new_people: 'listed', company_hours: 12}, domains: ['linden-tools.example.net']});
  assert.deepEqual(await evaluate(`[${['server-name', 'server-client-id', 'server-client-secret'].map(valueOf)}]`), ['Linden Staff', 'other-client', 'third-secret']);
  await click('Remove linden-tools.example.net');
  await click('Remove domain and sign them out');
  await wait(`!${dialog('server-domain-removal')}.open`);
  assert.deepEqual(changes().at(-1), {enabled: true, client_id: 'permesi', entry: {new_people: 'nobody', company_hours: 12}, domains: []}, 'Without a domain nobody new comes in');
  await click('Save');
  await wait(says('Saved.'));
  assert.deepEqual([changes().at(-1).domains, changes().at(-1).entry.new_people], [['new.example.com'], 'listed']);
  assert.equal(await evaluate("document.querySelector('h1').innerText.includes('Linden Staff')"), true);

  // Somebody else changes it: nothing is overwritten, and what was typed stays until it is loaded again.
  await fill('server-name', 'My name');
  await fill('server-client-secret', 'fourth-secret');
  Object.assign(servers[0], {name: 'Their name', enabled: false});
  servers[0].custom.revision = 'r-theirs';
  await click('Save');
  await wait(says('Somebody else, or your own last save, changed this server.'));
  assert.deepEqual([servers[0].name, servers[0].enabled], ['Their name', false]);
  assert.deepEqual(await evaluate(`[${['server-name', 'server-client-secret'].map(valueOf)}]`), ['My name', 'fourth-secret']);
  await screenshots('server-outdated');
  await click('Load it again');
  await wait(`${valueOf('server-name')}==='Their name'`);
  assert.equal(await evaluate("document.getElementById('server-outdated')"), null);
  assert.deepEqual(await evaluate(`[${valueOf('server-client-secret')},document.getElementById('server-enabled').checked]`), ['', false]);
  // The same while a domain is removed.
  servers[0].custom.revision = 'r-again';
  servers[0].client_id = 'their-client';
  await click('Remove new.example.com');
  await click('Remove domain and sign them out');
  await wait(says('Somebody else, or your own last save, changed this server.'));
  assert.equal(servers[0].custom.domains.length, 1);
  await click('Load it again');
  await wait(`${valueOf('server-client-id')}==='their-client'`);

  // An earlier choice doesn't come back unseen with a domain that is only typed when saving.
  for (const choice of ['anyone', 'listed']) {
    servers = [make('oidc_linden_tools', 'Linden Tools', {entry: {new_people: choice, company_hours: 12}}, {domains: [domain('linden.example.com')]})];
    await goto(page);
    await wait(chosen(choice));
    await fill('server-company-hours', '');
    await click('Remove linden.example.com');
    await click('Remove domain and sign them out');
    await wait(`!${dialog('server-domain-removal')}.open && ${chosen('nobody')}`);
    await fill('server-domain', 'later.example.com');
    await click('Save');
    await wait(says('Saved.'));
    const {domains, entry} = changes().at(-1);
    assert.deepEqual([domains, entry], [['later.example.com'], {new_people: 'nobody', company_hours: 24}], choice);
    assert(await evaluate(chosen('nobody')));
  }

  // The identifiers of connected people depend on the client ID.
  servers = [make('oidc_linden_tools', 'Linden Tools', {enabled: false}, {pairwise: true, connected: 1})];
  await goto(page);
  await wait("document.getElementById('server-client-id')?.disabled");
  assert(await evaluate(says("It can't change while people are connected (1 now).")));
  assert(await evaluate(says('This server is turned off.')));
  await screenshots('server-locked');

  // Rules: only the entered domains, and the refusal names them.
  servers = [make('oidc_linden_tools', 'Linden Tools', {}, {domains: [domain('linden.example.com')]})];
  rules = [];
  await goto(page);
  await wait(says('Linden Tools confirms addresses in linden.example.com. With @linden.example.com you let in everybody'));
  await fill('entry-rule', '@other.example.com');
  await click('Let in');
  await wait(says('Linden Tools is not set up to confirm this domain, only linden.example.com.'));
  assert.equal(await evaluate(valueOf('entry-rule')), '@other.example.com');
  servers[0].custom.rules = 1;
  await fill('entry-rule', '@linden.example.com');
  await click('Let in');
  await wait(says('1 rule'));
  found = {};
}

async function checkRemoving({goto, wait, click, fill, evaluate, requests, screenshots}) {
  const page = '/console/providers/oidc_linden_tools';
  servers = [make('oidc_linden_tools', hostile, {}, {connected: 14, accounts: 12, rules: 1, application_rules: 2})];
  rules = [];
  await goto(page);
  await wait(says("It can't be removed yet:"));
  const card = await evaluate("document.getElementById('server-removal').innerText");
  for (const text of ['It is on.', '12 accounts came from it', '14 people have connected it', "but a company account can't", '3 rules name it: 1 on this page and 2 under Applications']) assert(card.includes(text), text);
  assert(await evaluate(says(hostile)));
  assert.equal(await evaluate('window.owned'), undefined, 'A name never runs');
  await screenshots('server-in-use');
  servers = [make('oidc_linden_tools', 'Linden Tools', {enabled: false})];
  await goto(page);
  await click('Remove server');
  const button = "[...document.querySelectorAll('#server-removal-dialog button')].find(button=>button.textContent.trim()==='Remove server')";
  assert(await evaluate(`${button}.disabled`));
  await fill('server-removal-id', 'oidc_linden');
  assert(await evaluate(`${button}.disabled`));
  await fill('server-removal-id', 'oidc_linden_tools');
  await screenshots('server-removal');
  for (const [status, code, text] of [[400, 'built_in_provider', "can't be removed"], [409, 'provider_enabled', 'still on'], [409, 'provider_in_use', 'still depend on it']]) {
    next.remove = refusal(status, code);
    await click('Remove server');
    await wait(`document.getElementById('server-removal-error').innerText.includes(${JSON.stringify(text)})`);
  }
  recent = false;
  await click('Remove server');
  await wait(`${dialog('server-reauth')}.open`);
  await click('Cancel');
  recent = true;
  await click('Remove server');
  await fill('server-removal-id', 'oidc_linden_tools');
  await click('Remove server');
  await wait(says('No custom servers yet'));
  assert.equal(requests.at(-2).method === 'DELETE' || requests.some(request => request.method === 'DELETE' && request.path === '/v1/admin/providers/oidc_linden_tools'), true);
}

/** Who can sign in to one application, with an added server beside Google. */
export async function checkServerRules({goto, wait, click, fill, evaluate, requests, screenshots, route}) {
  active = true;
  recent = true;
  rules = [];
  servers = [make('oidc_linden_tools', unbroken, {}, {domains: [domain('linden.example.com')]}), make('oidc_none', 'Without domains')];
  await goto(`${route}/people`);
  await wait("document.getElementById('entry-rule')");
  assert.deepEqual(await evaluate("[...document.querySelectorAll('select[aria-label=Provider] option')].map(option=>option.value)"), ['google', 'oidc_linden_tools'], 'Without a domain it confirms nobody');
  assert(await evaluate(says('With @example.com you let in everybody')));
  await evaluate("(()=>{const select=document.querySelector('select[aria-label=Provider]');select.value='oidc_linden_tools';select.dispatchEvent(new Event('change',{bubbles:true}));})()");
  await wait(says(`${unbroken} confirms addresses in linden.example.com.`));
  await fill('entry-rule', '@harbor.example.com');
  await click('Let in');
  await wait(says('is not set up to confirm this domain, only linden.example.com.'));
  await screenshots('server-application');
  await fill('entry-rule', '@linden.example.com');
  await click('Let in');
  await wait("document.querySelector('ul[aria-label=\"People without an account\"]')?.innerText.includes('@linden.example.com')");
  assert.deepEqual(requests.filter(request => request.method === 'POST' && request.path.endsWith('/rules')).at(-1).input, {provider: 'oidc_linden_tools', value: '@linden.example.com'});
  active = false;
}

const many = () => ['Google', 'Linden Tools', unbroken, 'Vesper Health Clinical Staff Directory 9', hostile, 'Kestrel Rail Contractors', 'Harbor', 'Quarry', 'Orchard'].map((name, index) => ({provider: index ? `oidc_n${index}` : 'google', name, icon, accepts_new_people: index % 2 === 0}));
const buttons = "[...document.querySelectorAll('main button')].filter(button=>button.textContent.trim().startsWith('Continue with ')&&button.textContent.trim()!=='Continue with password').map(button=>button.textContent.trim())";

/** Many providers on the pages for people. */
export async function checkManyProviders({goto, wait, click, evaluate, screenshots, session}) {
  active = true;
  session('none');
  offered = many();
  await goto('/login');
  await wait(says('Show all 9 providers'));
  assert.equal((await evaluate(buttons)).length, 6);
  await screenshots('server-sign-in');
  await click('Show all 9 providers');
  await wait(`${buttons}.length===9`);
  assert.equal(await evaluate('document.activeElement.textContent.trim()'), 'Continue with Harbor', 'The focus goes to the first new one');
  assert(await evaluate(says(`Continue with ${hostile}`)));
  assert.equal(await evaluate('window.owned'), undefined);
  await screenshots('server-sign-in-all');
  // Not on the dark card in the light colors.
  offered = many().slice(0, 6);
  await goto('/login');
  await wait(`${buttons}.length===6`);
  assert(!await evaluate(says('Show all')), 'Six need no button');
  session('full');
  linked = many().map((provider, index) => ({...provider, enabled: true, connected: index === 7, connected_at: index === 7 ? time : null, last_used_at: null}));
  await goto('/account/security');
  await evaluate("localStorage.setItem('permesi_logged_in','true')");
  await wait(says('Show all 9 providers'));
  const rows = "document.querySelectorAll('#sign-in-providers [aria-label^=Connect],#sign-in-providers [aria-label^=Disconnect]').length";
  assert.equal(await evaluate(rows), 6);
  assert(await evaluate("Boolean(document.querySelector('[aria-label=\"Disconnect Quarry\"]'))"), 'A connected one is never hidden');
  await screenshots('server-security');
  await click('Show all 9 providers');
  await wait(`${rows}===9`);
  await click('Show fewer');
  await wait(`${rows}===6`);
  active = false;
}
