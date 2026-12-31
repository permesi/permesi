// Signing in with, connecting and setting up an outside provider. The provider itself is an
// address that can't exist: the checks look at what this app does before leaving and on return.
import assert from 'node:assert/strict';
import {access} from 'node:fs/promises';

const elsewhere = 'https://provider.invalid/sign-in?state=fixture';
const returnAddress = 'https://issuer.example.test/v1/auth/provider/google/callback';
const time = '2026-10-05T07:04:00Z';
const reauthenticate = [401, {error: {code: 'reauthentication_required', message: 'Verify your password again.'}}];
let active = false;
let recent = true;
let connected = false;
// Whether the server refuses to disconnect it.
let onlyWay = false;
let passkey = true;
let rules = [];
let ruleNumber = 0;
// What the sign-in page sent when it left for the provider.
let starts = [];
// What is left to choose for an application that asked for a provider, one answer per read, the
// last one again and again. `decisions` is what the page sent back.
let choices = [];
let decisions = [];
let decided = 204;
let starting = 200;
const icon = 'data:image/svg+xml;base64,' + Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#4285F4"/></svg>').toString('base64');
const google = {provider: 'google', name: 'Google', icon};
let settings = {...google, entry_modes: ['nobody', 'listed', 'anyone'], summary: 'Personal Gmail accounts.', setup: ['Create a client.', 'Copy the client ID and secret.'], console: 'https://provider.invalid/console', asks_address: false, address: null, enabled: false, client_id: null, has_secret: false, redirect_uri: returnAddress, entry: {new_people: 'nobody', company_hours: 24}, signup: {mode: 'restricted', allowed_domains: ['one.example', 'two.example']}};
// This app has never heard of it, and it runs on a server of its own.
let another = {...settings, entry_modes: ['nobody', 'anyone'], provider: 'example_id', name: 'Example ID', summary: 'An account that nobody knows.', console: null, asks_address: true, address: 'https://id.example.test', redirect_uri: 'https://issuer.example.test/v1/auth/provider/example_id/callback'};

/** What operators read about a built-in provider, for the pages that only show its icon. */
export const knownProviders = () => [settings];

/** Answers the provider endpoints while one of the checks below runs. */
export function providerReply(method, path, input) {
  if (!active) return null;
  assert(!(input && 'revision' in input), 'A built-in provider has none');
  if (/^\/v1\/(admin\/providers\/google|applications\/[^/]+)\/rules/.test(path)) {
    if (method === 'GET') return [200, rules];
    if (!recent) return reauthenticate;
    if (method === 'DELETE') {
      rules = rules.filter(rule => !path.endsWith(`/${rule.id}`));
      return [204];
    }
    if (input.value === '@gmail.com') return [400, {error: {code: 'public_domain', message: 'Everybody can get an address of this domain.'}}];
    const company = input.value.startsWith('@');
    const rule = {id: `rule-${++ruleNumber}`, provider: 'google', kind: company ? 'domain' : 'address', value: company ? input.value.slice(1) : input.value, used: false, created_at: time};
    rules = [rule, ...rules];
    return [200, rule];
  }
  if (method === 'DELETE' && /^\/v1\/users\/[^/]+\/sessions$/.test(path)) return recent ? [204] : reauthenticate;
  switch (`${method} ${path}`) {
    case 'GET /v1/auth/providers': return [200, {providers: [google]}];
    case 'POST /v1/auth/provider/google/login':
      starts.push(input);
      if (starting !== 200) return [starting, ''];
      if (input.new_account && input.challenge_token !== 'good') return [403, {error: {code: input.challenge_token ? 'challenge_failed' : 'challenge_required', message: 'Fixture refusal.'}, human_check: {provider: 'turnstile', site_key: 'fixture-site-key'}}];
      return [200, {url: elsewhere}];
    case 'GET /v1/auth/authorization-provider': {
      const answer = choices.length > 1 ? choices.shift() : choices[0];
      return typeof answer === 'number' ? [answer, ''] : [200, answer];
    }
    case 'POST /v1/auth/authorization-provider':
      decisions.push(input);
      return [decided, ''];
    case 'POST /v1/auth/mfa/recovery': return [403, {error: {code: 'password_needed', message: 'Sign in with your passkey or password to use a recovery code.'}}];
    case 'GET /v1/me/providers': return [200, [{...google, enabled: true, connected, connected_at: connected ? time : null, last_used_at: null}]];
    case 'POST /v1/me/providers/google': return recent ? [200, {url: elsewhere}] : reauthenticate;
    case 'DELETE /v1/me/providers/google':
      if (onlyWay) return [409, {}];
      if (!recent) return reauthenticate;
      connected = false;
      return [204];
    case 'POST /v1/auth/passkey/reauth/start': return passkey ? [200, {auth_id: 'confirmation', challenge: {publicKey: {challenge: 'AAAA', timeout: 60000}}}] : [409, 'No usable passkey'];
    case 'POST /v1/auth/passkey/reauth/finish':
      assert.equal(input.auth_id, 'confirmation');
      if (input.response.id !== 'valid') return [401, 'Passkey not accepted'];
      recent = true;
      return [204];
    case 'GET /v1/admin/providers': return [200, [settings, another]];
    case 'PUT /v1/admin/providers/google':
      if (!recent) return reauthenticate;
      settings = {...settings, enabled: input.enabled, client_id: input.client_id, has_secret: true, entry: input.entry};
      return [200, settings];
    case 'PUT /v1/admin/providers/example_id':
      if (input.address === 'https://used.example.test') return [409, {error: {code: 'provider_address_in_use', message: 'People are connected to the current server.'}}];
      another = {...another, enabled: input.enabled, client_id: input.client_id, address: input.address, has_secret: true, entry: input.entry};
      return [200, another];
    default: return null;
  }
}

const says = text => `document.body.innerText.includes(${JSON.stringify(text)})`;
const left = "location.protocol==='chrome-error:'";
const handle = '55555555-5555-4555-8555-555555555555';

/** `session` sets the kind of session the server would answer with. */
export async function checkProviderSignIn({goto, wait, click, evaluate, requests, session}) {
  active = true;
  session('none');
  await goto(`/login?oauth_request=${handle}&oauth_expires=${Date.now() + 600000}`);
  await wait(says('Continue with Google'));
  await click('Continue with Google');
  await wait(left);

  assert.deepEqual(starts, [{new_account: false}], 'A plain sign-in asks nobody');

  // Somebody new comes back, passes the check on a click, and leaves again.
  starts = [];
  await goto('/login?provider_error=check_needed');
  await wait(says('You are new here.'));
  assert(!await evaluate(says('Confirm that you are human to continue.')), 'The address alone starts nothing');
  await evaluate(`window.solve=null;window.turnstile={render(place,options){window.solve=token=>options.callback(token);window.action=options.action;return '0';},remove(){}};document.createElement=(create=>function(name,...rest){const element=create.call(this,name,...rest);if(name.toLowerCase()==='script'){element.type='text/plain';queueMicrotask(()=>element.dispatchEvent(new Event('load')));}return element;})(document.createElement)`);
  await click('Continue with Google');
  await wait('typeof window.solve==="function"');
  assert.equal(await evaluate('window.action'), 'provider');
  await evaluate("(()=>{const solve=window.solve;window.solve=null;solve('bad');})()");
  await wait(says('The check was not accepted.'));
  await wait('typeof window.solve==="function"');
  await evaluate("window.solve('good')");
  await wait(left);
  assert.deepEqual(starts, [{new_account: true}, {new_account: true, challenge_token: 'bad'}, {new_account: true, challenge_token: 'good'}]);

  // The results the server can report, and one that somebody else wrote.
  for (const [error, message] of [
    ['cancelled', 'You cancelled.'],
    ['not_connected', "This account isn't connected"],
    ['no_new_people', 'This provider accepts no new people'],
    ['unverified_address', 'did not verify your email address'],
    ['password_needed', 'to set it up'],
    ['unavailable', "This isn't available right now."],
    ['call-0900-1234', "That didn't work, or took too long."],
  ]) {
    await goto(`/login?provider_error=${error}`);
    await wait(says(message));
    await wait("location.search===''");
    assert(!await evaluate(says('0900')), 'The address never supplies text for the page');
    assert(await evaluate(says('Continue with Google')));
  }
  // The address alone signs nobody in.
  await goto('/login?provider=done');
  await wait(says("That didn't work, or took too long."));
  assert.equal(await evaluate('location.pathname'), '/login');

  // A second factor comes first; then the application that asked gets its answer.
  session('mfa_challenge');
  await goto('/login?provider=done');
  await wait("location.pathname==='/console/mfa/challenge'");
  assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"), handle);
  // A recovery code needs the password first; the page leads back to it.
  await click('Use a recovery code');
  await evaluate("(()=>{const input=document.querySelector('input[type=text]');input.value='TEST-RECOVERY';input.dispatchEvent(new Event('input',{bubbles:true}));})()");
  await click('Verify');
  await wait(says('Your code was not used.'));
  await click('Sign in again');
  await wait("location.pathname==='/login'");
  session('full');
  const resumed = () => requests.filter(request => request.path === '/authorize/resume').length;
  const before = resumed();
  await goto('/login?provider=done');
  await wait("sessionStorage.getItem('permesi_oauth_request')===null");
  for (let tries = 0; tries < 50 && resumed() === before; tries++) await new Promise(resolve => setTimeout(resolve, 100));
  assert.equal(resumed(), before + 1, 'The waiting sign-in to the application continues');

  // Without one, the account opens.
  await goto('/login?provider=done');
  await wait("location.pathname==='/account'");
  active = false;
}

/** An application asked for a provider: opened once by itself, or a choice for whoever is signed in. */
export async function checkProviderChoice({goto, wait, click, evaluate, requests, screenshots, session}) {
  active = true;
  const marked = () => goto(`/login?oauth_request=${handle}&oauth_expires=${Date.now() + 600000}&oauth_provider=1`);
  const resumed = () => requests.filter(request => request.path === '/authorize/resume').length;
  const signedIn = async () => {
    await goto('/health');
    await evaluate("localStorage.setItem('permesi_logged_in','true')");
    session('full');
  };
  const reset = (...answers) => { choices = answers; decisions = []; starts = []; decided = 204; starting = 200; };
  const wanted = {provider: 'google', csrf: 'proof-1'};
  const account = 'somebody.with.a.very.long.address.that.has.no.natural.place.to.break@subdomain.example.test';
  const choose = {state: 'choose', ...wanted, account};
  const before = resumed();

  // Nobody is signed in: the provider opens without a click, with the proof, and only once.
  session('none');
  reset({state: 'start', ...wanted}, {state: 'normal'});
  await marked();
  await wait(left);
  assert.deepEqual(starts, [{new_account: false, oauth_request: handle, oauth_csrf: 'proof-1'}]);
  await marked();
  await wait(says('Continue with Google'));
  assert.equal(starts.length, 1, 'A used wish opens nothing');

  // It can't be opened: the form takes over, says why, and the server stops waiting.
  reset({state: 'start', ...wanted});
  starting = 503;
  await marked();
  await wait(says("We couldn't open Google. Sign in below"));
  await wait("document.querySelector('main input[type=email]')");
  assert.equal(starts.length, 1);
  for (let tries = 0; tries < 50 && !decisions.length; tries++) await new Promise(resolve => setTimeout(resolve, 100));
  assert.deepEqual(decisions, [{request_id: handle, csrf: 'proof-1', decision: 'dismiss'}]);

  // Somebody is signed in: nothing goes on without them, whatever the browser remembers.
  await signedIn();
  reset({...choose, account: '<b>x</b>@example.test'}, choose);
  await marked();
  await wait(says('Choose how to continue'));
  assert(await evaluate(says('<b>x</b>@example.test')), 'An address is text');
  await marked();
  await wait(says(account));
  assert.deepEqual([resumed(), starts.length], [before, 0]);
  assert(!await evaluate('document.documentElement.scrollWidth>innerWidth'));
  await screenshots('provider-choice');

  // A session that changed meanwhile is read again, and the old answer decides nothing.
  decided = 409;
  await click('Continue with this account');
  await wait(`document.activeElement.id==='provider-choice-heading' && ${says(account)}`);
  assert.equal(resumed(), before);
  decided = 503;
  await click('Continue with this account');
  await wait(says("That didn't work. Try again, or choose another way."));
  decided = 204;
  await click('Continue with this account');
  await wait(says('Authorization resume reached'));
  assert.equal(resumed(), before + 1);
  assert.equal(decisions.at(-1).decision, 'continue');

  // The provider instead, and cancelled there: the form, and no silent return to the old account.
  await signedIn();
  reset(choose, {state: 'sign_in'});
  await marked();
  await wait(says('Use Google'));
  await click('Use Google');
  await wait(left);
  assert.deepEqual(starts, [{new_account: false, oauth_request: handle, oauth_csrf: 'proof-1'}]);
  await goto('/login?provider_error=cancelled');
  await wait(says('You cancelled.'));
  await wait("document.querySelector('main input[type=email]')");
  assert.equal(resumed(), before + 1);

  // The wish could not be read, so a provider was chosen by hand and cancelled: the wanted one
  // does not open by itself after all.
  session('none');
  reset(503);
  await marked();
  await wait("document.querySelector('main').textContent.includes('Sign in another way')");
  await click('Sign in another way');
  await wait(says('Continue with Google'));
  await click('Continue with Google');
  await wait(left);
  reset({state: 'start', ...wanted});
  await goto('/login?provider_error=cancelled');
  await wait(says('You cancelled.'));
  await wait(says('Continue with Google'));
  for (let tries = 0; tries < 50 && !decisions.length; tries++) await new Promise(resolve => setTimeout(resolve, 100));
  assert.deepEqual([starts.length, decisions.length], [0, 1]);

  // Back to this page after another application asked in the same tab: it starts over.
  await signedIn();
  reset(choose);
  await marked();
  await wait(says('Use Google'));
  await evaluate(`window.old=true;sessionStorage.setItem('permesi_oauth_request','${handle.replaceAll('5', '6')}');dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}))`);
  await wait(`window.old===undefined && ${says('Use Google')}`);
  assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"), handle, 'The address says which one');

  // Another way: the same form, and the server hears of it.
  reset(choose);
  await marked();
  await wait(says('Sign in another way'));
  await click('Sign in another way');
  await wait("document.querySelector('main input[type=email]')");
  assert.equal(resumed(), before + 1);
  // Whoever signs in there goes on to the application.
  await goto('/login?provider=done');
  await wait(says('Authorization resume reached'));
  assert.equal(resumed(), before + 2);

  // The server can't say it: a way to try again, and no loop through the application.
  await signedIn();
  reset(503, {state: 'normal'});
  await marked();
  await wait(says("We couldn't check how to continue."));
  assert.equal(resumed(), before + 2);
  await click('Try again');
  await wait(says('Authorization resume reached'));
  assert.equal(resumed(), before + 3);
  active = false;
}

export async function checkProviderConnection({goto, wait, click, evaluate, requests}) {
  active = true;
  const row = "document.getElementById('sign-in-providers').innerText";
  await goto('/account/security');
  await wait(`${row}.includes('Not connected.')`);
  recent = false;
  await click('Connect');
  await wait("document.querySelector('dialog[open]')?.innerText.includes('Verify your password')");
  await click('Cancel');
  recent = true;
  await click('Connect');
  await wait(left);

  for (const [error, message] of [['taken', 'already connected to another account'], ['failed', "That didn't work"], ['reauthenticate', 'Connect again and confirm that it is you.']]) {
    await goto(`/account/security?provider_error=${error}`);
    await wait(`${row}.includes(${JSON.stringify(message)})`);
    await wait("location.search===''");
  }

  connected = true;
  onlyWay = true;
  await goto('/account/security?provider=done');
  await wait(`${row}.includes('You can use it to sign in.')`);
  const removals = () => requests.filter(request => request.method === 'DELETE' && request.path === '/v1/me/providers/google').length;
  await click('Disconnect');
  await wait("document.querySelector('dialog[open]')?.innerText.includes('Your other ways to sign in stay')");
  assert.equal(removals(), 0, 'Disconnecting asks first');
  await evaluate("document.querySelector('dialog[open] form').requestSubmit()");
  await wait("document.querySelector('dialog[open]')?.innerText.includes('It is your only way to sign in.')");
  onlyWay = false;
  await evaluate("document.querySelector('dialog[open] form').requestSubmit()");
  await wait(`${row}.includes('Not connected.') && ${row}.includes('Disconnected.')`);
  assert.equal(removals(), 2);
  active = false;
}

/** The console of an operator. */
export async function checkProviderSettings({goto, wait, click, fill, evaluate, call, requests, screenshots}) {
  active = true;
  await goto('/console/providers');
  const open = name => `[...document.querySelectorAll('button[aria-expanded]')].find(row=>row.innerText.includes(${JSON.stringify(name)}))`;
  await wait(`${open('Google')} && ${open('Example ID')}`);
  assert.equal(await evaluate("document.querySelectorAll('form').length"), 0, 'The list comes first');
  assert.equal(await evaluate("[...document.querySelectorAll('li img')].filter(image=>image.naturalWidth>0).length"), 2, 'Every icon is drawn');
  // The guide of this build: `main` has only what is released.
  const guide = await evaluate("[...document.querySelectorAll('a')].find(link=>link.innerText.includes('Read the guide')).href");
  const [, version, file] = guide.match(/^https:\/\/github\.com\/permesi\/permesi\/blob\/([0-9a-f]{40})\/(docs\/.+)$/) ?? [];
  assert(version, `The guide link names the built commit: ${guide}`);
  await access(new URL(`../../../${file}`, import.meta.url));
  await screenshots('providers');
  await evaluate(`${open('Google')}.click()`);
  await wait(`${says('Create a client.')} && document.getElementById('provider-redirect').textContent===${JSON.stringify(returnAddress)}`);
  assert.equal(await evaluate("document.getElementById('provider-server')"), null);
  await screenshots('provider-setup');
  const changes = () => requests.filter(request => request.method === 'PUT' && request.path === '/v1/admin/providers/google').map(request => request.input);
  await fill('provider-client-id', ' instance.example ');
  await click('Save');
  assert.equal(await evaluate("document.getElementById('provider-client-secret').validity.valueMissing"), true);
  assert.equal(changes().length, 0, 'The first time needs a secret');

  await fill('provider-client-secret', 'fixture-secret');
  assert.equal(await evaluate("document.getElementById('provider-enabled').checked"), true, 'A first registration is meant to be used');
  recent = false;
  await click('Save');
  await wait("document.querySelector('dialog[open]')?.innerText.includes('Verify your password')");
  await click('Cancel');
  assert.equal(await evaluate("document.getElementById('provider-client-secret').value"), 'fixture-secret', 'The draft stays');
  recent = true;
  await click('Save');
  await wait(says('Saved.'));
  assert.deepEqual(changes().at(-1), {enabled: true, client_id: 'instance.example', client_secret: 'fixture-secret', entry: {new_people: 'nobody', company_hours: 24}});
  assert.equal(await evaluate("document.getElementById('provider-client-secret').value"), '', 'The secret leaves the page');
  assert(await evaluate(says('A secret is stored.')));

  await evaluate("document.getElementById('provider-enabled').click()");
  await click('Save');
  await wait("[...document.querySelectorAll('button[aria-expanded] span')].some(badge=>badge.textContent.trim()==='Off')");
  assert.deepEqual(changes().at(-1), {enabled: false, client_id: 'instance.example', entry: {new_people: 'nobody', company_hours: 24}}, 'An empty field keeps the stored secret');
  await fill('provider-client-id', 'another.example');
  await wait("document.getElementById('provider-client-secret').required");


  // Who may come in without registering.
  await fill('provider-client-id', 'instance.example');
  assert(!await evaluate(says('People without an account')), 'The list appears only when it counts');
  assert(await evaluate(says('Signup is restricted to one.example, two.example.')), 'The signup mode decides about anyone');
  await evaluate("document.querySelector('input[name=provider-new-people][value=listed]').click()");
  await fill('provider-company-hours', '0');
  await click('Save');
  assert.equal(await evaluate("document.getElementById('provider-company-hours').validity.rangeUnderflow"), true);
  await fill('provider-company-hours', '4');
  await click('Save');
  await wait(says('People without an account'));
  assert.deepEqual(changes().at(-1).entry, {new_people: 'listed', company_hours: 4});
  await checkRules({wait, click, fill, evaluate, requests, api: '/v1/admin/providers/google/rules', sent: {value: '@company.example'}});
  await screenshots('provider-people');

  // Another row closes this one, and the secret that was typed there is gone.
  await fill('provider-client-secret', 'half-typed');
  await evaluate(`${open('Example ID')}.click()`);
  await wait("document.getElementById('provider-server')?.value==='https://id.example.test'");
  assert.equal(await evaluate("document.getElementById('provider-client-secret').value"), '');
  assert.equal(await evaluate("document.getElementById('provider-company-hours')"), null, 'No company settings for a verifier');
  assert(await evaluate(says("Turning this on doesn't connect your own account. Connect it under Security.")));
  const choices = "document.querySelectorAll('input[name=provider-new-people]')";
  assert.deepEqual(await evaluate(`[...${choices}].map(input=>input.value)`), ['nobody', 'anyone']);
  assert(await evaluate(`${choices}[0].checked`));
  await evaluate(`${choices}[1].click()`);
  const others = () => requests.filter(request => request.method === 'PUT' && request.path === '/v1/admin/providers/example_id').map(request => request.input);
  await fill('provider-server', 'https://used.example.test/');
  await fill('provider-client-id', 'example-client');
  await fill('provider-client-secret', 'example-secret');
  await click('Save');
  await wait(says('People are connected to the current server.'));
  await fill('provider-server', 'https://own.example.test/');
  await click('Save');
  await wait(says('Saved.'));
  assert.deepEqual(others().at(-1), {enabled: true, client_id: 'example-client', address: 'https://own.example.test', client_secret: 'example-secret', entry: {new_people: 'anyone', company_hours: 24}});
  await fill('provider-server', 'https://third.example.test');
  await wait("document.getElementById('provider-client-secret').required");

  await call('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 1, mobile: false});
  assert(await evaluate('document.documentElement.scrollWidth <= 390'), 'The settings overflow the mobile viewport');
  await call('Emulation.setDeviceMetricsOverride', {width: 1280, height: 900, deviceScaleFactor: 1, mobile: false});
  active = false;
}

/** The list of addresses and companies: `sent` is what the first request has to carry. */
async function checkRules({wait, click, fill, evaluate, requests, api, sent}) {
  const list = "document.querySelector('ul[aria-label=\"People without an account\"]')";
  const made = method => requests.filter(request => request.method === method && request.path.startsWith(api));
  await wait("document.getElementById('entry-rule')");
  recent = false;
  await fill('entry-rule', '@company.example');
  await click('Let in');
  await wait("document.getElementById('entry-rule-reauth').open");
  await click('Cancel');
  assert.equal(await evaluate("document.getElementById('entry-rule').value"), '@company.example', 'The draft stays');
  recent = true;
  await click('Let in');
  await wait(`${list}?.innerText.includes('@company.example')`);
  assert.deepEqual(made('POST').at(-1).input, sent);
  await wait("document.getElementById('entry-rule').value===''");
  await fill('entry-rule', '@gmail.com');
  await click('Let in');
  await wait(says('Everybody can get an address of this domain.'));
  await fill('entry-rule', 'alice@gmail.com');
  await click('Let in');
  await wait(`${list}.innerText.includes('Not yet used')`);
  await click('Remove @company.example');
  await wait("document.getElementById('entry-rule-removal').innerText.includes('signed out now')");
  assert.equal(made('DELETE').length, 0, 'Removing asks first');
  await evaluate("[...document.querySelectorAll('#entry-rule-removal button')].find(button=>button.textContent.trim()==='Remove').click()");
  await wait(`!${list}.innerText.includes('@company.example')&&${list}.innerText.includes('alice@gmail.com')`);
  assert.equal(made('DELETE').length, 1);
}

/** People without an account, on the page of one application. */
export async function checkApplicationRules({goto, wait, click, fill, evaluate, requests, screenshots, route, api}) {
  active = true;
  rules = [];
  const ready = settings;
  settings = {...ready, enabled: false};
  await goto(`${route}/people`);
  await wait(says('turn on Google, or add a server'));
  settings = {...ready, enabled: true};
  await goto(`${route}/people`);
  const lists = () => requests.filter(request => request.method === 'GET' && request.path.endsWith('/connections')).length;
  await wait(says('Connected since'));
  const before = lists();
  await checkRules({wait, click, fill, evaluate, requests, api, sent: {provider: 'google', value: '@company.example'}});
  // Two rules were added and one removed. Each can change who is connected.
  for (let tries = 0; tries < 50 && lists() < before + 3; tries++) await new Promise(resolve => setTimeout(resolve, 100));
  assert.equal(lists(), before + 3);
  await screenshots('application-newcomers');
  settings = ready;
  active = false;
}

/** On the open page of one person: the admin pages forget the step-up when the page is loaded again. */
export async function checkSignOutPerson({wait, click, requests, screenshots, person}) {
  active = true;
  const path = `/v1/users/${person}/sessions`;
  const sent = () => requests.filter(request => request.method === 'DELETE' && request.path === path).length;
  await wait(`${says('company.example')} && document.body.innerText.toLowerCase().includes('sign-in provider')`);
  // The provider and the last login are told apart by their icons.
  await wait("(()=>{const icons=[...document.querySelectorAll('dl > *')].filter(item=>/last login|sign-in provider/i.test(item.innerText)).map(item=>item.querySelector('svg')?.innerHTML);return icons.length===2&&icons.every(Boolean)&&icons[0]!==icons[1];})()");
  // A name that looks like HTML stays text.
  await wait(`document.querySelector('ul[aria-label="Connected applications"]')?.innerText.includes('<b>Shop</b>')`);
  await screenshots('person');
  await click('Sign out everywhere');
  await wait("document.getElementById('sign-out-person').innerText.includes('They can sign in again.')");
  assert.equal(sent(), 0);
  recent = false;
  await click('Sign out this person');
  await wait("document.getElementById('sign-out-person-reauth').open");
  await click('Cancel');
  recent = true;
  await click('Sign out everywhere');
  await click('Sign out this person');
  await wait(says('Signed out everywhere.'));
  assert.equal(sent(), 2);
  active = false;
}

const offer = id => `navigator.credentials.get=async()=>{const bytes=new Uint8Array([1]).buffer;return {id:${JSON.stringify(id)},rawId:bytes,type:'public-key',response:{authenticatorData:bytes,clientDataJSON:bytes,signature:bytes,userHandle:bytes}};}`;

/** Accounts that came in with a provider are never asked for a password they do not have. */
export async function checkWithoutPassword({goto, wait, click, evaluate, requests, screenshots, account}) {
  active = true;
  connected = false;
  account('provider');
  await goto('/account/security');
  await wait(says('You sign in with a provider or a passkey.'));
  assert(!await evaluate("[...document.querySelectorAll('button')].some(button=>button.textContent.trim()==='Change password')"));
  recent = false;
  const dialog = "document.getElementById('provider-reauth')";
  const confirm = () => click('Use your passkey');
  await wait("[...document.querySelectorAll('button')].some(button=>button.textContent.trim()==='Connect')");
  await click('Connect');
  await wait(`${dialog}.open&&${dialog}.innerText.includes('Your browser asks for your passkey next.')`);
  assert.equal(await evaluate(`${dialog}.querySelector('input')`), null, 'Nothing asks for a password');
  // It also appears right after signing in with the provider, which is no proof here.
  assert(!await evaluate(`${dialog}.innerText.includes('was a while ago')`));
  assert(await evaluate(`${dialog}.innerText.includes('No passkey yet?')`));
  await screenshots('confirm-with-passkey');
  passkey = false;
  await confirm();
  await wait(`${dialog}.innerText.includes('your account has none yet')`);
  passkey = true;
  await evaluate(offer('removed'));
  await confirm();
  await wait(`${dialog}.innerText.includes('That passkey was not accepted')`);
  assert.equal(recent, false);
  await evaluate(offer('valid'));
  await confirm();
  await wait(`!${dialog}.open&&${says('Confirmed. Try again now.')}`);
  assert.equal(recent, true);
  assert(!requests.some(request => request.path.startsWith('/v1/auth/opaque/reauth') && request.input?.credential_request === ''), 'No empty password is ever tried');

  account('company');
  connected = true;
  await goto('/account/security');
  await wait(says("You sign in with your company's account."));
  await wait(says('Only it signs you in.'));
  assert.equal(await evaluate("[...document.querySelectorAll('#sign-in-providers button')].filter(button=>button.offsetParent&&/^(Connect|Disconnect)$/.test(button.textContent.trim())).length"), 0);
  connected = false;
  account('password');
  active = false;
}
