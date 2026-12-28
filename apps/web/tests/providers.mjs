// Signing in with, connecting and setting up an outside provider. The provider itself is an
// address that can't exist: the checks look at what this app does before leaving and on return.
import assert from 'node:assert/strict';

const elsewhere = 'https://provider.invalid/sign-in?state=fixture';
const returnAddress = 'https://issuer.example.test/v1/auth/provider/google/callback';
const time = '2026-10-05T07:04:00Z';
const reauthenticate = [401, {error: {code: 'reauthentication_required', message: 'Verify your password again.'}}];
let active = false;
let recent = true;
let connected = false;
let settings = {provider: 'google', enabled: false, client_id: null, has_secret: false, redirect_uri: returnAddress};

/** Answers the provider endpoints while one of the checks below runs. */
export function providerReply(method, path, input) {
  if (!active) return null;
  switch (`${method} ${path}`) {
    case 'GET /v1/auth/providers': return [200, {providers: ['google']}];
    case 'POST /v1/auth/provider/google/login': return [200, {url: elsewhere}];
    case 'POST /v1/auth/mfa/recovery': return [403, {error: {code: 'password_needed', message: 'Sign in with your passkey or password to use a recovery code.'}}];
    case 'GET /v1/me/providers': return [200, [{provider: 'google', enabled: true, connected, connected_at: connected ? time : null, last_used_at: null}]];
    case 'POST /v1/me/providers/google': return recent ? [200, {url: elsewhere}] : reauthenticate;
    case 'DELETE /v1/me/providers/google':
      if (!recent) return reauthenticate;
      connected = false;
      return [204];
    case 'GET /v1/admin/providers': return [200, [settings]];
    case 'PUT /v1/admin/providers/google':
      if (!recent) return reauthenticate;
      settings = {...settings, enabled: input.enabled, client_id: input.client_id, has_secret: true};
      return [200, settings];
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

  // The results the server can report, and one that somebody else wrote.
  for (const [error, message] of [
    ['cancelled', 'You cancelled.'],
    ['not_connected', 'connect it under Security'],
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

  for (const [error, message] of [['taken', 'already connected to another account'], ['failed', "That didn't work"], ['reauthenticate', 'Connect again and verify your password.']]) {
    await goto(`/account/security?provider_error=${error}`);
    await wait(`${row}.includes(${JSON.stringify(message)})`);
    await wait("location.search===''");
  }

  connected = true;
  await goto('/account/security?provider=done');
  await wait(`${row}.includes('You can use it to sign in.')`);
  const removals = () => requests.filter(request => request.method === 'DELETE' && request.path === '/v1/me/providers/google').length;
  await click('Disconnect');
  await wait("document.querySelector('dialog[open]')?.innerText.includes('Your passkeys and your password stay')");
  assert.equal(removals(), 0, 'Disconnecting asks first');
  await evaluate("document.querySelector('dialog[open] form').requestSubmit()");
  await wait(`${row}.includes('Not connected.') && ${row}.includes('Disconnected.')`);
  assert.equal(removals(), 1);
  active = false;
}

/** The console of an operator. */
export async function checkProviderSettings({goto, wait, click, fill, evaluate, call, requests}) {
  active = true;
  await goto('/console/providers');
  await wait(`${says('Not set up')} && document.getElementById('provider-redirect').textContent===${JSON.stringify(returnAddress)}`);
  const changes = () => requests.filter(request => request.method === 'PUT' && request.path === '/v1/admin/providers/google').map(request => request.input);
  await fill('provider-client-id', ' instance.example ');
  await click('Save');
  assert.equal(await evaluate("document.getElementById('provider-client-secret').validity.valueMissing"), true);
  assert.equal(changes().length, 0, 'The first time needs a secret');

  await fill('provider-client-secret', 'fixture-secret');
  await evaluate("document.getElementById('provider-enabled').click()");
  recent = false;
  await click('Save');
  await wait("document.querySelector('dialog[open]')?.innerText.includes('Verify your password')");
  await click('Cancel');
  assert.equal(await evaluate("document.getElementById('provider-client-secret').value"), 'fixture-secret', 'The draft stays');
  recent = true;
  await click('Save');
  await wait(says('Saved.'));
  assert.deepEqual(changes().at(-1), {enabled: true, client_id: 'instance.example', client_secret: 'fixture-secret'});
  assert.equal(await evaluate("document.getElementById('provider-client-secret').value"), '', 'The secret leaves the page');
  assert(await evaluate(says('A secret is stored.')));

  await evaluate("document.getElementById('provider-enabled').click()");
  await click('Save');
  await wait("[...document.querySelectorAll('form span')].some(badge=>badge.textContent.trim()==='Off')");
  assert.deepEqual(changes().at(-1), {enabled: false, client_id: 'instance.example'}, 'An empty field keeps the stored secret');
  await fill('provider-client-id', 'another.example');
  await wait("document.getElementById('provider-client-secret').required");

  await call('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 1, mobile: false});
  assert(await evaluate('document.documentElement.scrollWidth <= 390'), 'The settings overflow the mobile viewport');
  await call('Emulation.setDeviceMetricsOverride', {width: 1280, height: 900, deviceScaleFactor: 1, mobile: false});
  active = false;
}
