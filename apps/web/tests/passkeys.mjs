// Passkey sign-in and registration with an imitated browser credential API. The server
// fixture accepts each challenge once, like the real one.
import assert from 'node:assert/strict';

const publicKey = {challenge: 'AAAA', timeout: 60000};
const creation = {
  ...publicKey,
  rp: {id: 'localhost', name: 'Fixture'},
  user: {id: 'AAAA', name: 'ui@example.test', displayName: 'UI'},
  pubKeyCredParams: [{type: 'public-key', alg: -7}],
};
const issued = new Set();
let starts = 0;
let active = false;

/** Answers the passkey endpoints while one of the checks below runs. */
export function passkeyReply(path, input, signIn) {
  if (!active) return null;
  if (path === '/v1/auth/passkey/login/start') {
    const id = `attempt-${++starts}`;
    issued.add(id);
    return [200, {auth_id: id, challenge: {publicKey}}];
  }
  if (path === '/v1/auth/passkey/login/finish') {
    // A challenge is spent by its first use, whether or not the passkey is accepted.
    if (!issued.delete(input.auth_id) || input.response.id !== 'valid') return [401, 'Passkey login failed'];
    signIn();
    return [204];
  }
  if (path === '/v1/me/webauthn/register/options') return [200, {reg_id: 'registration', challenge: {publicKey: creation}, preview_mode: false}];
  if (path === '/v1/auth/mfa/webauthn/register/start') return [200, {reg_id: 'key', challenge: {publicKey: creation}}];
  return null;
}

/** A passkey the device offers: its identifier, or the error the browser reports. */
const offer = (method, answer) => `navigator.credentials.${method}=async()=>{const answer=${JSON.stringify(answer)};if(answer.error)throw new DOMException('Fixture refusal',answer.error);const bytes=new Uint8Array([1]).buffer;return {id:answer.id,rawId:bytes,type:'public-key',response:{authenticatorData:bytes,clientDataJSON:bytes,signature:bytes,userHandle:bytes}};}`;
const says = text => `document.body.innerText.includes(${JSON.stringify(text)})`;
const cancelled = 'Operation timed out or was cancelled.';
const hint = "Some older security keys can't store passkeys.";

export async function checkPasskeySignIn({goto, wait, click, evaluate, requests}) {
  active = true;
  await goto('/login');
  await wait(says('Use passkey'));
  const before = requests.length;
  const sent = path => requests.slice(before).filter(request => request.path === path);

  await evaluate(offer('get', {id: 'removed'}));
  await click('Use passkey');
  await wait(says('Passkey login failed'));
  assert.equal(sent('/v1/auth/passkey/login/finish').length, 1);

  // Cancelling the browser window uses nothing up and leaves the button working.
  await evaluate(offer('get', {error: 'NotAllowedError'}));
  await click('Use passkey');
  await wait(says(cancelled));
  assert(!await evaluate(says(hint)), 'Sign-in does not mention passkey storage');
  assert.equal(sent('/v1/auth/passkey/login/finish').length, 1);

  await evaluate(offer('get', {id: 'removed'}));
  await click('Use passkey');
  await wait(says('Passkey login failed'));

  // The next valid passkey is accepted on the first click, without a reload.
  await evaluate(offer('get', {id: 'valid'}));
  await click('Use passkey');
  await wait("location.pathname!=='/login'");
  assert.equal(sent('/v1/auth/passkey/login/start').length, 4, 'Every attempt asks for its own challenge');
  assert.equal(sent('/token').length, 4, 'The start and the finish of an attempt share one admission token');
  const used = sent('/v1/auth/passkey/login/finish').map(request => request.input.auth_id);
  assert.equal(new Set(used).size, used.length, 'No challenge is sent twice');
  active = false;
}

export async function checkPasskeyRegistration({goto, wait, click, fill, evaluate, requests}) {
  active = true;
  const before = requests.length;
  await goto('/account/security');
  for (const [error, message, hinted] of [
    ['NotAllowedError', cancelled, true],
    ['ConstraintError', "This device can't store a passkey.", true],
    ['InvalidStateError', 'This security key is already registered.', false],
  ]) {
    await wait(says('Create passkey'));
    await evaluate(offer('create', {error}));
    if (error === 'NotAllowedError') {
      await new Promise(resolve => setTimeout(resolve, 300));
      const early = requests.slice(before).filter(({path}) => path === '/token' || path === '/v1/me/webauthn/register/options');
      assert.deepEqual(early, [], 'Opening the page prepares nothing');
    }
    await click('Create passkey');
    await wait(says(message));
    assert.equal(await evaluate(says(hint)), hinted, `${error} hint`);
  }

  await evaluate(offer('create', {error: 'NotAllowedError'}));
  await click('Create passkey');
  await wait(says(hint));
  await click('Security keys');
  await wait("location.hash==='#security-keys'&&document.getElementById('security-keys').innerText.includes('Security keys')");
  await wait("(()=>{const box=document.getElementById('security-keys').getBoundingClientRect();return box.top>=0&&box.top<innerHeight;})()");

  // Adding a security key keeps its own messages.
  await goto('/account/security');
  await wait("document.getElementById('security-keys')");
  for (const [error, message] of [['NotAllowedError', cancelled], ['ConstraintError', 'Hardware key registration failed:']]) {
    await evaluate(offer('create', {error}));
    if (!await evaluate("Boolean(document.getElementById('key_label'))")) {
      await evaluate("[...document.querySelectorAll('#security-keys button')].find(button=>button.textContent.trim()==='Add').click()");
    }
    await fill('key_label', 'Fixture');
    await evaluate("document.getElementById('key_label').closest('form').requestSubmit()");
    await wait(`document.getElementById('security-keys').innerText.includes(${JSON.stringify(message)})`);
    assert(!await evaluate(says(hint)), 'A security key does not need passkey storage');
  }
  active = false;
}
