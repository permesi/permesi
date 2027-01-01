// Two operators change the allowed scopes of one client.
import assert from 'node:assert/strict';

let lost = false;

const failure = (status, code, message) => [status, {error: {code, message}}];

/** Answers a change of the scopes as the server does: `store` holds what the client has. */
export function replaceScopes(input, store) {
  assert.deepEqual(Object.keys(input).sort(), ['expected_scopes', 'scopes']);
  if (input.expected_scopes.toSorted().join() !== store.get().toSorted().join()) return failure(409, 'scopes_changed', 'Somebody changed the allowed scopes meanwhile. Load the client again.');
  store.set(input.scopes);
  if (lost) {
    lost = false;
    return failure(503, 'unavailable', 'Service unavailable.');
  }
  return [200, input.scopes];
}

const says = text => `document.body.innerText.includes(${JSON.stringify(text)})`;
const box = name => `document.querySelector('input[name=allowed-oauth-scope][value="${name}"]')`;
const ticked = "[...document.querySelectorAll('input[name=allowed-oauth-scope]:checked')].map(box=>box.value).sort().join()";
const save = "[...document.querySelectorAll('button')].find(button=>button.textContent==='Save Allowed Scopes')";

export async function checkOutdatedScopes({goto, wait, click, fill, evaluate, requests, leaveAndReturn, page, store}) {
  const before = store.get();
  const puts = () => requests.filter(({method, path}) => method === 'PUT' && path.endsWith('/scopes'));
  const name = "document.querySelector('#client-edit-name').value";
  const meanwhile = says('Somebody changed this client meanwhile.');
  store.set(['openid', 'profile']);
  await goto(page);
  await wait(`${ticked}==='openid,profile'`);
  const saved = await evaluate(name);

  // Without a draft the list follows what another operator did, and the next change keeps it.
  store.set(['openid']);
  await leaveAndReturn();
  await wait(`${ticked}==='openid'`);
  assert(!await evaluate(meanwhile));
  await evaluate(`${box('email')}.click()`);
  await click('Save Allowed Scopes');
  await wait(says('Allowed scopes saved.'));
  assert.deepEqual(puts().at(-1).input, {expected_scopes: ['openid'], scopes: ['openid', 'email']}, 'What was taken away stays away');

  // The server refuses a draft that was made from older scopes. It stays, as does the one beside it.
  await fill('client-edit-name', 'Not saved yet');
  await evaluate(`${box('profile')}.click()`);
  store.set(['openid']);
  const sent = puts().length;
  await click('Save Allowed Scopes');
  await wait(`!${says('Load the client again.')}&&${says('It now has: openid. Discard your changes to start from there.')}`);
  assert.equal(puts().length, sent + 1);
  assert.deepEqual(store.get(), ['openid']);
  assert.equal(await evaluate(ticked), 'email,openid,profile');
  assert.equal(await evaluate(name), 'Not saved yet');
  assert(await evaluate(`${save}.disabled`));
  await evaluate(`${save}.closest('form').querySelector('button[type=button]').click()`);
  await wait(`${ticked}==='openid'&&!${meanwhile}`);
  assert.equal(await evaluate(name), 'Not saved yet');

  // No answer arrives, but the change was made. The page reads again and nothing is left to do.
  lost = true;
  await evaluate(`${box('profile')}.click()`);
  await click('Save Allowed Scopes');
  await wait(`${ticked}==='openid,profile'&&!${says('to add')}&&document.querySelector('#allowed-scopes-error').innerText===''`);
  assert.deepEqual(store.get(), ['openid', 'profile']);

  store.set(before);
  await fill('client-edit-name', saved);
  await goto(page);
  await wait(`${ticked}===${JSON.stringify(before.toSorted().join())}`);
}
