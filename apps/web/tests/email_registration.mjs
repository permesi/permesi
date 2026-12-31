// Keep the saved switch separate from server policy, just as the operator and public endpoints do.
import assert from 'node:assert/strict';

const endpoint = '/v1/auth/admin/email-registration';
const signup = {mode: 'public', allowed_domains: []};
const status = {enabled: true, provider_accepts_new_people: false, signup};
let refused = false;
let providers;
let omitSetting = false;
let providersDown = false;
// Answers that the test holds back: a read keeps the state it had when it arrived.
let holdRead = null;
let holdWrite = null;
let loseWrite = false;

export function emailRegistrationSetting() {
  return omitSetting ? undefined : status.enabled && signup.mode !== 'closed';
}

export async function registrationReply(method, path, input) {
  if (path === '/v1/auth/providers' && providersDown) return [503, ''];
  if (path === '/v1/auth/providers' && providers) return [200, {providers}];
  if (path !== endpoint) return null;
  if (refused) return [403];
  if (method === 'PUT') {
    if (!input.enabled && status.enabled && !status.provider_accepts_new_people) {
      return [409, {error: {code: 'no_provider_for_new_people', message: 'No provider.'}}];
    }
    await holdWrite;
    status.enabled = input.enabled;
    return loseWrite ? [502, '<html>secret upstream page</html>'] : [200, status];
  }
  const seen = structuredClone(status);
  await holdRead;
  return [200, seen];
}

export async function checkRegistrationCard({wait, click, evaluate, requests, screenshots, reelevate}) {
  const card = "document.querySelector('#email-registration')";
  const says = text => `${card}?.innerText.includes(${JSON.stringify(text)})`;
  const heading = "Turn off registration with email";
  const enable = 'Turn on registration with email';
  const disable = `[...${card}.querySelectorAll('button')].find(b=>b.textContent.trim()===${JSON.stringify(heading)})`;
  const open = "document.querySelector('#email-registration-off-dialog')?.open";
  const writes = () => requests.filter(r => r.path === endpoint && r.method === 'PUT').map(r => r.input);
  const refresh = () => click('Refresh system status');

  await wait(`${says('On')} && ${disable}?.disabled`);
  await wait(says('no provider lets new people in'));
  await screenshots('registration-no-provider');
  status.provider_accepts_new_people = true;
  await refresh();
  await wait(`${disable}?.disabled===false`);
  await screenshots('registration-on');
  await click(heading);
  await wait(open);
  await screenshots('registration-confirm');
  await click('Cancel');
  await wait('!' + open);
  assert.deepEqual(writes(), []);
  await click(heading);
  await wait(open);
  await click('Turn off registration');
  await wait(says(enable));
  assert(await evaluate(says('Off')));
  assert.deepEqual(writes(), [{enabled: false}]);
  await screenshots('registration-off');

  status.provider_accepts_new_people = false;
  await refresh();
  await wait(says('nobody new can join'));
  assert(await evaluate(says(enable)), 'Removing the provider does not reopen email registration');
  await screenshots('registration-nobody');
  await click(enable);
  await wait(`${disable}?.disabled`);
  assert.deepEqual(writes(), [{enabled: false}, {enabled: true}]);

  // A read that began before a change must not bring the old state back.
  status.provider_accepts_new_people = true;
  await refresh();
  await wait(`${disable}?.disabled===false`);
  const reads = () => requests.filter(r => r.path === endpoint && r.method === 'GET').length;
  let releaseRead, releaseWrite;
  holdWrite = new Promise(resolve => { releaseWrite = resolve; });
  await click(heading);
  await wait(open);
  await click('Turn off registration');
  await wait(`document.body.innerText.includes('Turning off')`);
  holdRead = new Promise(resolve => { releaseRead = resolve; });
  const before = reads();
  await evaluate(`document.querySelector('[aria-label="Refresh system status"]').click()`);
  for (let i = 0; i < 100 && reads() === before; i++) await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(reads(), before + 1, 'The read begins before the change ends');
  releaseWrite();
  await wait('!' + open);
  await wait(says(enable));
  releaseRead();
  holdRead = null;
  holdWrite = null;
  await evaluate('new Promise(resolve=>setTimeout(resolve,300))');
  assert(await evaluate(says(enable)), 'An older read does not undo the change on the page');
  await wait(`document.activeElement?.textContent.trim()===${JSON.stringify(enable)}`);

  // The answer to a change got lost: what the server wrote stays out, and the state is read again.
  loseWrite = true;
  await click(enable);
  await wait(says('could not be confirmed'));
  loseWrite = false;
  await wait(`${disable}?.disabled===false`);
  await wait(says('was read afterwards'));
  assert(!await evaluate(says('upstream')));

  // The last provider closed while the dialog was open.
  await click(heading);
  await wait(open);
  status.provider_accepts_new_people = false;
  await click('Turn off registration');
  await wait(says('no sign-in provider lets new people in any more'));
  assert(!await evaluate(says('No provider.')));
  await wait(`${disable}?.disabled`);

  signup.mode = 'closed';
  await refresh();
  await wait(says('Closed by the server'));
  await screenshots('registration-closed');
  signup.mode = 'public';
  refused = true;
  await refresh();
  await wait("document.querySelector('#admin-settings-notice') && document.querySelector('#genesis')");
  assert(!await evaluate(`Boolean(${card})`));
  refused = false;
  await reelevate();
}

export async function checkSignupSettings({goto, wait, evaluate, screenshots, settingsStatus}) {
  const page = async (name, condition) => {
    const query = '?registration=' + name;
    await goto('/signup' + query);
    await wait(`location.search===${JSON.stringify(query)} && (${condition})`);
    await screenshots('signup-' + name);
  };
  const form = "document.querySelector('form #confirm_password')";
  const only = "document.querySelector('#signup-provider-only')";
  settingsStatus(true);
  await page('on', form);
  status.enabled = false;
  providers = [{provider: 'google', name: 'Google', icon: '', accepts_new_people: true},
    {provider: 'github', name: 'GitHub', icon: '', accepts_new_people: false}];
  await page('providers', `${only}?.querySelector('button')?.innerText.includes('Continue with Google')`);
  assert(await evaluate(`${only}.innerText.includes('also creates your account')`));
  assert(!await evaluate("document.querySelector('main form')"));
  // GitHub lets in nobody without an account, so it would only lead somebody new to a refusal.
  assert(!await evaluate(`${only}.innerText.includes('GitHub')`));
  providers = [{...providers[1], accepts_new_people: true}];
  await page('github', `${only}?.innerText.includes('Continue with GitHub')`);
  providers = [{...providers[0], accepts_new_people: false}];
  await page('nobody-new', `${only}?.innerText.includes('Registration is closed')`);
  providers = ['Google', 'Linden Tools', 'W'.repeat(40), 'Vesper', 'Kestrel', 'Harbor', 'Quarry', 'Orchard', 'Juniper'].map((name, index) => ({provider: index ? `oidc_n${index}` : 'google', name, icon: '', accepts_new_people: true}));
  await page('many', `${only}?.innerText.includes('Show all 9 providers')`);
  assert(!await evaluate(`${only}.innerText.includes('Quarry')`), 'The first six come first');
  await evaluate(`[...${only}.querySelectorAll('button')].find(b=>b.textContent.trim()==='Show all 9 providers').click()`);
  await wait(`${only}.innerText.includes('Continue with Juniper')`);
  providers = [];
  await page('closed', `${only}?.innerText.includes('Registration is closed')`);
  assert(!await evaluate("document.querySelector('main form, #signup-provider-only button')"));
  assert(!await evaluate(`${only}.innerText.includes('creates your account')`));
  // An outage is not the same as a closed registration.
  providersDown = true;
  await page('outage', `${only}?.innerText.includes('could not be loaded')`);
  assert(!await evaluate(`${only}.innerText.includes('Registration is closed')`));
  providersDown = false;
  providers = [{provider: 'google', name: 'Google', icon: '', accepts_new_people: true}];
  const button = text => `[...document.querySelectorAll('main button')].find(b=>b.textContent.trim()===${JSON.stringify(text)})`;
  const again = button('Try again'), load = button('Load providers again');
  await evaluate(`${load}.click()`);
  await wait(`${only}?.innerText.includes('Continue with Google')`);
  settingsStatus(503);
  // Both answers are missing: each can be asked for again.
  providersDown = true;
  await page('both-down', `${again} && ${load}`);
  providersDown = false;
  await evaluate(`${load}.click()`);
  await wait("document.querySelector('#signup-unreadable')?.innerText.includes('Continue with Google')");
  await evaluate(`${again}.click()`);
  await wait(`${again}?.disabled===false`);
  await page('unreadable', "document.querySelector('#signup-unreadable')?.innerText.includes('Continue with Google')");
  assert(!await evaluate(`Boolean(${form})`), 'No form that may lead nowhere');
  settingsStatus(true);
  await evaluate(`${again}.click()`);
  await wait(only);
  settingsStatus(null);
  await page('older-server', form);
  providers = undefined;
  settingsStatus(true);
  omitSetting = true;
  await page('missing', form);
  omitSetting = false;
  status.enabled = true;
}
