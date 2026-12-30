// Keep the saved switch separate from server policy, just as the operator and public endpoints do.
import assert from 'node:assert/strict';

const endpoint = '/v1/auth/admin/email-registration';
const signup = {mode: 'public', allowed_domains: []};
const status = {enabled: true, provider_accepts_new_people: false, signup};
let refused = false;
let providers;
let omitSetting = false;

export function emailRegistrationSetting() {
  return omitSetting ? undefined : status.enabled && signup.mode !== 'closed';
}

export function registrationReply(method, path, input) {
  if (path === '/v1/auth/providers' && providers) return [200, {providers}];
  if (path !== endpoint) return null;
  if (refused) return [403];
  if (method === 'PUT') {
    if (!input.enabled && status.enabled && !status.provider_accepts_new_people) {
      return [409, {error: {code: 'no_provider_for_new_people', message: 'No provider.'}}];
    }
    status.enabled = input.enabled;
  }
  return [200, status];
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
  providers = [];
  await page('closed', `${only}?.innerText.includes('Registration is closed')`);
  assert(!await evaluate("document.querySelector('main form, #signup-provider-only button')"));
  providers = undefined;
  settingsStatus(503);
  await page('unreadable', form);
  settingsStatus(true);
  omitSetting = true;
  await page('missing', form);
  omitSetting = false;
  status.enabled = true;
}
