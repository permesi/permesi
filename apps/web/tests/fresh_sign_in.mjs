// An application asks for a new sign-in. The server decides and says what is missing; the checks look
// at what the page shows, what it sends, and that nothing goes on by itself.
import assert from 'node:assert/strict';

const handle = '77777777-7777-4777-8777-777777777777';
const application = 'https://notes.invalid/callback?error=login_required';
let active = false;
// What the server says about the waiting authorization, or a status.
let pending;
let declined = 200;
let declines = [];
let asked = 0;

/** Answers the two addresses of a demanded sign-in while the check below runs. */
export function demandReply(method, path, input) {
  if (!active) return null;
  switch (`${method} ${path}`) {
    case 'GET /v1/auth/authorization':
      asked++;
      return typeof pending === 'number' ? [pending, ''] : [200, pending];
    case 'POST /v1/auth/authorization/decline':
      declines.push(input);
      return declined === 200 ? [200, {url: application}] : [declined, ''];
    default: return null;
  }
}

const says = text => `document.body.innerText.includes(${JSON.stringify(text)})`;
const left = "location.protocol==='chrome-error:'";
const form = "!!document.querySelector('main input[type=email]')";

/** `session` sets the kind of session the server would answer with. */
export async function checkFreshSignIn({goto, wait, click, evaluate, requests, screenshots, session}) {
  active = true;
  const open = (extra = '') => goto(`/login?oauth_request=${handle}&oauth_expires=${Date.now() + 600000}&oauth_sign_in=1${extra}`);
  const resumed = () => requests.filter(request => request.path === '/authorize/resume').length;
  const before = resumed();
  const signedIn = async () => {
    await goto('/health');
    await evaluate("localStorage.setItem('permesi_logged_in','true')");
    session('full');
  };
  const signIn = {state: 'sign_in', application: 'Notes', demand: 'login', signed_in: true, provider_only: false, provider: null, proof: 'proof-1'};

  // Somebody is signed in, and that isn't enough: the form says why, and nothing goes on.
  await signedIn();
  for (const [answer, heading, text, picture] of [
    [signIn, 'Sign in again', 'Notes asks you to sign in again before you go on. You stay signed in on your other devices.', 'login-again'],
    [{...signIn, demand: 'max_age'}, 'Sign in again', 'Your last sign-in is too long ago for what Notes wants to do.', 'login-too-old'],
    [{...signIn, provider_only: true, provider: 'Google'}, 'Sign in again', "Google confirmed who you are. It doesn't tell us if you signed in just now, and Notes asks for that.", 'login-provider-only'],
    [{...signIn, signed_in: false}, 'Sign in', 'Notes asks you to sign in before you go on.', 'login-first'],
    [503, 'Sign in again', 'The application asks you to sign in again before you go on.', null],
    [404, 'Sign in again', 'The application asks you to sign in again before you go on.', null],
  ]) {
    pending = answer;
    await open();
    await wait(says(text));
    assert(await evaluate(form), 'The form is there although somebody is signed in');
    assert.equal(await evaluate("document.querySelector('main h1').textContent"), heading);
    assert.equal(await evaluate(says('Back to Notes')), typeof answer === 'object', 'Without an answer nobody knows the way back');
    if (picture) await screenshots(picture);
  }
  assert.equal(resumed(), before, 'Nothing went on by itself');
  // A name is text, and a long one stays inside.
  pending = {...signIn, application: '<b>x</b>' + 'n'.repeat(90)};
  await open();
  await wait(says('<b>x</b>'));
  await evaluate('document.fonts.ready');
  assert(!await evaluate('document.documentElement.scrollWidth>innerWidth'));

  // Back: the application hears of it. A failure leaves the page as it was.
  pending = signIn;
  declined = 503;
  await open();
  await wait(says('Back to Notes'));
  await click('Back to Notes');
  await wait(says("We couldn't take you back."));
  declined = 200;
  await click('Back to Notes');
  await wait(left);
  assert.deepEqual(declines, [{request_id: handle, proof: 'proof-1'}, {request_id: handle, proof: 'proof-1'}]);

  // Signing in goes on to the application, where the server looks again.
  await open();
  await wait(says('Notes asks you to sign in again'));
  await goto('/login?provider=done');
  await wait(says('Authorization resume reached'));
  assert.equal(resumed(), before + 1);

  // Nobody is signed in: the same form, and a limited session goes on to its second factor.
  session('none');
  pending = {...signIn, signed_in: false};
  await open();
  await wait(says('Notes asks you to sign in before you go on.'));
  session('mfa_challenge');
  await goto('/login?provider=done');
  await wait("location.pathname==='/console/mfa/challenge'");
  assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"), handle);

  // The session is recent enough after all.
  await signedIn();
  pending = {state: 'normal'};
  await open();
  await wait(says('Authorization resume reached'));
  assert.equal(resumed(), before + 2);

  // The account has nothing to sign in with again. Going back from the security page asks anew.
  await signedIn();
  pending = {state: 'create_passkey', application: 'Notes', provider: 'Google', proof: 'proof-1'};
  await open();
  await wait(says('Create a passkey first. Then start again from Notes and sign in with it.'));
  assert(!await evaluate(form));
  assert.equal(await evaluate('document.activeElement.id'), 'login-demand-heading');
  await screenshots('login-create-passkey');
  await evaluate("[...document.querySelectorAll('main a')].find(link=>link.textContent==='Create a passkey').click()");
  await wait("location.pathname==='/account/security'");
  await wait("sessionStorage.getItem('permesi_oauth_request')===null");
  const reads = asked;
  await evaluate('history.back()');
  for (let tries = 0; tries < 50 && asked === reads; tries++) await new Promise(resolve => setTimeout(resolve, 100));
  assert(asked > reads, 'An old page does not stay as it was');
  await wait(`location.pathname==='/login' && ${says('Create a passkey first.')}`);
  const another = async picture => {
    await click('Use another account');
    await wait(form);
    assert(await evaluate(says('Notes asks you to sign in before you go on.')));
    if (picture) await screenshots(picture);
    const before = declines.length;
    await click('Back to Notes');
    await wait(left);
    assert.deepEqual(declines.slice(before), [{request_id: handle, proof: 'proof-1'}]);
  };
  await another('login-another-account');

  pending = {state: 'company', application: 'Notes', proof: 'proof-1'};
  await open();
  await wait(says("Your company's sign-in can't confirm this yet. Ask your administrator."));
  assert(!await evaluate(says('Create a passkey')));
  await screenshots('login-company');
  await another();
  await open();
  await wait(says('Ask your administrator.'));
  await click('Back to Notes');
  await wait(left);

  // The authorization is over: that is said once, and its locator is gone.
  await signedIn();
  pending = 400;
  await open();
  await wait(says('The authorization request expired.'));
  assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"), null);

  // Another application in the same tab asks for nothing special: the old mark is gone.
  pending = signIn;
  await open();
  await wait(says('Notes asks you to sign in again'));
  await goto(`/login?oauth_request=${handle.replaceAll('7', '8')}&oauth_expires=${Date.now() + 600000}`);
  await wait(says('Authorization resume reached'));
  assert.equal(resumed(), before + 3);
  active = false;
}
