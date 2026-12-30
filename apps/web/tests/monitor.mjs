// The live monitor on the admin overview: what it says about Genesis, when it asks again and
// when it stops. The page's own timer is caught and fired by the test, so nothing waits for it.
import assert from 'node:assert/strict';

const live = {status: 'ok', version: '0.0.1', commit: 'abcdef1'};
const down = {...live, status: 'unavailable'};
const keyset = {version: 'v4', purpose: 'public', active_kid: 'key-one', keys: [{kid: 'key-one', paserk: 'k4.public.fixture'}]};
let active = false;
let health = [200, live];
const keys = [200, keyset];
let accepted = ['key-one'];
let infra = null;
let running = 0;
let holdHealth = null;
let overlapped = false;
let sentCookie = false;

/** Answers the requests of the monitor while the check below runs. */
export async function monitorReply(path, asksForData, cookie) {
  if (!active || !asksForData || !['/health', '/paserk.json'].includes(path)) return null;
  sentCookie ||= cookie !== undefined;
  if (path === '/paserk.json') return keys;
  running += 1;
  overlapped ||= running > 1;
  await new Promise(resolve => setTimeout(resolve, 60));
  await holdHealth;
  running -= 1;
  return health;
}

/** Status and additions for `/v1/auth/admin/infra`, or null outside of the check. */
export const monitorInfra = () => active ? {status: infra ?? 200, extra: {admission_key_ids: accepted}} : null;

const card = "document.querySelector('#genesis')";
const state = name => `${card}?.dataset.state===${JSON.stringify(name)}`;
const says = (scope, text) => `document.querySelector(${JSON.stringify(scope)})?.innerText.includes(${JSON.stringify(text)})`;

/** Remembers the timer of the next check and the wait it was given. */
const catchTimer = () => `(()=>{
  const set=window.setTimeout.bind(window),clear=window.clearTimeout.bind(window);
  window.nextCheck=null;
  window.setTimeout=(run,wait,...rest)=>{
    if(wait>=590000 && wait<=600000){
      const id=set(run,wait,...rest);
      window.expireGrant=()=>{clear(id);run(...rest);};
      return id;
    }
    if(![30000,60000,120000,300000].some(base=>wait>=base && wait<=base+5000))return set(run,wait,...rest);
    const id=set(()=>{},3600000);
    window.nextCheck={id,run,wait};
    return id;
  };
  window.clearTimeout=id=>{if(window.nextCheck?.id===id)window.nextCheck=null;clear(id);};
})()`;

const notice = "Confirm that it's you to see and change settings.";
const settingsReads = requests => requests.filter(({path}) =>
  /^\/v1\/auth\/admin\/(email-registration|human-check|user-images)$/.test(path)).length;
const statusReads = requests => requests.filter(({path}) => path === '/v1/auth/admin/infra').length;

export async function checkMonitor(context) {
  const {wait, evaluate, requests, reads, open, goto, click, reelevate} = context;
  active = true;
  const count = path => reads.filter(read => read === path).length;
  const armed = async least => {
    await wait(`window.nextCheck?.wait>=${least}`);
    const planned = await evaluate('window.nextCheck.wait');
    assert(planned <= least + 5000, `The next check waits ${planned} ms instead of about ${least}`);
  };
  const fire = () => evaluate('(()=>{const {id,run}=window.nextCheck;clearTimeout(id);run();})()');
  const tokens = () => requests.filter(request => request.path === '/token').length;
  const tokensBefore = tokens();
  await evaluate(catchTimer());

  // A same-origin cookie would be sent if a probe used fetch's default credentials.
  await evaluate("document.cookie='monitor_fixture=present; path=/'");
  assert(await evaluate("document.cookie.includes('monitor_fixture=present')"));
  await open();
  const checks = {...context, count, armed, fire};
  await checkLiveCards(checks);
  await checkExpiryAndRefusals(checks);
  assert(!overlapped, 'Two checks never run at once');
  assert(!sentCookie, 'No cookie goes to Genesis');
  active = false;
  await evaluate("document.cookie='monitor_fixture=; Max-Age=0; path=/'");

  // A full navigation drops the remembered expiry. The overview still reads status.
  await wait("document.querySelector('#email-registration')");
  const beforeReload = settingsReads(requests);
  await goto('/console/admin');
  await wait(says('#admin-settings-notice', notice));
  await wait(says('#admin-database', '1.00 KiB'));
  assert(!await evaluate("document.querySelector('#human-check, #email-registration, #user-images')"));
  await click('Network Limits');
  await wait("location.pathname==='/console/admin/network-limits' && document.body.innerText.includes('Elevation Required')");
  assert.equal(settingsReads(requests), beforeReload, 'A reload reads no settings without elevation');
  assert.equal(tokens(), tokensBefore, 'The monitor never asks for a token');
  await reelevate();
}

async function checkLiveCards({wait, evaluate, screenshots, count, armed, fire}) {
  await wait(state('live'));
  await wait(`${card}.dataset.keyAlignment==='accepted'`);
  await armed(30000);
  await wait(says('body', 'Checked every 30 seconds'));
  assert(await evaluate(says('#admin-platform', 'Unavailable')), 'An unreadable count must not be zero');
  assert(await evaluate(says('#genesis', '0.0.1')), 'The card names the version');
  await wait("document.querySelector('#email-registration') && document.querySelector('#human-check') && document.querySelector('#user-images')");
  await screenshots('monitor-live');

  // A settings refetch must not detach the dashboard while the answers are pending.
  await evaluate(`window.keptCards=['genesis','admin-platform','admin-database','admin-openbao','human-check','user-images','email-registration'].map(id=>document.getElementById(id));
    window.refreshButton=document.querySelector('[aria-label="Refresh system status"]');
    refreshButton.focus();refreshButton.click()`);
  await armed(30000);
  assert(await evaluate('keptCards.every(c=>c && c.isConnected) && document.activeElement===refreshButton'), 'Refresh keeps the cards and keyboard focus');

  // The next check changes values in place: the same elements, and opened details stay open.
  const tops = "JSON.stringify(['admin-database','admin-openbao'].map(id=>document.getElementById(id).getBoundingClientRect().top+scrollY))";
  const topsBefore = await evaluate(tops);
  await evaluate(`${card}.querySelector('details').open=true;void 0`);
  assert.equal(await evaluate(tops), topsBefore, 'Opened key details do not move the other cards');
  await evaluate(`window.keptCard=${card};window.keptDetails=${card}.querySelector('details');void 0`);
  await screenshots('monitor-keys');
  let [healthReads, keyReads] = [count('/health'), count('/paserk.json')];
  health = [200, {...live, version: '0.0.2'}];
  await fire();
  await wait(says('#genesis', '0.0.2'));
  await armed(30000);
  assert(await evaluate(`window.keptCard===${card}&&window.keptDetails.isConnected&&window.keptDetails.open`), 'A check replaces nothing on the page');
  assert.equal(count('/health'), healthReads + 1);
  assert.equal(count('/paserk.json'), keyReads + 1, 'Another version may bring other keys');
  await fire();
  await armed(30000);
  assert.equal(count('/health'), healthReads + 2);
  assert.equal(count('/paserk.json'), keyReads + 1, 'An unchanged Genesis is not asked for its keys again');

  // A key Permesi does not accept is the one mistake nobody else reports.
  accepted = ['another-key'];
  await fire();
  await wait(`${card}.dataset.keyAlignment==='mismatch'`);
  await wait(says('#genesis', 'Key not accepted'));
  await screenshots('monitor-mismatch');
  await armed(30000);
  keyReads = count('/paserk.json');
  accepted = null;
  await fire();
  await wait(says('#genesis', 'accepts no signing keys'));
  await armed(30000);
  assert.equal(count('/paserk.json'), keyReads + 1, 'A mismatch forces a key check');
  await screenshots('monitor-no-keys');
  accepted = ['key-one'];
  health = [200, {status: 'ok', commit: live.commit}];
  await fire();
  await wait(says('#genesis', 'Update needed'));
  await armed(30000);
  await screenshots('monitor-upgrade');

  // Failures wait longer, a server can ask for more but never for a wait the browser cannot keep.
  for (const [reply, name, least] of [
    [[503, down], 'unavailable', 60000],
    [[200, 'not an answer of Genesis'], 'unrecognized', 120000],
    [[503, down, {'Retry-After': '99999999'}], 'unavailable', 300000],
  ]) {
    health = reply;
    await wait('window.nextCheck!==null');
    await fire();
    await wait(state(name));
    await armed(least);
  }
  await screenshots('monitor-unavailable');
  health = [200, live];
  await fire();
  await wait(state('live'));
  await armed(30000);

  // Old values of Permesi stay, but never look healthy.
  infra = 503;
  await fire();
  await wait(says('#admin-database', 'Stale'));
  assert(await evaluate(says('#admin-database', '1.00 KiB')), 'The last values stay on the page');
  await screenshots('monitor-stale');
  infra = null;
  await fire();
  await wait(`!${says('#admin-database', 'Stale')}`);
  await armed(30000);
}

async function checkExpiryAndRefusals({wait, click, evaluate, requests, reads, screenshots, reelevate, count, armed, fire}) {
  // Fire the expiry callback for the original ten-minute elevation. The next scheduled
  // check must survive intact. Only settings should disappear.
  const settingsBefore = settingsReads(requests);
  const statusBefore = statusReads(requests);
  await wait("typeof window.expireGrant==='function'");
  await evaluate(`window.keptTimer=window.nextCheck;
    refreshButton.focus();window.realNow=Date.now;Date.now=()=>window.realNow()+610000;
    window.expireGrant()`);
  await wait(says('#admin-settings-notice', notice));
  assert(await evaluate(`keptTimer===window.nextCheck && document.activeElement===refreshButton &&
    keptCards.slice(0,4).every(c=>c.isConnected) && keptCards.slice(4).every(c=>!c.isConnected)`));
  assert.equal(statusReads(requests), statusBefore);
  health = [200, {...live, version: '0.0.3'}];
  await fire();
  await wait(says('#genesis', '0.0.3'));
  await armed(30000);
  assert.equal(statusReads(requests), statusBefore + 1);
  assert(await evaluate("document.querySelectorAll('#admin-settings-notice').length===1 && document.querySelector('#admin-settings-notice a')?.getAttribute('href')==='/console/admin/claim'"));
  await screenshots('monitor-status-only');
  await click('Refresh system status');
  await armed(30000);
  assert.equal(settingsReads(requests), settingsBefore);
  assert.equal(statusReads(requests), statusBefore + 2);

  // A hidden page asks nothing. Pause does the same until Resume.
  const hide = hidden => evaluate(`Object.defineProperty(document,'hidden',{configurable:true,get:()=>${hidden}});document.dispatchEvent(new Event('visibilitychange',{bubbles:true}))`);
  await hide(true);
  await wait('window.nextCheck===null');
  const healthReads = count('/health');
  await hide(false);
  assert.equal(count('/health'), healthReads, 'A short look elsewhere starts no check');
  await evaluate('delete document.hidden');
  await click('Pause');
  await wait('window.nextCheck===null');
  await evaluate('Date.now=()=>window.realNow()+700000');
  await wait(says('#admin-database', 'Stale'));
  await wait(says('#genesis', 'Stale'));
  assert.equal(count('/health'), healthReads, 'Pausing keeps even overdue checks stopped');
  await screenshots('monitor-overdue');
  await click('Resume');
  await armed(30000);
  assert.equal(count('/health'), healthReads + 1, 'Resume runs an overdue check by itself');

  // A pause in the middle of a check must not lose that Genesis changed.
  let release;
  holdHealth = new Promise(resolve => { release = resolve; });
  health = [200, {...live, version: '0.0.4'}];
  const keyReads = count('/paserk.json');
  await fire();
  await click('Pause');
  holdHealth = null;
  release();
  await wait(says('#genesis', '0.0.4'));
  await wait('window.nextCheck===null');
  for (let i = 0; i < 100 && count('/paserk.json') === keyReads; i++) await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(count('/paserk.json'), keyReads + 1, 'The keys of a changed Genesis are read');
  await click('Resume');
  await armed(30000);
  await wait(`!${says('#admin-database', 'Stale')}`);

  // Let any in-flight response finish, then simulate a long absence and a tab return.
  // A 401 may reconcile the session once. No monitor request may follow either refusal.
  for (const rejection of [403, 401]) {
    infra = rejection;
    await fire();
    await wait("document.body.innerText.includes('Elevation Required')");
    await wait('window.nextCheck===null');
    assert(!await evaluate(`Boolean(${card})`), 'Nothing of the overview stays on the page');
    await new Promise(resolve => setTimeout(resolve, 250));
    const before = [reads.length, requests.length];
    await evaluate('Date.now=()=>window.realNow()+1200000');
    await new Promise(resolve => setTimeout(resolve, 250));
    assert.deepEqual([reads.length, requests.length], before, 'A refused monitor stays stopped');
    // The account watcher separately checks /session on tab return.
    await hide(true);
    await hide(false);
    await evaluate('delete document.hidden;Date.now=window.realNow');
    await new Promise(resolve => setTimeout(resolve, 250));
    assert.equal(reads.length, before[0]);
    assert(requests.slice(before[1]).every(r => r.path === '/v1/auth/session'));
    assert(await evaluate('window.nextCheck===null'));
    infra = null;
    const started = count('/health');
    await reelevate();
    await armed(30000);
    assert.equal(count('/health'), started + 1, 'Leaving the page starts no checks');
  }
}
