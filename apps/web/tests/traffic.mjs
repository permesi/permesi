// Traffic & Limits: the numbers of one replica, and changing how many requests it accepts.
import assert from 'node:assert/strict';

const fresh = () => ({
  revision: 0,
  public: {default: 128, requested: null, effective: 128, min: 64, max: 1024},
  protocol: {default: 128, requested: null, effective: 128, min: 64, max: 1024},
  changed_at: null,
});
let limits = fresh();
let reading = 200;
// What the next change answers. `lost` saves it and answers like a proxy that gave up.
let next = 'saved';
const changes = [];

/** Answers `/v1/auth/admin/request-limits`. */
export function requestLimitsReply(path, method, input) {
  if (path !== '/v1/auth/admin/request-limits') return null;
  if (method === 'PUT') {
    const {revision, ...wanted} = input;
    if (revision !== limits.revision) return [409, ''];
    changes.push(wanted);
    if (next === 'refused') return [422, ''];
    for (const kind of ['public', 'protocol']) {
      limits[kind] = {...limits[kind], requested: input[kind], effective: input[kind] ?? limits[kind].default};
    }
    limits = {...limits, revision: limits.revision + 1, changed_at: '2026-01-01T00:00:00Z'};
    if (next === 'lost') return [502, ''];
  }
  return reading === 200 ? [200, limits] : [reading, ''];
}

const says = (scope, text) => `document.querySelector(${JSON.stringify(scope)})?.innerText.includes(${JSON.stringify(text)})`;
const field = id => `document.querySelector('#${id}')`;
const type = (id, text) => `(()=>{const e=${field(id)};e.value=${JSON.stringify(text)};e.dispatchEvent(new Event('input',{bubbles:true}));})()`;
const savable = "(()=>{const e=[...document.querySelectorAll('#request-limits button')].find(b=>b.type==='submit');return e&&!e.disabled;})()";

/** `record` changes what Permesi says about its traffic, see `monitor.mjs`. */
export async function checkTraffic({wait, evaluate, click, screenshots, record}) {
  await click('Traffic & Limits');
  await wait("location.pathname==='/console/admin/traffic' && document.querySelector('#admin-traffic')?.dataset.state==='limiting'");
  for (const [scope, text] of [
    ['#traffic-requests', '300 (0.3 a second)'], ['#traffic-requests', 'Turned away by a limit\n3'],
    ['#traffic-sign-ins', 'Begun with a password\n30'], ['#traffic-speed', '2 of 10 (10 open)'],
    ['#traffic-tasks', 'All on time'], ['#admin-traffic', 'A limit turned 3 requests away in 15 min'],
    ['#admin-traffic', 'the numbers of one replica'],
  ]) await wait(says(scope, text));
  await wait(`${field('limit-public')}?.value==='128'`);
  assert(!await evaluate(savable), 'Nothing to save yet');
  await screenshots('monitor-traffic');

  // An overdue task is named without opening the list.
  record({overdue: true});
  await click('Refresh system status');
  await wait(says('#traffic-tasks', 'New bans may not work on this replica yet.'));
  record({overdue: false});

  for (const wrong of ['63', '1025', '', 'many']) {
    await evaluate(type('limit-public', wrong));
    await wait(`${field('limit-public')}.getAttribute('aria-invalid')==='true'`);
    assert(!await evaluate(savable), `${wrong} can't be saved`);
  }
  // New numbers from the server leave a draft alone.
  await evaluate(type('limit-public', '300'));
  await wait(says('#request-limits', 'Requests of people: 128 → 300 per second'));
  await click('Refresh system status');
  await new Promise(resolve => setTimeout(resolve, 300));
  assert.equal(await evaluate(`${field('limit-public')}.value`), '300');
  await click('Save limits');
  await wait(says('#request-limits', 'the others follow within seconds'));
  await wait(says('#request-limits', 'Last changed'));
  await wait("document.activeElement.id==='request-limits-heading'");
  assert.deepEqual(changes, [{public: 300, protocol: null}], 'A higher limit needs no question');

  // Lower: only after a yes, and Cancel sends nothing.
  await evaluate(type('limit-protocol', '64'));
  await click('Save limits');
  await wait("document.querySelector('#lower-request-limits').open");
  await wait(says('#lower-request-limits', 'Requests of applications: 128 → 64 per second'));
  await screenshots('monitor-traffic-lower');
  await click('Cancel');
  await wait("!document.querySelector('#lower-request-limits').open");
  assert.equal(changes.length, 1);
  await click('Save limits');
  await click('Lower');
  await wait(says('#request-limits', 'Lowered'));
  assert.deepEqual(changes[1], {public: 300, protocol: 64});

  // Back to the server's own setting: that is a null, also when somebody types its number.
  await click('Use the server setting (128)');
  await click('Lower');
  await wait(`${field('limit-public')}.value==='128' && !document.querySelector('#lower-request-limits').open`);
  assert.deepEqual(changes[2], {public: null, protocol: 64});
  await evaluate(type('limit-protocol', '128'));
  await click('Save limits');
  await wait(says('#request-limits', 'the others follow within seconds'));
  assert.deepEqual(changes[3], {public: null, protocol: null});

  // Refused, and lost on the way: the page never claims a state it did not read.
  next = 'refused';
  await evaluate(type('limit-public', '200'));
  await click('Save limits');
  await wait(says('#request-limits', 'Not accepted'));
  next = 'lost';
  await click('Save limits');
  await wait(says('#request-limits', 'could not be confirmed'));
  await wait(`!${field('limit-public')}.disabled && ${says('#request-limits', 'Changed')}`);
  assert.equal(await evaluate(`${field('limit-public')}.value`), '200');
  next = 'saved';
  await evaluate(type('limit-public', '128'));
  await click('Save limits');
  await click('Lower');
  await wait(`!${says('#request-limits', 'Changed')}`);

  // Somebody else raises a limit after this page read it. What would raise the old number lowers
  // the new one, so nothing changes before the operator saw it. The other field follows by itself.
  const sent = changes.length;
  limits = {...limits, revision: limits.revision + 1,
    public: {...limits.public, requested: 900, effective: 900}, protocol: {...limits.protocol, requested: 700, effective: 700}};
  await evaluate(type('limit-public', '300'));
  await click('Save limits');
  await wait(says('#request-limits', 'somebody else changed the limits meanwhile'));
  await wait(says('#request-limits', 'Requests of people: 900 → 300 per second'));
  assert.equal(await evaluate(`${field('limit-protocol')}.value`), '700');
  assert.equal(changes.length, sent);
  await click('Save limits');
  await wait("document.querySelector('#lower-request-limits').open");
  await click('Lower');
  await wait(says('#request-limits', 'the others follow within seconds'));
  assert.deepEqual(changes[sent], {public: 300, protocol: 700});

  // Lowered, but the answer got lost and the limits can't be read: the form stays locked, and the
  // question that was answered must not come back over Refresh.
  next = 'lost';
  await evaluate(type('limit-public', '250'));
  await click('Save limits');
  await wait("document.querySelector('#lower-request-limits').open");
  reading = 503;
  await click('Lower');
  await wait(says('#request-limits', 'could not be confirmed'));
  await wait(says('#request-limits', 'could not be read'));
  await evaluate('new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))');
  assert(!await evaluate("document.querySelector('#lower-request-limits').open"), 'The answered question came back');
  next = 'saved';
  reading = 200;
  await click('Refresh system status');
  await wait(`!${field('limit-public')}.disabled && !${says('#request-limits', 'could not be read')}`);

  reading = 503;
  await click('Refresh system status');
  await wait(says('#request-limits', 'could not be read'));
  assert(await evaluate(`${field('limit-public')}.disabled`), 'Unknown limits can not be changed');
  reading = 200;
  await click('Refresh system status');
  await wait(`!${says('#request-limits', 'could not be read')}`);
  await click('Admin Overview');
  await wait("location.pathname==='/console/admin' && document.querySelector('#genesis')");
}
