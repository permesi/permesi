// Traffic & Limits: the numbers of one replica, and changing how many requests it accepts.
import assert from 'node:assert/strict';

const fresh = () => ({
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
    changes.push(input);
    if (next === 'refused') return [422, ''];
    for (const kind of ['public', 'protocol']) {
      limits[kind] = {...limits[kind], requested: input[kind], effective: input[kind] ?? limits[kind].default};
    }
    limits = {...limits, changed_at: '2026-01-01T00:00:00Z'};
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
    ['#traffic-sign-ins', 'Passwords entered\n30'], ['#traffic-speed', '2 of 10 (10 open)'],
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
  await wait(says('#request-limits', 'Every replica uses the new limits'));
  await wait(says('#request-limits', 'Last changed'));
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
  await wait(says('#request-limits', 'Every replica uses the new limits'));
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

  reading = 503;
  await click('Refresh system status');
  await wait(says('#request-limits', 'could not be read'));
  reading = 200;
  await click('Refresh system status');
  await wait(`!${says('#request-limits', 'could not be read')}`);
  await click('Admin Overview');
  await wait("location.pathname==='/console/admin' && document.querySelector('#genesis')");
}
