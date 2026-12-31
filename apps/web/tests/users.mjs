// The users list: linked providers, last login, search, order, paging and what a caller may not see.
import assert from 'node:assert/strict';

const profile = 'a4ce5e44-b738-48dd-8c2e-0eb930aa0c8b';
const older = 'b5df6f55-c849-49ee-9d3f-1fc041bb1d9c';
const time = '2026-01-02T10:34:56Z';
const names = {google: 'Google', github: 'GitHub', microsoft: 'Microsoft', gitlab: 'GitLab', oidc_school: 'School of Fine Arts and Design'};
const person = (id, email, display_name, providers, last_login_at, login_tracking_complete = true) => ({
  id, email, display_name,
  sign_in: {providers: providers.map(provider => ({provider, name: names[provider]})), last_login_at, login_tracking_complete},
});
const id = n => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const first = [
  person(profile, 'profile@example.test', 'Fixture profile', ['google'], time),
  person(id(1), 'a-very-long-mailbox-name.with.many.parts-and-no-end@department.of.long.names.example.com', 'Maximiliana Alexandrina von und zu Hohenbergstein-Wittelsbach', ['google', 'github', 'microsoft', 'oidc_school'], time),
  person(id(2), 'sam@example.com', null, [], null),
  person(id(3), 'since.the.start@example.com', '<b>Old</b>', ['github'], null, false),
];
const last = [person(older, 'older@example.test', 'Fixture older', [], null)];
// What the next answers are: everything, without sign-ins, or an error.
let mode = 'operator';

/** Answers `POST /v1/users/search`. */
export function findUsers(method, input) {
  assert.equal(method, 'POST');
  assert(Object.keys(input).every(key => ['search', 'order', 'after'].includes(key)));
  if (mode === 'error') return [503, ''];
  if (input.after !== undefined && input.after !== 'cursor-2') return [400, ''];
  const all = [...first, ...last];
  if (input.search) {
    const users = all.filter(user => `${user.email} ${user.display_name}`.toLowerCase().includes(input.search.toLowerCase()));
    return [200, {users, total: users.length, order: input.order, next_cursor: null}];
  }
  const users = (input.after ? last : first).map(user => mode === 'writer' ? {...user, sign_in: undefined} : user);
  return [200, {users, total: all.length, order: input.order, next_cursor: input.after ? null : 'cursor-2'}];
}

const says = text => `document.body.innerText.includes(${JSON.stringify(text)})`;
const count = text => `document.querySelector('#user-count')?.innerText.trim()===${JSON.stringify(text)}`;
const row = email => `[...document.querySelectorAll('tbody tr')].find(row=>row.innerText.includes(${JSON.stringify(email)}))`;
const order = value => `(()=>{const e=document.querySelector('#user-order');e.value='${value}';e.dispatchEvent(new Event('change',{bubbles:true}));})()`;

/** On the open list, which it leaves on its first page without a search. */
export async function checkUsers({wait, click, evaluate, fill, requests, screenshots}) {
  const sent = () => requests.filter(request => request.path === '/v1/users/search').map(request => request.input);
  await wait(count('5 users'));
  assert.deepEqual(sent().at(-1), {search: '', order: 'last_login'});
  for (const [email, texts] of [
    ['profile@example.test', ['Google', 'Jan 2, 2026 · 10:34 UTC']],
    ['a-very-long', ['Google', 'GitHub', 'Microsoft', 'School of Fine Arts and Design']],
    ['sam@example.com', ['Not set', 'None', 'Never']],
    // Text from an account stays text, and an old account proves nothing by a missing login.
    ['since.the.start', ['<b>Old</b>', 'Not recorded']],
  ]) for (const text of texts) await wait(`${row(email)}?.innerText.includes(${JSON.stringify(text)})`);
  // A provider without a picture of its own gets the common one, and every chip has its name.
  await wait(`(()=>{const chips=[...${row('a-very-long')}.querySelectorAll('li')];return chips.length===4&&chips[0].querySelector('img')&&chips[3].querySelector('svg')&&!chips[3].querySelector('img');})()`);
  assert.equal(await evaluate("document.querySelector('th[aria-sort]').innerText"), 'Last Login');
  await screenshots('users');

  // Another order starts again at the first page.
  await click('Next');
  await wait(`${says('older@example.test')}&&!${says('sam@example.com')}`);
  await evaluate(order('newest'));
  await wait(says('sam@example.com'));
  assert.deepEqual(sent().at(-1), {search: '', order: 'newest'});
  assert.equal(await evaluate("document.querySelector('th[aria-sort]')"), null);
  await evaluate(order('last_login'));

  // A search is sent once, in the body, and never becomes part of the address.
  const before = sent().length;
  await fill('user-search', ' SAM@example ');
  await click('Search');
  await wait(`${count('1 user matches')}&&!${says('profile@example.test')}`);
  assert.deepEqual(sent().slice(before).at(-1), {search: 'SAM@example', order: 'last_login'});
  assert(!await evaluate("location.href.toLowerCase().includes('sam')"));
  await screenshots('users-search');
  await fill('user-search', 'nobody');
  await click('Search');
  await wait(`${count('0 users match')}&&${says('Nobody matches.')}`);
  await click('Clear');
  await wait(count('5 users'));
  assert.equal(await evaluate("document.querySelector('#user-search').value"), '');

  // Somebody who may not see sign-ins gets the list without them.
  mode = 'writer';
  await click('Refresh');
  await wait("document.querySelector('tbody')&&!document.querySelector('#user-order')");
  assert(await evaluate(`${says('sam@example.com')}&&!${says('Last Login')}&&!${says('Sign-in Providers\\t')}&&!${says('Never')}`));
  mode = 'error';
  await click('Refresh');
  await wait("document.querySelector('[role=alert]')?.innerText.includes('users')");
  mode = 'operator';
  await click('Refresh');
  await wait(`${count('5 users')}&&${says('profile@example.test')}`);
}
