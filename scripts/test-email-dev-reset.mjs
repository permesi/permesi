// Reset-only oracle for the disposable development stack. Credentials, protocol
// bodies, and observed protected state stay in memory; only counts are reported.
import { execFileSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { lstatSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { deepStrictEqual } from "node:assert";

const resetApi = "/v1/auth/opaque/password-reset/";
const loginApi = "/v1/auth/opaque/login/";
const sessionApi = "/v1/auth/session";
const demand = (condition, label) => { if (!condition) throw new Error(label); };

export function assertOwnedResetFixture(root) {
  const owner = process.env.EMAIL_FIXTURE_OWNER ?? "";
  demand(root && isAbsolute(root) && /^\d+$/.test(owner), "Missing owned reset fixture.");
  const stat = lstatSync(root);
  demand(stat.isDirectory() && stat.uid === process.getuid() && (stat.mode & 0o077) === 0 &&
    process.cwd() === realpathSync(join(root, "src")) &&
    readFileSync(join(root, "reset-owner"), "utf8").trim() === owner &&
    realpathSync(`/proc/${owner}/cwd`) === process.cwd(), "Reset fixture ownership was not established.");
}

// Keep only the protocol events for the real recovery and sign-in POSTs. Each
// request belongs to its own browser context via the attached page session.
export function resetNetwork({ api, admission }) {
  const requests = new Map();
  const admissions = new Map();
  return {
    posts: page => [...requests.values()].filter(event => event.sessionId === page.sessionId),
    admissionCount: page => admissions.get(page.sessionId) ?? 0,
    observe({ method, params, sessionId }) {
      if (method === "Network.requestWillBeSent") {
        const { origin, pathname, search, hash } = new URL(params.request.url);
        if (origin === admission && pathname === "/token" && params.request.method === "GET") {
          admissions.set(sessionId, (admissions.get(sessionId) ?? 0) + 1);
        }
        if (origin !== api || params.request.method !== "POST" ||
            ![resetApi, loginApi].some(base => pathname.startsWith(base))) return;
        requests.set(`${sessionId}:${params.requestId}`, {
          sessionId, path: pathname, suffix: search || hash, id: params.requestId,
          postData: params.request.postData,
        });
        return;
      }
      if (!params?.requestId) return;
      const event = requests.get(`${sessionId}:${params.requestId}`);
      if (!event) return;
      if (method === "Network.responseReceived") {
        event.status = params.response.status;
        event.headers = params.response.headers;
      }
      // The unfiltered headers are needed to detect even a cookie the browser refused to store.
      if (method === "Network.responseReceivedExtraInfo" && event.path === `${resetApi}start` &&
          params.statusCode === 400) {
        const names = Object.keys(params.headers);
        const contentTypes = names.filter(name => name.toLowerCase() === "content-type");
        event.denialHeaders = {
          json: contentTypes.length === 1 && params.headers[contentTypes[0]] === "application/json",
          cookie: names.some(name => name.toLowerCase() === "set-cookie"),
        };
      }
      // Chromium may cancel the unread stream after delivering a bodyless 204.
      // Require the response first; blocked, CORS, and other failures stay unsettled.
      if (method === "Network.loadingFinished" ||
          (method === "Network.loadingFailed" && event.status === 204 &&
            params.canceled === true && params.errorText === "net::ERR_ABORTED" &&
            !params.blockedReason && !params.corsErrorStatus)) event.done = true;
    },
  };
}

function sql(email, statement) {
  demand(/^fixture-[0-9a-f]{32}@permesi\.test$/.test(email), "Invalid reset fixture identity.");
  return execFileSync("podman", ["exec", "-i", "postgres-permesi", "psql", "-X", "-U", "postgres",
    "-d", "permesi", "-qAt", "-v", "ON_ERROR_STOP=1", "-v", `email=${email}`], {
    input: statement, timeout: 5000, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"],
  }).trim();
}

// Seed an enrolled synthetic factor, not any browser session or authentication
// proof. The real login must create the normal restricted challenge session.
function enrollFixtureMfa(email) {
  sql(email, `
    BEGIN;
    INSERT INTO user_mfa_state(user_id,state,recovery_batch_id)
    SELECT id,'enabled',uuidv4() FROM users WHERE email=:'email' AND status='active';
    WITH dek AS (
      INSERT INTO totp_deks(dek_id,status,wrapped_dek) VALUES(uuidv4(),'decrypt_only','fixture') RETURNING dek_id
    ) INSERT INTO totp_credentials(user_id,dek_id,seed_ciphertext,confirmed_at)
    SELECT id,dek_id,'fixture',now() FROM users CROSS JOIN dek WHERE email=:'email' AND status='active';
    COMMIT;
  `);
}

function snapshot(email) {
  return JSON.parse(sql(email, `
    SELECT json_build_object(
      'revision',u.authorization_revision,
      'credential',encode(sha256(u.opaque_registration_record),'hex'),
      'mfa',(SELECT to_jsonb(m) FROM user_mfa_state m WHERE m.user_id=u.id),
      'factors',(SELECT jsonb_agg(to_jsonb(t) ORDER BY t.credential_id) FROM totp_credentials t WHERE t.user_id=u.id),
      'tokens',(SELECT jsonb_agg(to_jsonb(t) ORDER BY t.id) FROM password_reset_tokens t WHERE t.user_id=u.id),
      'full',(SELECT count(*) FROM user_sessions s WHERE s.user_id=u.id),
      'bootstrap',(SELECT count(*) FROM user_mfa_bootstrap_sessions s WHERE s.user_id=u.id),
      'challenge',(SELECT count(*) FROM user_mfa_challenge_sessions s WHERE s.user_id=u.id)
    ) FROM users u WHERE u.email=:'email' AND u.status='active';
  `));
}

function sameState(actual, expected, label) {
  // Assertion diagnostics for private rows must never escape.
  try { deepStrictEqual(actual, expected); } catch (error) {
    if (error.code !== "ERR_ASSERTION") throw error;
    throw new Error(label);
  }
}

const mark = (id, state) => `document.querySelector('section#${id}')?.dataset.state === '${state}'`;
const nameIs = value => `element => element.textContent.trim() === ${JSON.stringify(value)}`;
const heading = text => `[...document.querySelectorAll('h1')].some(h => h.textContent.trim() === ${JSON.stringify(text)})`;
const on = path => `location.pathname === ${JSON.stringify(path)} && !location.search && !location.hash`;
const resetAlertWithoutForm = "!!document.querySelector('#reset-password [role=alert]') && !document.querySelector('#reset-password form')";
const hasLink = (label, path) => `[...document.querySelectorAll('#reset-password a')].some(element =>
  element.getClientRects().length && (${nameIs(label)})(element) &&
  element.getAttribute('href') === ${JSON.stringify(path)})`;
const unusable = [mark("reset-password", "unusable"), resetAlertWithoutForm,
  hasLink("Request a new link", "/forgot-password"), hasLink("Back to sign in", "/login")].join(" && ");
const link = (page, label, path) =>
  page.realClick(`element => element.textContent.trim() === ${JSON.stringify(label)} &&
    element.getAttribute('href') === ${JSON.stringify(path)}`, "a");
const submit = (page, label) =>
  page.realClick(`element => element.type === 'submit' && (${nameIs(label)})(element)`);
const statusText = `(id) => {
  const alerts = [...document.querySelectorAll('section#' + id + ' [role=alert]')];
  return alerts.length === 1 && alerts[0].getClientRects().length ? alerts[0].textContent.trim() : '';
}`;

async function fill(page, { type, label, value }, until) {
  await until(() => page.evaluate(`(() => {
    const fields = [...document.querySelectorAll('input[type="${type}"]')].filter(input =>
      [...input.labels].some(label => label.textContent.trim() === ${JSON.stringify(label)}));
    if (fields.length !== 1 || !fields[0].getClientRects().length) return false;
    fields[0].focus();
    return document.activeElement === fields[0] && !fields[0].value;
  })()`), "Visible empty labeled field not found.");
  await page.send("Input.insertText", { text: value });
}

async function inspectPost(page, event, { path, keys, status, value }) {
  const { postData } = event.postData === undefined
    ? await page.send("Network.getRequestPostData", { requestId: event.id }) : event;
  const body = JSON.parse(postData);
  demand(event.path === path && event.status === status && !event.suffix &&
    Object.keys(body).sort().join() === [...keys].sort().join() &&
    Object.entries(value).every(([name, expected]) => body[name] === expected),
  "Recovery request shape or status differs.");
  // HTTP 204 has no message body. CDP may not have a body buffer for it.
  if (status === 204) return;
  const response = await page.send("Network.getResponseBody", { requestId: event.id });
  return response.base64Encoded ? Buffer.from(response.body, "base64").toString() : response.body;
}

async function signedOut(page, api) {
  const result = await page.send("Runtime.evaluate", {
    expression: `fetch(${JSON.stringify(api + sessionApi)}, {credentials: "include", cache: "no-store"}).then(r => r.status)`,
    awaitPromise: true, returnByValue: true,
  });
  demand(!result.exceptionDetails && result.result.value === 204, "Recovery browser was not signed out.");
}

async function checkPrivatePage(page, secrets) {
  demand(await page.evaluate(`(() => {
    const parts = [location.href, document.body.textContent, document.cookie,
      ...[...document.querySelectorAll('input')].map(input => input.value),
      ...Object.entries(localStorage).flat(), ...Object.entries(sessionStorage).flat()];
    return !parts.some(value => ${JSON.stringify(secrets)}.some(secret => value.includes(secret)));
  })()`), "Recovery identity or token escaped into browser state.");
}

async function captureMatrix(page, state) {
  const directory = process.env.PERMESI_EMAIL_RESET_SCREENSHOTS;
  if (!directory) return 0;
  const stat = lstatSync(directory);
  demand(isAbsolute(directory) && stat.isDirectory() && stat.uid === process.getuid() &&
    !(stat.mode & 0o077), "Reset screenshots need a private existing output directory.");
  demand(await page.evaluate(`!location.hash && ![...document.querySelectorAll('input')].some(i => i.value)`),
    "Refusing screenshot with a fragment or populated input.");
  const widths = [[390, 844, 3], [1440, 900, 1], [1920, 1080, 1]];
  for (const [width, height, deviceScaleFactor] of widths) {
    await page.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor, mobile: width === 390 });
    await page.send("Emulation.setTouchEmulationEnabled", { enabled: width === 390 });
    for (const theme of ["light", "dark"]) {
      await page.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      const frame = await page.send("Runtime.evaluate", {
        expression: "document.fonts.ready.then(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))))",
        awaitPromise: true,
      });
      demand(!frame.exceptionDetails, "Reset visual capture did not settle.");
      const { data } = await page.send("Page.captureScreenshot", { format: "png" });
      writeFileSync(join(directory, `${state}-${width}-${theme}.png`), Buffer.from(data, "base64"),
        { mode: 0o600, flag: "wx" });
    }
  }
  await page.send("Emulation.clearDeviceMetricsOverride");
  await page.send("Emulation.setTouchEmulationEnabled", { enabled: false });
  await page.send("Emulation.setEmulatedMedia", { features: [] });
  return widths.length * 2;
}

export async function resetBrowser({ page, recovery, capture, until, web, api, email, oldPassword }) {
  const context = async action => {
    const tab = await page();
    try { return await action(tab); } finally { await tab.close(); }
  };
  const completed = (tab, count) => until(() => {
    const events = recovery.posts(tab);
    demand(events.length <= count, "Recovery browser made an unexpected POST.");
    return events.length === count && events.every(event => event.done) && events;
  }, "Expected browser authorization requests did not settle.");
  const route = (tab, path, condition) => until(() => tab.evaluate(`${on(path)} && (${condition})`),
    "Expected recovery route state did not appear.");
  const unknown = `fixture-${randomUUID().replaceAll("-", "")}@permesi.test`;
  const password = `Synthetic!${randomUUID()}`;
  let screenshots = 0;
  enrollFixtureMfa(email);
  const acknowledgement = address => context(async tab => {
    await tab.navigate(`${web}/login`);
    await tab.realClick(nameIs("Use password instead"));
    await link(tab, "Forgot password?", "/forgot-password");
    await route(tab, "/forgot-password", `${heading("Forgot password")} && ${mark("forgot-password", "idle")}`);
    demand(recovery.posts(tab).length === 0 && recovery.admissionCount(tab) === 0,
      "Forgot page requested authorization before explicit action.");
    if (address === email) screenshots += await captureMatrix(tab, "forgot-idle");
    await fill(tab, { type: "email", label: "Email", value: address }, until);
    await submit(tab, "Send reset link");
    await route(tab, "/forgot-password", mark("forgot-password", "sent"));
    const [request] = await completed(tab, 1);
    demand(recovery.admissionCount(tab) === 1, "Forgot request did not obtain one admission token.");
    await inspectPost(tab, request, { path: `${resetApi}request`, keys: ["email"],
      status: 204, value: { email: address } });
    const text = await tab.evaluate(`(${statusText})('forgot-password')`);
    demand(text && !text.toLowerCase().includes(address.toLowerCase()), "Request status revealed account identity.");
    return text;
  });
  const accepted = await acknowledgement(email);
  demand(await acknowledgement(unknown) === accepted, "Known and unknown requests differed in visible acknowledgement.");
  const resetLink = await capture(email, "reset-password");
  const token = resetLink.hash.slice(7);
  const secrets = [email, token, password];
  const before = snapshot(email);
  demand(before.mfa?.state === "enabled" && before.factors?.length === 1 && before.factors[0].confirmed_at &&
    before.tokens?.length === 1 && before.tokens[0].consumed_at === null &&
    !before.full && !before.bootstrap && !before.challenge, "Reset seed has unexpected protected state.");

  const openReset = async (tab, url, secret) => {
    await tab.navigate(url);
    await route(tab, "/reset-password", `${heading("Reset your password")} && ${mark("reset-password", "ready")} &&
      fixtureFragmentAtDocumentStart && fixtureCleanAtDocumentStart`);
    demand(recovery.posts(tab).length === 0 && recovery.admissionCount(tab) === 0,
      "Reset mounted with an automatic authorization request.");
    await signedOut(tab, api);
    await checkPrivatePage(tab, [...secrets, secret]);
  };
  const enterPassword = async tab => {
    await fill(tab, { type: "password", label: "New password", value: password }, until);
    await fill(tab, { type: "password", label: "Confirm new password", value: password }, until);
    await submit(tab, "Reset password");
  };
  const reset = (tab, event, { stage, status, secret }) => inspectPost(tab, event, {
    path: `${resetApi}${stage}`, keys: ["token", stage === "start" ? "registration_request" : "registration_record"],
    status, value: { token: secret },
  });

  await context(async tab => {
    await openReset(tab, resetLink.href, token);
    screenshots += await captureMatrix(tab, "reset-ready");
    await enterPassword(tab);
    await route(tab, "/reset-password", `${mark("reset-password", "success")} && ${resetAlertWithoutForm}`);
    const [start, finish] = await completed(tab, 2);
    demand(recovery.admissionCount(tab) === 1, "Reset did not use one admission token for both steps.");
    const exchange = JSON.parse(await reset(tab, start, { stage: "start", status: 200, secret: token }));
    demand(Object.keys(exchange).sort().join() === "client_identifier,registration_response" &&
      exchange.client_identifier === email && typeof exchange.registration_response === "string" &&
      exchange.registration_response.length > 0 &&
      Object.entries(start.headers).some(([k, v]) => k.toLowerCase() === "cache-control" && v === "no-store"),
    "Authorized OPAQUE registration response was not canonical and private.");
    await reset(tab, finish, { stage: "finish", status: 204, secret: token });
    await checkPrivatePage(tab, secrets);
    await signedOut(tab, api);
    screenshots += await captureMatrix(tab, "reset-success");
    await link(tab, "Continue to sign in", "/login");
    await route(tab, "/login", heading("Sign in"));
    await signedOut(tab, api);
    demand(recovery.posts(tab).length === 2 && recovery.admissionCount(tab) === 1, "Recovery attempted automatic sign in.");
  });

  const after = snapshot(email);
  demand(after.credential !== before.credential && after.revision !== before.revision &&
    after.tokens?.length === 1 && after.tokens[0].id === before.tokens[0].id && after.tokens[0].consumed_at,
  "Credential rotation did not consume the expected reset authority.");
  sameState(after, { ...before, credential: after.credential, revision: after.revision,
    tokens: [{ ...before.tokens[0], consumed_at: after.tokens[0].consumed_at }] },
    "Reset changed enrolled factors or created a session.");

  await context(async tab => {
    // A fresh entry to the now-fragment-free path has no reusable client authority.
    await tab.navigate(`${web}/reset-password`);
    await route(tab, "/reset-password", unusable);
    demand(recovery.posts(tab).length === 0 && recovery.admissionCount(tab) === 0,
      "Reset without a fragment attempted authorization.");
  });

  const deny = (url, secret, visual) => context(async tab => {
    await openReset(tab, url, secret);
    await enterPassword(tab);
    await route(tab, "/reset-password", unusable);
    const [start] = await completed(tab, 1);
    demand(recovery.admissionCount(tab) === 1, "Rejected reset did not follow the ordinary start path.");
    const body = await reset(tab, start, { stage: "start", status: 400, secret });
    const headers = await until(() => start.denialHeaders, "Missing raw reset denial headers.");
    demand(headers.json && !headers.cookie, "Denied start was not JSON without a cookie.");
    sameState(JSON.parse(body), { error: { code: "invalid_request", message: "request failed" } },
      "Denied start returned a non-generic response.");
    const text = await tab.evaluate(`(${statusText})('reset-password')`);
    demand(text, "Unusable reset did not report an accessible alert.");
    await checkPrivatePage(tab, [...secrets, secret]);
    await signedOut(tab, api);
    sameState(snapshot(email), after, "Rejected reset mutated protected state.");
    if (visual) screenshots += await captureMatrix(tab, "reset-unusable");
    await link(tab, "Request a new link", "/forgot-password");
    await route(tab, "/forgot-password", mark("forgot-password", "idle"));
    demand(recovery.posts(tab).length === 1, "Request a new link posted automatically.");
    return text;
  });
  const replay = await deny(resetLink.href, token, true);
  const invalid = randomBytes(32).toString("base64url");
  demand(await deny(`${web}/reset-password#token=${invalid}`, invalid, false) === replay,
    "Replay and invalid reset differed in visible denial.");

  const signIn = (proof, accepted) => context(async tab => {
    await tab.navigate(`${web}/login`);
    await tab.realClick(nameIs("Use password instead"));
    await fill(tab, { type: "email", label: "Email", value: email }, until);
    await fill(tab, { type: "password", label: "Password", value: proof }, until);
    await submit(tab, "Continue with password");
    if (accepted) {
      await route(tab, "/console/mfa/challenge", heading("Two-factor check"));
    } else {
      await route(tab, "/login", "!!document.querySelector('form [role=alert]') && !document.querySelector('form [role=status]')");
      await signedOut(tab, api);
    }
    const events = await completed(tab, accepted ? 2 : 1);
    demand(events[0].path === `${loginApi}start` && events[0].status === 200 &&
      (!accepted || (events[1].path === `${loginApi}finish` && events[1].status === 204)),
    "Ordinary sign in did not respect credential rotation.");
  });
  await signIn(oldPassword, false);
  sameState(snapshot(email), after, "Rejected old password mutated protected state.");
  await signIn(password, true);
  sameState(snapshot(email), { ...after, challenge: 1 }, "New sign in did not create only an MFA challenge.");
  return { fragmentRetained: true, fragmentCleared: true, resetBeforeClick: 0, resetStarts: 3,
    resetFinishes: 1, requestAccepted: 2, reset: 204, replay: 400, invalid: 400,
    signInRequired: true, oldPasswordRefused: true, newPasswordMfa: 1, screenshots };
}
