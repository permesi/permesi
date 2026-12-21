// Real owned browser signup. Never persist browser protocol messages or captured mail.
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { request as requestHttps } from "node:https";
import { setTimeout as delay } from "node:timers/promises";
import { resolve } from "node:path";
import { chromium, pageNetworkActivity } from "./email-fixture-chromium.mjs";
import { assertOAuthContract } from "./test-email-oidc-contract.mjs";
import { assertOwnedResetFixture, resetBrowser, resetNetwork } from "./test-email-dev-reset.mjs";

const [caseId, root] = [process.argv[2], process.env.EMAIL_FIXTURE_ROOT];
const isReset = caseId === "mailpit_password_reset_dev_link";
const prefix = isReset || caseId === "mailpit_signup_oidc_prefixed_link" ? "/console" : "";
const web = "https://permesi.localhost:8443";
const api = "https://auth.permesi.localhost:8443";
const admission = "https://genesis.permesi.localhost:8443";
const origins = new Set([web, api, admission]);
const verifyPath = "/v1/auth/verify-email";
const deadline = 25_000;
const demand = (condition, label) => { if (!condition) throw new Error(label); };
const bounded = async (promise, label) => {
  const timer = new AbortController();
  try {
    return await Promise.race([promise, delay(deadline, null, { signal: timer.signal }).then(() => { throw new Error(label); })]);
  } finally { timer.abort(); }
};
async function until(predicate, label) {
  return bounded((async () => {
    const stop = Date.now() + deadline;
    do {
      const result = await predicate();
      if (result) return result;
      await delay(100);
    } while (Date.now() < stop);
    throw new Error(label);
  })(), label);
}

function https(path, origin = web, { headers, method = "GET" } = {}) {
  return bounded(new Promise((resolveResponse, reject) => {
    const request = requestHttps(new URL(path, origin), {
      ca: readFileSync(resolve(root, "ca.pem")), headers, method, timeout: 5000,
      lookup: (_host, _options, done) => done(null, [{ address: "127.0.0.1", family: 4 }]),
    }, response => {
      const chunks = [];
      response.on("data", chunk => chunks.push(chunk));
      response.on("end", () => resolveResponse({
        status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString(),
      }));
      response.on("error", reject);
    });
    request.on("timeout", () => request.destroy()).on("error", reject).end();
  }), "Fixture HTTPS deadline.");
}

async function probe() {
  const shell = await https("/");
  demand(shell.status === 200 &&
    !/<(?:link|script)\b[^>]*(?:preconnect|dns-prefetch|(?:href|src)\s*=\s*["'](?:https?:)?\/\/)/i.test(shell.body),
  "Shipped shell has an external resource or hint.");
  if (!prefix) return;
  for (const route of ["/verify-email", "/reset-password"]) {
    const response = await https(`${prefix}${route}?probe=fixture`);
    demand(response.status === 308 && response.headers.location === route, "Packaged alias status or Location differs.");
  }
  if (isReset) {
    const resetAlias = await https(`${prefix}/reset-password`);
    demand(resetAlias.status === 308 && resetAlias.headers.location === "/reset-password",
      "Packaged reset path did not return the exact redirect.");
  }
  const neighbor = await https(`${prefix}/verify-emails`);
  demand(neighbor.status === 200 && !neighbor.headers.location, "Neighbor was redirected.");
  const discovery = JSON.parse((await https("/.well-known/openid-configuration", api)).body);
  demand(discovery.issuer === api && discovery.jwks_uri === `${api}/.well-known/jwks.json`, "Discovery did not retain canonical issuer.");
  const jwks = JSON.parse((await https("/.well-known/jwks.json", api)).body);
  demand(jwks.keys.some(key => key.kid && key.kty === "RSA" && key.n && key.e), "OIDC signing key is missing.");
  for (const candidate of [web, `${web}/console`]) {
    const cors = await https(verifyPath, api, { method: "OPTIONS", headers: {
      Origin: candidate, "Access-Control-Request-Method": "POST",
      "Access-Control-Request-Headers": "content-type,x-permesi-zero-token",
    } });
    demand(cors.headers["access-control-allow-origin"] === (candidate === web ? web : undefined),
      "Mail prefix changed the exact browser origin policy.");
  }
}

async function capture(address, kind = "verify-email") {
  const subject = kind === "verify-email" ? "Verify your Permesi email address" : "Reset your Permesi password";
  const server = "http://127.0.0.1:8025/api/v1";
  const read = async suffix => {
    const response = await fetch(`${server}/${suffix}`, { redirect: "error", signal: AbortSignal.timeout(3000) });
    demand(response.ok, "Private capture REST request failed.");
    return response.json();
  };
  const message = await until(async () => {
    const { messages } = await read(`search?${new URLSearchParams({ query: `to:"${address}"` })}`);
    const exact = messages.filter(item => item.To?.some(recipient => recipient.Address === address) &&
      (kind === "verify-email" || item.Subject === subject));
    demand(exact.length < 2, "Multiple messages matched the unique recipient.");
    return exact[0];
  }, kind === "verify-email" ? "No captured verification mail." : "No captured reset mail.");
  demand(/^[a-zA-Z0-9_-]+$/.test(message.ID), "Unexpected private capture ID.");
  const detail = await read(`message/${message.ID}`);
  demand(detail.Subject === subject &&
    detail.From?.Address === "permesi@permesi.test" &&
    detail.To?.length === 1 && detail.To[0].Address === address &&
    !detail.Cc?.length && !detail.Bcc?.length, "Captured envelope, sender or subject differs.");
  const links = detail.Text.split(/\r?\n/).filter(line => line.startsWith("https://"));
  if (kind === "reset-password") demand(links.length === 1, "Expected exactly one captured reset link.");
  const link = new URL(links[0]);
  demand(link.origin === web && link.pathname === `${prefix}/${kind}` &&
    !link.search && !link.username && !link.password && !!new URLSearchParams(link.hash.slice(1)).get("token"),
  "Captured link violates origin, path or fragment policy.");
  if (kind === "reset-password") {
    demand(/^#token=[A-Za-z0-9_-]{43}$/.test(link.hash) &&
      link.hash.slice(7) === Buffer.from(link.hash.slice(7), "base64url").toString("base64url"),
    "Captured reset fragment is not one canonical token.");
  }
  return link;
}

function accountState(address) {
  demand(/^fixture-[0-9a-f]{32}@permesi\.test$/.test(address), "Invalid synthetic fixture identity.");
  return execFileSync("podman", ["exec", "-i", "postgres-permesi", "psql", "-U", "postgres",
    "-d", "permesi", "-qAt", "-v", "ON_ERROR_STOP=1", "-v", `email=${address}`], {
    input: "SELECT status::text || ':' || COALESCE(email_verified_at::text, '') FROM users WHERE email=:'email';\n",
    timeout: 5000, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"],
  }).trim();
}

function browserCase(browser) {
  const observed = { blocked: 0, decisionFailures: 0, verifyPosts: 0, statuses: [] };
  const recovery = isReset ? resetNetwork({ api, admission }) : null;
  const pendingDecisions = new Set();
  const activity = new Map();
  let control, controlAcks = 0;
  let installResumeFailures = 0, continueFailures = 0, failFailures = 0;
  let unexpectedNetwork = 0, unexpectedOtherScheme = 0;
  function trackDecision(command, kind, onAck) {
    const settled = command.then(onAck, () => {
      observed.decisionFailures++;
      if (kind === "install_resume") installResumeFailures++;
      else if (kind === "continue") continueFailures++;
      else failFailures++;
    });
    pendingDecisions.add(settled);
    void settled.then(() => pendingDecisions.delete(settled));
  }
  // Drain decisions already delivered, including those for related targets. The
  // guard stays armed, and a failure after detach still counts as a failure.
  async function afterDecisions(action) {
    const expires = performance.now() + deadline;
    while (pendingDecisions.size) {
      demand(performance.now() < expires, "Browser decisions did not drain.");
      await bounded(Promise.all(pendingDecisions), "Browser decisions did not drain.");
    }
    return action();
  }
  function armControl(tab) {
    const url = isReset ? `${web.replace(/^https:/, "http:")}/fixture-only.png` : "https://off-origin.invalid/fixture-only.png";
    const { promise, resolve: acknowledge } = Promise.withResolvers();
    control = { sessionId: tab.sessionId, url, acknowledge };
    return { url, acknowledged: promise };
  }
  const assertEgress = () => afterDecisions(() => {
    const passed = observed.blocked === 1 && controlAcks === 1 && observed.decisionFailures === 0;
    if (!passed) console.error(JSON.stringify({
      egress_diag: 1,
      blocked: observed.blocked,
      reset_control_acks: controlAcks,
      decision_failures: observed.decisionFailures,
      reset_install_resume_failures: installResumeFailures,
      reset_continue_failures: continueFailures,
      reset_fail_failures: failFailures,
      reset_unexpected_network: unexpectedNetwork,
      reset_unexpected_other_scheme: unexpectedOtherScheme,
    }));
    demand(passed, "Browser egress invariant failed.");
  });
  async function install(session) {
    await browser.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] }, session);
    await browser.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, session);
  }
  browser.listen(({ method, params, sessionId }) => {
    activity.get(sessionId)?.observe(method, params, performance.now());
    if (method === "Target.attachedToTarget") {
      trackDecision(install(params.sessionId).then(() =>
        browser.send("Runtime.runIfWaitingForDebugger", {}, params.sessionId)), "install_resume");
    }
    if (method === "Fetch.requestPaused") {
      const url = new URL(params.request.url);
      const allowed = origins.has(url.origin);
      if (!allowed) observed.blocked++;
      if (url.origin === api && url.pathname === verifyPath && params.request.method === "POST") observed.verifyPosts++;
      const exactControl = !allowed && control && control.sessionId === sessionId && control.url === params.request.url &&
        params.request.method === "GET" && params.resourceType === "Image";
      if (!allowed && !exactControl) {
        if (["http:", "https:", "ws:", "wss:", "ftp:"].includes(url.protocol)) unexpectedNetwork++;
        else unexpectedOtherScheme++;
      }
      trackDecision(browser.send(allowed ? "Fetch.continueRequest" : "Fetch.failRequest",
        { requestId: params.requestId, ...(allowed ? {} : { errorReason: "BlockedByClient" }) }, sessionId),
      allowed ? "continue" : "fail", exactControl ? () => { controlAcks++; control.acknowledge(); } : undefined);
    }
    if (method === "Network.responseReceived" && params.response.url === `${api}${verifyPath}` &&
      params.type !== "Preflight") observed.statuses.push(params.response.status);
    recovery?.observe({ method, params, sessionId });
  });
  async function page() {
    const { browserContextId } = await browser.send("Target.createBrowserContext");
    const { targetId } = await browser.send("Target.createTarget", { browserContextId, url: "about:blank" });
    const { sessionId } = await browser.send("Target.attachToTarget", { targetId, flatten: true });
    const send = (method, params) => browser.send(method, params, sessionId);
    const requests = pageNetworkActivity();
    activity.set(sessionId, requests);
    await install(sessionId);
    await send("Network.enable");
    await send("Page.enable");
    await send("Page.addScriptToEvaluateOnNewDocument", {
      source: `globalThis.fixtureFragmentAtDocumentStart = location.hash.startsWith("#token=");
        if (${isReset} && location.origin === ${JSON.stringify(web)}) {
          globalThis.fixtureCleanAtDocumentStart = !document.cookie && !localStorage.length && !sessionStorage.length;
        }`,
    });
    const evaluate = async expression => {
      const reply = await send("Runtime.evaluate", { expression, returnByValue: true });
      return reply.exceptionDetails ? null : reply.result.value;
    };
    const navigate = async url => {
      const response = await send("Page.navigate", { url });
      demand(!response.errorText, "Browser navigation was refused.");
    };
    const realClick = async (selector, elements = "button") => {
      const point = await until(() => evaluate(`(() => {
        const button = [...document.querySelectorAll(${JSON.stringify(elements)})].find(${selector});
        if (!button || button.disabled) return null;
        button.scrollIntoView({block:'center'});
        const rect = button.getBoundingClientRect();
        const x = rect.x + rect.width/2, y = rect.y + rect.height/2;
        return rect.width && rect.height && button.contains(document.elementFromPoint(x,y)) ? {x,y} : null;
      })()`), "Visible enabled button not found.");
      await send("Input.dispatchMouseEvent", { ...point, type: "mousePressed", button: "left", clickCount: 1 });
      await send("Input.dispatchMouseEvent", { ...point, type: "mouseReleased", button: "left", clickCount: 1 });
    };
    return { evaluate, navigate, realClick, send, sessionId,
      close: async () => {
        const started = performance.now();
        await until(() => requests.idle(started, performance.now()), "Browser page network did not drain.");
        await afterDecisions(() => browser.send("Target.disposeBrowserContext", { browserContextId }));
        activity.delete(sessionId);
      } };
  }
  return { page, observed, recovery, armControl, assertEgress };
}

async function run() {
  demand(isReset || caseId === "mailpit_signup_oidc_prefixed_link" || caseId === "mailpit_signup_dev_link",
    "Unknown owned browser case.");
  if (isReset) assertOwnedResetFixture(root);
  await probe();
  const browser = await chromium({ root, port: 8443, bounded });
  let failure;
  try {
    const { page, observed, recovery, armControl, assertEgress } = browserCase(browser);
    const negative = await page();
    // The recovery case tests the origin distinction against the owned edge
    // address itself, but with an unapproved scheme. No external host is used.
    const control = armControl(negative);
    await negative.evaluate(`(() => {
      const resource = new Image(); resource.src = ${JSON.stringify(control.url)}; document.body.append(resource);
    })()`);
    await bounded(control.acknowledged, "Off-origin negative control was not acknowledged.");
    await negative.close();
    const original = await page();
    await original.navigate(`${web}/signup`);
    const email = `fixture-${randomUUID().replaceAll("-", "")}@permesi.test`;
    const password = `Synthetic!${randomUUID()}`;
    for (const [id, value] of [["email", email], ["password", password], ["confirm_password", password]]) {
      await until(() => original.evaluate(`!!document.getElementById(${JSON.stringify(id)})`), "Signup input missing.");
      await original.evaluate(`document.getElementById(${JSON.stringify(id)}).focus()`);
      await original.send("Input.insertText", { text: value });
    }
    await original.realClick(`button => button.type === 'submit' && button.textContent.trim() === 'Create account'`);
    await until(() => original.evaluate(`document.body.textContent.includes("Check your email to verify your account.")`),
      "Real signup did not finish.");
    const link = await capture(email);
    demand(accountState(email) === "pending_verification:", "Signup was not pending before verification.");
    // The raw fragment only passes through the private browser control pipe, never stdout.
    await original.navigate(link.href);
    await until(() => original.evaluate(`location.pathname === "/verify-email" && !location.hash &&
      fixtureFragmentAtDocumentStart && [...document.querySelectorAll('button')].some(button => button.textContent.trim() === "Verify email" && !button.disabled)`),
    "Fragment was not retained through navigation and cleared before making the button available.");
    demand(observed.verifyPosts === 0, "Verification POST occurred before the first click.");
    await original.realClick(`button => button.textContent.trim() === "Verify email"`);
    await until(() => original.evaluate(`document.body.textContent.includes("Email verified. You can sign in now.")`), "Visible verification did not succeed.");
    const active = accountState(email);
    demand(active.startsWith("active:") && active.length > 7, "Verified account did not become active.");
    if (isReset) {
      await until(() => observed.verifyPosts === 1 && observed.statuses.join() === "204", "Reset seed was not verified once.");
      await original.close();
      const callbackChecks = await assertOAuthContract({request: https, email, web, api});
      const receipt = await resetBrowser({ page, recovery, capture, until, web, api, email, oldPassword: password });
      await assertEgress();
      console.log(JSON.stringify({ case: caseId, passed: 1, callbackChecks, packagedAliasChecks: 3,
        canonicalDiscovery: true, externalAttempts: 0, blockedNegative: 1, ...receipt }));
      return;
    }
    // A fragment-only navigation on the same document does not remount the route.
    await original.navigate(`${web}/`);
    await until(() => original.evaluate(`location.pathname === "/" && document.readyState === "complete"`),
      "Browser did not leave the verification document.");
    await original.navigate(link.href);
    await until(() => original.evaluate(`location.pathname === "/verify-email" && !location.hash &&
      [...document.querySelectorAll('button')].some(button => button.textContent.trim() === "Verify email" && !button.disabled)`),
    "Replay did not reach the real confirmation route.");
    demand(observed.verifyPosts === 1, "Replay posted before the click.");
    await original.realClick(`button => button.textContent.trim() === "Verify email"`);
    await until(() => observed.statuses.includes(400), "Replay did not return HTTP 400.");
    demand(observed.verifyPosts === 2 && observed.statuses.includes(204) &&
      observed.blocked === 1 && observed.decisionFailures === 0 && accountState(email) === active,
    "Replay, egress, or protected-state invariant failed.");
    const callbackChecks = prefix ? await assertOAuthContract({request: https, email, web, api}) : 0;
    await original.close();
    await assertEgress();
    console.log(JSON.stringify({ case: caseId, passed: 1, fragmentRetained: true, fragmentCleared: true,
      verifyBeforeClick: 0, verifyPosts: 2, verified: 204, replay: 400, externalAttempts: 0, blockedNegative: 1,
      callbackChecks, packagedAliasChecks: prefix ? 2 : 0, canonicalDiscovery: Boolean(prefix) }));
  } catch (error) {
    failure = error;
  } finally {
    try { await browser.close(); } catch (error) { failure ??= error; }
  }
  if (failure) throw failure;
}

try { await run(); }
catch (error) {
  // Native HTTP and URL exceptions may contain request values. Only scrubbed assertion
  // text is printable; native failures are reported by category.
  console.error(error.constructor === Error && /^[A-Za-z. :]+$/.test(error.message)
    ? error.message : "Owned browser fixture failed.");
  process.exitCode = 1;
}
