// Test-only private IPC. Never report request data, headers, cookies or CDP records.
import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "../../../../scripts/email-fixture-chromium.mjs";

const [root, origin, ca] = process.argv.slice(2);
const paths = {
  start: "/v1/auth/opaque/signup/start",
  finish: "/v1/auth/opaque/signup/finish",
  verify: "/v1/auth/verify-email",
};
const controlUrl = "https://egress-control.permesi.test/";
const demand = (value, stage) => { if (!value) throw new Error(stage); };

async function bounded(work, label) {
  const timer = new AbortController();
  try {
    return await Promise.race([work, delay(4000, null, { signal: timer.signal }).then(() => { throw new Error(label); })]);
  } finally { timer.abort(); }
}

async function launch() {
  const api = new URL(origin);
  demand(api.origin === origin && api.protocol === "https:" && api.hostname === "auth.permesi.localhost" && api.port, "Invalid API origin");
  const browser = await chromium({ root, port: Number(api.port), bounded, detached: false });
  try {
    await browser.send("Browser.getVersion");
    return browser;
  } catch (error) {
    await browser.close();
    throw error;
  }
}

async function page(browser) {
  const { browserContextId } = await browser.send("Target.createBrowserContext");
  const { targetId } = await browser.send("Target.createTarget", { browserContextId, url: "about:blank" });
  const { sessionId } = await browser.send("Target.attachToTarget", { targetId, flatten: true });
  await browser.send("Page.enable", {}, sessionId);
  return sessionId;
}

async function evaluate(browser, session, expression) {
  const reply = await browser.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, session);
  demand(!reply.exceptionDetails, "Browser evaluation failed");
  return reply.result.value;
}

// Tests real hostname/chain verification with an empty private trust store before any POST.
async function installTrust() {
  for (const dir of ["home", "tmp"]) mkdirSync(join(root, dir));
  const untrusted = await launch();
  try {
    const session = await page(untrusted);
    const nav = await untrusted.send("Page.navigate", { url: `${origin}/health` }, session);
    demand(nav.errorText === "net::ERR_CERT_AUTHORITY_INVALID", "Untrusted API certificate was not rejected");
  } finally { await untrusted.close(); }
  rmSync(join(root, "profile"), { recursive: true, force: true });
  const db = join(root, "home", ".pki", "nssdb");
  mkdirSync(db, { recursive: true });
  const options = { stdio: "ignore", timeout: 3000 };
  execFileSync("certutil", ["-N", "--empty-password", "-d", `sql:${db}`], options);
  execFileSync("certutil", ["-A", "-d", `sql:${db}`, "-n", "owned reliability CA", "-t", "C,,", "-i", ca], options);
}

function guard(browser) {
  const posts = new Map();
  const pending = new Set();
  let expected;
  let control = 0;
  let violations = 0;
  const decide = (event, session) => {
    const { request, requestId } = event;
    const fixedGet = request.method === "GET" && [`${origin}/health`, `${origin}/favicon.ico`].includes(request.url);
    const controlRequest = request.url === controlUrl && request.method === "GET" && expected?.session === session && expected.stage === "control" && control === 0;
    const post = expected && request.method === "POST" && session === expected.session && request.url === `${origin}${paths[expected.stage]}` && !posts.has(expected.key);
    if (post) posts.set(expected.key, session);
    if (controlRequest) control++;
    if (!fixedGet && !post && !controlRequest) violations++;
    const work = (fixedGet || post
      ? browser.send("Fetch.continueRequest", { requestId }, session)
      : browser.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" }, session)
    ).then(() => true, () => { violations++; return false; });
    pending.add(work);
    void work.then(() => pending.delete(work));
  };
  browser.listen(({ method, params, sessionId }) => {
    if (method === "Fetch.requestPaused") decide(params, sessionId);
  });
  return {
    arm(session, stage, key) { expected = { session, stage, key }; },
    async check(stage, key) {
      await bounded((async () => { while (pending.size) await Promise.all(pending); })(), "Egress barrier deadline");
      expected = undefined;
      demand(violations === 0, "Browser egress violated");
      if (stage === "control") demand(control === 1 && posts.size === 0, "Network control not blocked");
      else if (key !== undefined) demand(posts.has(key), "Actual browser POST not observed");
    },
    complete() { return control === 1 && posts.size === 4 && violations === 0; },
  };
}

async function trustedPage(browser) {
  const session = await page(browser);
  await browser.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] }, session);
  const nav = await browser.send("Page.navigate", { url: `${origin}/health` }, session);
  demand(!nav.errorText, "Trusted API navigation failed");
  demand(await evaluate(browser, session, `location.href === ${JSON.stringify(`${origin}/health`)} && isSecureContext`), "Expected secure API document");
  return session;
}

const stages = [
  ["start", "original", 200], ["finish", "original", 201],
  ["verify", "other", 409], ["verify", "original", 204],
];

async function post(browser, session, input) {
  const { stage, proof, payload } = input;
  demand(typeof proof === "string" && payload !== null && typeof payload === "object", "Invalid request frame");
  return evaluate(browser, session, `(async () => {
    const response = await fetch(${JSON.stringify(paths[stage])}, {
      method: "POST", credentials: "same-origin", redirect: "error", signal: AbortSignal.timeout(3000),
      headers: { "content-type": "application/json", "x-permesi-zero-token": ${JSON.stringify(proof)} },
      body: ${JSON.stringify(JSON.stringify(payload))},
    });
    return { status: response.status, ${stage === "start" ? "registration: (await response.json()).registration_response" : ""} };
  })()`);
}

async function run(browser) {
  const recorder = guard(browser);
  const original = await trustedPage(browser);
  const other = await trustedPage(browser);
  demand(original !== other, "Browser contexts not distinct");
  recorder.arm(original, "control");
  demand(await evaluate(browser, original, `fetch(${JSON.stringify(controlUrl)}, { signal: AbortSignal.timeout(3000) }).then(() => false, error => error instanceof TypeError)`), "Unexpected egress control success");
  await recorder.check("control");
  output({ ready: true });
  let index = 0;
  for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    demand(line.length <= 16_384, "Oversized request frame");
    const input = JSON.parse(line);
    if (input.op === "finish") {
      await recorder.check();
      demand(index === stages.length && recorder.complete(), "Incomplete browser qualification");
      return;
    }
    demand(input.op === "post" && index < stages.length, "Unexpected browser action");
    const [stage, actor, status] = stages[index];
    demand(input.stage === stage && input.actor === actor, "Unexpected browser stage");
    const session = actor === "original" ? original : other;
    recorder.arm(session, stage, index);
    const response = await post(browser, session, input);
    await recorder.check(stage, index);
    demand(response?.status === status, "Unexpected browser HTTP status");
    if (stage === "start") demand(typeof response.registration === "string", "Signup response missing transcript");
    output(response);
    index++;
  }
  throw new Error("Browser qualification ended prematurely");
}

function output(value) { process.stdout.write(`${JSON.stringify(value)}\n`); }

// Fail closed at the process boundary without emitting exceptions or private data.
try {
  await installTrust();
  const browser = await launch();
  try { await run(browser); } finally { await browser.close(); }
  output({ complete: true });
} catch (error) {
  if (!(error instanceof Error)) process.exitCode = 2;
  else process.exitCode = 1;
  output({ failure: true });
}
