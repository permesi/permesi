// The browser of scripts/rehearse-upgrade-and-restore.py: one Chromium with one account and one
// passkey that live through the whole rehearsal. Reads one step per line on standard input and
// answers `ok` or the reason. It never prints passwords, mail links or tokens.
import { randomUUID } from "node:crypto";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "./email-fixture-chromium.mjs";

const [root, port, mail, key] = process.argv.slice(2);
const web = `https://permesi.localhost:${port}`;
const api = `https://auth.permesi.localhost:${port}`;
const email = `fixture-${randomUUID().replaceAll("-", "")}@permesi.test`;
let password = `Synthetic!${randomUUID()}`;
const patience = 30_000;

const bounded = (promise, label) => {
  const timer = new AbortController();
  return Promise.race([promise, delay(patience, null, { signal: timer.signal }).then(() => { throw new Error(label); })])
    .finally(() => timer.abort());
};
async function until(check, label) {
  for (const stop = Date.now() + patience; Date.now() < stop; await delay(150)) {
    const found = await check();
    if (found) return found;
  }
  throw new Error(label);
}

const browser = await chromium({ root, port: Number(port), bounded,
  // Trusts this one certificate. Passkeys refuse to work on a page with a certificate error.
  flags: [`--ignore-certificate-errors-spki-list=${key}`] });
const { targetId } = await browser.send("Target.createTarget", { url: "about:blank" });
const { sessionId } = await browser.send("Target.attachToTarget", { targetId, flatten: true });
const send = (method, params) => browser.send(method, params, sessionId);
await send("Page.enable");
await send("Network.enable");
await send("WebAuthn.enable");
const { authenticatorId } = await send("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
  isUserVerified: true, automaticPresenceSimulation: true,
} });

const evaluate = async expression => {
  const reply = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  return reply.exceptionDetails ? null : reply.result.value;
};
const says = text => evaluate(`document.body?.innerText.includes(${JSON.stringify(text)})`);
const button = text => `[...document.querySelectorAll("button")].find(e => e.textContent.trim() === ${JSON.stringify(text)} && !e.disabled)`;
const press = async text => {
  await until(() => evaluate(`!!${button(text)}`), `no button "${text}"`);
  await evaluate(`${button(text)}.click()`);
};
const fill = async fields => {
  for (const [id, value] of Object.entries(fields)) {
    await until(() => evaluate(`!!document.getElementById("${id}")`), `no field "${id}"`);
    await evaluate(`document.getElementById("${id}").focus()`);
    await send("Input.insertText", { text: value });
  }
};
const open = async path => {
  // A new document each time: a changed fragment alone would not load the page again.
  await send("Page.navigate", { url: "about:blank" });
  await send("Page.navigate", { url: new URL(path, web).href });
};
/** The account the API sees, which proves the session instead of the page's wording. */
const signedIn = () => evaluate(`fetch("${api}/v1/auth/session", { credentials: "include" })
  .then(async reply => reply.status === 200 && (await reply.text()).includes("${email}"))`);
const signOut = async () => {
  await send("Network.clearBrowserCookies");
  if (await signedIn()) throw new Error("still signed in without cookies");
};

const passwordForm = async () => {
  await signOut();
  await open("/login");
  await press("Use password instead");
};

async function mailed(path, subject) {
  return until(async () => {
    // The mail server may still be starting.
    const list = await fetch(`${mail}/api/v1/search?query=${encodeURIComponent(`to:"${email}"`)}`)
      .then(reply => reply.json(), () => null);
    const found = list?.messages.find(message => message.Subject === subject);
    if (!found) return null;
    const { Text } = await (await fetch(`${mail}/api/v1/message/${found.ID}`)).json();
    return Text.split(/\r?\n/).find(line => line.startsWith(`${web}${path}#token=`));
  }, `no mail "${subject}"`);
}

const steps = {
  async signup() {
    await open("/signup");
    await fill({ email, password, confirm_password: password });
    await press("Create account");
    await until(() => says("Check your email to verify your account."), "signup did not finish");
    await open(await mailed("/verify-email", "Verify your Permesi email address"));
    await press("Verify email");
    await until(() => says("Email verified. You can sign in now."), "the address was not verified");
  },
  async password() {
    await passwordForm();
    await fill({ email, password });
    await press("Continue with password");
    await until(signedIn, "password sign-in failed");
  },
  async "add-passkey"() {
    // The cookie comes first. Without its own note the next page takes the person for signed out.
    await until(() => evaluate(`localStorage.getItem("permesi_logged_in") === "true"`), "the page did not note the sign-in");
    await open("/account/security");
    // Clicked too early, the page asks for another click. Only the server's list says that the
    // passkey is stored: the page hides its message while it loads that list again. The page is
    // read before the server is asked, so a click never follows a passkey that was just stored.
    await until(async () => {
      const starting = await says("Starting passkey registration...");
      const stored = await evaluate(`fetch("${api}/v1/me/webauthn/credentials", { credentials: "include" })
        .then(async reply => reply.status === 200 && (await reply.json()).credentials.length > 0)`);
      if (!stored && !starting) await press("Create passkey");
      return stored;
    }, "the server did not store the passkey");
    const { credentials } = await send("WebAuthn.getCredentials", { authenticatorId });
    if (!credentials[0]?.isResidentCredential) throw new Error("the passkey is not discoverable");
  },
  // Without an e-mail address: the passkey alone names the account.
  async passkey() {
    await signOut();
    await open("/login");
    await press("Use passkey");
    await until(signedIn, "passkey sign-in failed");
  },
  async "wrong-password"() {
    await passwordForm();
    await fill({ email, password: `${password}x` });
    await press("Continue with password");
    await until(() => says("Unable to complete secure login."), "no refusal was shown");
    if (await signedIn()) throw new Error("a wrong password was accepted");
  },
  async "ask-reset"() {
    await signOut();
    await open("/forgot-password");
    await fill({ forgot_email: email });
    await press("Send reset link");
    await until(() => says("If that email belongs to"), "the request was not taken");
  },
  async reset() {
    await open(await mailed("/reset-password", "Reset your Permesi password"));
    const next = `Synthetic!${randomUUID()}`;
    await until(() => evaluate(`document.querySelectorAll('input[type="password"]').length === 2`), "no reset form");
    for (const index of [0, 1]) {
      await evaluate(`document.querySelectorAll('input[type="password"]')[${index}].focus()`);
      await send("Input.insertText", { text: next });
    }
    await evaluate(`document.querySelector('form button[type="submit"]').click()`);
    await until(() => says("Password updated."), "the password was not changed");
    password = next;
  },
};

try {
  console.log("ok");
  for await (const step of createInterface({ input: process.stdin })) {
    try { await steps[step](); console.log("ok"); }
    catch (error) {
      if (process.env.REHEARSAL_SHOT) {
        const { data } = await send("Page.captureScreenshot");
        (await import("node:fs")).writeFileSync(resolve(root, "failed.png"), Buffer.from(data, "base64"));
      }
      console.log(`${step}: ${error.message}`);
    }
  }
} finally { await browser.close(); }
