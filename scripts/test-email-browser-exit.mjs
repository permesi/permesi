// Exercise the real namespace and relay when the browser exits before acknowledging CDP.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "./email-fixture-chromium.mjs";

async function bounded(work, label) {
  const timer = new AbortController();
  try {
    return await Promise.race([work, delay(3000, null, { signal: timer.signal }).then(() => { throw Error(label); })]);
  } finally { timer.abort(); }
}

test("an early Chromium exit releases its CDP descriptors and reaps its relay", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "cdp-"));
  const tmp = path.join(root, "tmp");
  for (const dir of ["bin", "home", "tmp"]) fs.mkdirSync(path.join(root, dir), { mode: 0o700 });
  const write = (name, body) => fs.writeFileSync(path.join(root, "bin", name),
    "#!/bin/sh\nset -eu\n" + body + "\n", { mode: 0o700 });
  write("socat", `
    if [ -e /proc/self/fd/3 ] || [ -e /proc/self/fd/4 ]; then touch inherited-cdp; fi
    read -r pid rest < /proc/self/stat
    echo "$pid" > relay-pid
    exec /usr/bin/socat "$@"
  `);
  write("chromium", 'for i in $(seq 1 600); do [ ! -e exit-browser ] || break; sleep .01; done; exit 1');
  const originalPath = process.env.PATH;
  process.env.PATH = path.join(root, "bin") + path.delimiter + originalPath;
  let relay;
  const ownsRelay = () => {
    if (!relay) return false;
    try {
      return fs.readlinkSync(`/proc/${relay}/cwd`) === tmp &&
        fs.readFileSync(`/proc/${relay}/cmdline`).includes(path.join(root, "edge.sock"));
    } catch (error) { if (error.code !== "ENOENT") throw error; return false; }
  };
  try {
    const browser = await chromium({ root, port: 8443, bounded });
    const deadline = performance.now() + 3000;
    while (!ownsRelay()) {
      assert.ok(performance.now() < deadline, "Owned relay failed to start.");
      await delay(10);
      if (fs.existsSync(path.join(tmp, "relay-pid"))) relay = Number(fs.readFileSync(path.join(tmp, "relay-pid")));
    }
    fs.writeFileSync(path.join(tmp, "exit-browser"), "");
    // Wait for the unexpected exit through the real CDP pipe. No browser handles this command.
    await assert.rejects(browser.send("Browser.getVersion"), /Browser (command channel closed|exited)/);
    try { await browser.close(); } catch (error) { assert.match(error.message, /Browser (command channel closed|exited)/); }
    assert.equal(ownsRelay(), false, "relay survived early browser exit");
    assert.equal(fs.existsSync(path.join(tmp, "inherited-cdp")), false, "relay inherited browser CDP");
  } finally {
    fs.writeFileSync(path.join(tmp, "exit-browser"), "");
    process.env.PATH = originalPath;
    if (ownsRelay()) process.kill(relay, "SIGTERM");
    fs.rmSync(root, { recursive: true });
  }
});
