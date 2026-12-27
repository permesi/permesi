// Owns the loopback-only Chromium namespace and its private CDP pipe.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { connect, createServer } from "node:net";
import { resolve } from "node:path";

// Track only opaque browser IDs and timing. A paused subresource can be in flight
// before its Fetch event reaches the process. Disposing its context then loses
// the acknowledgement even though interception selected the right action.
export function pageNetworkActivity() {
  const active = new Map();
  let changedAt = 0;
  return {
    observe(method, event, now) {
      if (method === "Network.requestWillBeSent") {
        active.set(event.requestId, { frame: event.frameId, loader: event.loaderId });
      } else if (method === "Network.loadingFinished" || method === "Network.loadingFailed") {
        active.delete(event.requestId);
      } else if (method === "Page.frameNavigated") {
        // Chromium can abandon subresources of the old document without another
        // Network event. The new document and sibling frames still own their requests.
        for (const [id, request] of active) {
          if (request.frame === event.frame.id && request.loader !== event.frame.loaderId) active.delete(id);
        }
      } else {
        return;
      }
      changedAt = now;
    },
    // Match the half-second quiet window of Chromium's network-idle condition.
    idle(closeStartedAt, now) {
      return !active.size && now - Math.max(closeStartedAt, changedAt) >= 500;
    },
  };
}

export async function chromium({ root, port, bounded, detached = true, flags = [] }) {
  // No external network interface exists in the browser namespace. A filesystem
  // socket bridges only the owned HTTPS edge; it is not a proxy to arbitrary destinations.
  const tunnel = resolve(root, "edge.sock");
  const sockets = new Set();
  const bridge = createServer(browser => {
    const edge = connect(port, "127.0.0.1");
    for (const socket of [browser, edge]) {
      sockets.add(socket);
      socket.on("error", () => { browser.destroy(); edge.destroy(); });
      socket.on("close", () => sockets.delete(socket));
    }
    browser.pipe(edge).pipe(browser);
  });
  bridge.listen(tunnel);
  await bounded(once(bridge, "listening"), "Browser bridge startup deadline.");
  // Chromium owns this PID namespace. Its exit reaps the relay and every fork,
  // including when startup dies before the controller can send Browser.close.
  const child = spawn("unshare", ["-Urnp", "--kill-child", "--", "bash", "-ec", `
    ip link set lo up
    test "$(ip -o link show | wc -l)" -eq 1
    test -z "$(ip -4 route show)$(ip -6 route show)"
    socat TCP4-LISTEN:$3,bind=127.0.0.1,reuseaddr,fork "UNIX-CONNECT:$1" 3>&- 4>&- &
    exec chromium --headless --no-sandbox --disable-dev-shm-usage --disable-background-networking \
      --dns-prefetch-disable --disable-preconnect --disable-features=Prerender2,SpeculationRulesPrefetch \
      --no-first-run --remote-debugging-pipe "--user-data-dir=$2" "\${@:4}" about:blank
  `, "owned-browser", tunnel, resolve(root, "profile"), String(port), ...flags], {
    // Chromium's ProcessSingleton creates an AF_UNIX socket under TMPDIR. Give it
    // a short route to the same private directory, not the host's shared /tmp.
    cwd: resolve(root, "tmp"),
    env: { PATH: process.env.PATH, HOME: resolve(root, "home"), TMPDIR: "/proc/self/cwd" },
    stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"], detached,
  });
  const exited = new Promise(done => child.once("close", done));
  const pending = new Map();
  let sequence = 0;
  let buffer = "";
  let listener = () => {};
  child.stdio[4].setEncoding("utf8").on("data", chunk => {
    buffer += chunk;
    if (buffer.length > 4 * 1024 * 1024) { child.kill(); return; }
    for (let offset; (offset = buffer.indexOf("\0")) >= 0;) {
      let message;
      try { message = JSON.parse(buffer.slice(0, offset)); }
      catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
        child.kill(); return;
      }
      buffer = buffer.slice(offset + 1);
      if (!message.id) { listener(message); continue; }
      const callback = pending.get(message.id);
      pending.delete(message.id);
      if (callback) message.error ? callback.reject(new Error(`${callback.method} failed.`)) : callback.resolve(message.result);
    }
  });
  const broken = () => {
    for (const { reject } of pending.values()) reject(new Error("Browser command channel closed."));
    pending.clear();
  };
  child.on("error", broken);
  child.once("exit", broken);
  child.stdio[3].on("error", broken);
  child.stdio[4].on("error", broken);
  const send = (method, params, sessionId) => bounded(new Promise((accept, reject) => {
    const id = ++sequence;
    if (child.exitCode !== null || child.signalCode !== null) { reject(new Error("Browser exited.")); return; }
    pending.set(id, { resolve: accept, reject, method });
    child.stdio[3].write(`${JSON.stringify({ id, method, params, sessionId })}\0`, error => {
      if (error) { pending.delete(id); reject(new Error("Browser command channel closed.")); }
    });
  }), `Browser command deadline: ${method}`);
  return {
    send, listen: next => { listener = next; },
    async close() {
      try { await Promise.race([send("Browser.close"), exited]); } finally {
        sockets.forEach(socket => socket.destroy());
        bridge.close();
        if (child.pid !== undefined && child.exitCode === null && child.signalCode === null) {
          if (detached) {
            try { process.kill(-child.pid, "SIGTERM"); } catch (error) {
              if (!(error instanceof Error && error.code === "ESRCH")) throw error;
            }
          } else child.kill("SIGTERM");
        }
        await bounded(exited, "Browser teardown deadline.");
      }
    },
  };
}
