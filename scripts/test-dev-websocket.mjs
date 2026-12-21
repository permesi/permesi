import assert from "node:assert/strict";
import { test } from "node:test";

const origin = new URL(process.argv[2] ?? "https://permesi.localhost");
assert.equal(origin.protocol, "https:");
const endpoint = new URL("/.well-known/trunk/ws", origin);
endpoint.protocol = "wss:";

test("Trunk's dev WebSocket stays open past the HTTP idle timeout", { timeout: 75_000 }, async (t) => {
  const socket = new WebSocket(endpoint);
  const controller = new AbortController();
  let idleTimer;
  t.after(() => {
    clearTimeout(idleTimer);
    controller.abort();
    socket.close();
  });

  await new Promise((resolve, reject) => {
    const options = { once: true, signal: controller.signal };
    socket.addEventListener("error", () => reject(new Error("Trunk WebSocket failed")), options);
    socket.addEventListener("close", ({ code }) => {
      reject(new Error(`Trunk WebSocket closed before the idle check finished (${code})`));
    }, options);
    socket.addEventListener("open", () => {
      idleTimer = setTimeout(resolve, 65_000);
    }, options);
  });
  assert.equal(socket.readyState, WebSocket.OPEN);
});
