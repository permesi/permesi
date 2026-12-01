import assert from "node:assert/strict";
import test from "node:test";
import { pageNetworkActivity } from "./email-fixture-chromium.mjs";

test("disposal waits for a late request and its terminal network event", () => {
  const page = pageNetworkActivity();
  const closesAt = 1000;
  const event = (name, id, time) => page.observe(name, { requestId: id }, time);
  assert.equal(page.idle(closesAt, closesAt), false);
  event("Network.requestWillBeSent", "late", closesAt + 300);
  event("Network.loadingFinished", "unrelated", closesAt + 310);
  assert.equal(page.idle(closesAt, closesAt + 1500), false);
  event("Network.loadingFailed", "late", closesAt + 1550);
  assert.equal(page.idle(closesAt, closesAt + 1551), false);
  assert.equal(page.idle(closesAt, closesAt + 2100), true);
});
