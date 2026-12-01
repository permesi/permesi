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

test("a replacement document retires only requests from the replaced frame and loader", () => {
  const page = pageNetworkActivity();
  function request(requestId, frameId, loaderId) {
    page.observe("Network.requestWillBeSent", { requestId, frameId, loaderId }, 10);
  }
  request("favicon", "main", "previous");
  request("new-document", "main", "current");
  request("child-resource", "child", "child-document");
  page.observe("Page.frameNavigated", { frame: { id: "main", loaderId: "current" } }, 20);
  assert.equal(page.idle(30, 1000), false);
  page.observe("Network.loadingFinished", { requestId: "new-document" }, 1000);
  assert.equal(page.idle(30, 2000), false);
  page.observe("Network.loadingFinished", { requestId: "child-resource" }, 2000);
  assert.equal(page.idle(30, 2600), true);
});
