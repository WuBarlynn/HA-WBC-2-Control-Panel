import test from "node:test";
import assert from "node:assert/strict";
import { powerLabel, shouldApplyOverview, nextPollAction } from "../../web/logic.js";

test("missing pW stays unknown", () => {
  assert.equal(powerLabel({ online: true, deviceState: { tP: 29 } }), "unknown");
  assert.equal(powerLabel({ online: true, deviceState: { pW: false } }), "off");
  assert.equal(powerLabel({ online: true, deviceState: { pW: true } }), "on");
  assert.equal(powerLabel({ online: false }), "offline");
  assert.equal(powerLabel({ reachability: "unknown", online: false }), "unknown");
});

test("stale overview sequence is ignored", () => {
  assert.equal(shouldApplyOverview(3, 3), true);
  assert.equal(shouldApplyOverview(2, 3), false);
});

test("poll scheduler coalesces and pauses", () => {
  assert.equal(nextPollAction({ hidden: true, inflight: false, pending: false, token: "t" }), "pause");
  assert.equal(nextPollAction({ hidden: false, inflight: true, pending: false, token: "t" }), "coalesce");
  assert.equal(nextPollAction({ hidden: false, inflight: false, pending: true, token: "t" }), "refresh");
  assert.equal(nextPollAction({ hidden: false, inflight: false, pending: false, token: "" }), "stop");
  assert.equal(nextPollAction({ hidden: false, inflight: false, pending: false, token: "t" }), "schedule");
});
