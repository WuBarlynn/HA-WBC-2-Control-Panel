import { S, $ } from "./state.js";
import { esc, formatBytes, signalLevel, fmtTime, b64u, passkeySupport, pkErrMsg } from "./util.js";
import { api, setToken } from "./api.js";
import { toast, openModal, closeModal, confirmDialog, withBusy, applyTheme, initTheme } from "./ui.js";
import { powerLabel } from "./logic.js";

import { renderGrid } from "./dashboard.js";
import { updateDrawerLive } from "./drawer.js";

// ---------- 总览轮询 ----------
export function startPolling() {
  stopPolling();
  scheduleNextPoll(0);
}
export function stopPolling() {
  if (S.pollTimer) { clearTimeout(S.pollTimer); S.pollTimer = null; }
  if (S.pollAbort) { S.pollAbort.abort(); S.pollAbort = null; }
  S.pollInflight = false;
  S.pollPending = false;
}
export function scheduleNextPoll(delay) {
  if (S.pollTimer) { clearTimeout(S.pollTimer); S.pollTimer = null; }
  S.pollTimer = setTimeout(() => {
    S.pollTimer = null;
    if (document.hidden) return;
    refreshOverview(false);
  }, delay);
}

export async function refreshOverview(showLoading, force) {
  if (S.pollInflight) {
    S.pollPending = true;
    return;
  }
  if (showLoading) {
    $("#device-grid").innerHTML = `
      <div class="skeleton" style="height:220px"></div>
      <div class="skeleton" style="height:220px"></div>
      <div class="skeleton" style="height:220px"></div>`;
  }
  const seq = ++S.pollSeq;
  const ac = new AbortController();
  S.pollAbort = ac;
  S.pollInflight = true;
  try {
    const path = force ? "/api/overview?refresh=1" : "/api/overview";
    const data = await api(path, { signal: ac.signal });
    if (seq !== S.pollSeq) return;
    S.overview = data;
  } catch (err) {
    if (err && err.name === "AbortError") return;
    if (seq !== S.pollSeq) return;
    if (showLoading) $("#device-grid").innerHTML = "";
    toast(err.message, "error");
    return;
  } finally {
    if (seq === S.pollSeq) {
      S.pollInflight = false;
      S.pollAbort = null;
    }
  }
  if (seq !== S.pollSeq) return;
  renderGrid();
  if (S.currentId) {
    const item = S.overview.find((x) => x.device.id === S.currentId);
    if (item) updateDrawerLive(item);
  }
  if (S.pollPending) {
    S.pollPending = false;
    refreshOverview(false, true);
    return;
  }
  if (!document.hidden && S.token) scheduleNextPoll(5000);
}

$("#btn-refresh").addEventListener("click", (e) => withBusy(e.currentTarget, () => refreshOverview(false, true)));
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    if (S.pollTimer) { clearTimeout(S.pollTimer); S.pollTimer = null; }
    return;
  }
  if (S.token) refreshOverview(false, true);
});
