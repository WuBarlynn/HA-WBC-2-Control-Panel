import { S, $ } from "./state.js";
import { esc, formatBytes, signalLevel, fmtTime, b64u, passkeySupport, pkErrMsg } from "./util.js";
import { api, setToken } from "./api.js";
import { toast, openModal, closeModal, confirmDialog, withBusy, applyTheme, initTheme } from "./ui.js";
import { powerLabel } from "./logic.js";
// ---------- 仪表盘渲染 ----------
export function cardInnerHTML(item) {
  const d = item.device;
  const info = item.info || {};
  const state = item.deviceState || {};
  const powerKnown = typeof state.pW === "boolean";
  const powerOn = state.pW === true;
  const powerBadge = item.reachability === "unknown"
    ? `<span class="badge warn">状态未知</span>`
    : !item.online
    ? `<span class="badge">离线</span>`
    : item.deviceState
      ? (!powerKnown
          ? `<span class="badge warn"><svg class="icon"><use href="#i-monitor"/></svg>电源状态未知</span>`
          : powerOn
          ? `<span class="badge ok"><svg class="icon"><use href="#i-monitor"/></svg>主机已开机</span>`
          : `<span class="badge"><svg class="icon"><use href="#i-monitor"/></svg>主机已关机</span>`)
      : `<span class="badge warn">状态获取失败</span>`;
  return `
      <div class="card-head">
        <span class="dev-avatar"><svg class="icon"><use href="#i-chip"/></svg></span>
        <div class="card-title">
          <b>${esc(d.name)}</b>
          <span>${esc(d.addr)}</span>
        </div>
        <span class="dot ${item.online ? "on" : "off"}" title="${item.reachability === "unknown" ? "未知" : item.online ? "在线" : "离线"}"></span>
      </div>
      <div class="card-body">
        ${item.observedAt ? `<div class="card-row"><span class="k">上次成功</span><span class="v">${esc(fmtTime(item.observedAt) || "未知")}</span></div>` : ""}
        <div class="card-rows">
          <div class="card-row"><span class="k"><svg class="icon"><use href="#i-monitor"/></svg>电源状态</span><span class="v">${powerBadge}</span></div>
          <div class="card-row"><span class="k"><svg class="icon"><use href="#i-thermometer"/></svg>设备温度</span><span class="v">${typeof state.tP === "number" ? esc(state.tP) + " °C" : "-"}</span></div>
          <div class="card-row"><span class="k"><svg class="icon"><use href="#i-bolt"/></svg>来电自启</span><span class="v">${state.aS === true ? "已开启" : state.aS === false ? "已关闭" : "-"}</span></div>
          <div class="card-row"><span class="k"><svg class="icon"><use href="#i-shield"/></svg>童锁</span><span class="v">${state.cL === true ? "已开启" : state.cL === false ? "已关闭" : "-"}</span></div>
          <div class="card-row"><span class="k"><svg class="icon"><use href="#i-wifi"/></svg>WiFi</span><span class="v">${esc(info.wN || "-")}</span></div>
          <div class="card-row"><span class="k"><svg class="icon"><use href="#i-download"/></svg>固件版本</span><span class="v">${esc((item.status && item.status.fV) || info.fV || "-")}</span></div>
        </div>
        ${item.error ? `<div class="card-err">${esc(item.error)}</div>` : ""}
      </div>
      <div class="card-foot">
        <button class="btn btn-sm btn-success" data-act="power-on" data-id="${d.id}" ${!item.online ? "disabled" : ""}><svg class="icon"><use href="#i-power"/></svg>开机</button>
        <button class="btn btn-sm" data-act="power-off" data-id="${d.id}" ${!item.online && !d.sshReady ? "disabled" : ""}><svg class="icon"><use href="#i-power"/></svg>关机</button>
        <button class="btn btn-sm btn-ghost" data-act="open" data-id="${d.id}">详情</button>
      </div>`;
}

// 差量渲染:设备集合不变时只更新有数据变化的卡片,避免整页闪烁
export function renderGrid() {
  const grid = $("#device-grid");
  const empty = $("#empty-state");
  const n = S.overview.length;
  const online = S.overview.filter((x) => x.online).length;
  $("#summary-line").textContent = n ? `共 ${n} 台设备 · ${online} 台在线 · ${n - online} 台离线` : "暂无设备";
  empty.classList.toggle("hidden", n > 0);
  grid.classList.toggle("hidden", n === 0);
  if (!n) { grid.innerHTML = ""; S.cardHTML.clear(); return; }

  const ids = S.overview.map((x) => x.device.id);
  const domIds = Array.from(grid.querySelectorAll(":scope > .card[data-id]")).map((c) => c.dataset.id);

  if (ids.join(",") !== domIds.join(",")) {
    // 设备增删或首次加载(骨架屏):整体重建
    S.cardHTML.clear();
    grid.innerHTML = S.overview.map((item) => {
      const inner = cardInnerHTML(item);
      S.cardHTML.set(item.device.id, inner);
      return `<div class="card" data-id="${item.device.id}">${inner}</div>`;
    }).join("");
    return;
  }

  for (const item of S.overview) {
    const id = item.device.id;
    const inner = cardInnerHTML(item);
    if (S.cardHTML.get(id) === inner) continue; // 数据无变化,不动 DOM
    const card = grid.querySelector(`:scope > .card[data-id="${id}"]`);
    if (card) card.innerHTML = inner;
    S.cardHTML.set(id, inner);
  }
}

