import { S, $ } from "./state.js";
import { esc, formatBytes, signalLevel, fmtTime, b64u, passkeySupport, pkErrMsg } from "./util.js";
import { api, setToken } from "./api.js";
import { toast, openModal, closeModal, confirmDialog, withBusy, applyTheme, initTheme } from "./ui.js";
import { powerLabel } from "./logic.js";

import { refreshOverview } from "./poll.js";

// ---------- 设备详情抽屉 ----------
export const INFO_FIELDS = [
  ["hN", "设备名称"],
  ["SN", "序列号"],
  ["mD", "型号"],
  ["mT", "设备类型"],
  ["wN", "WiFi 名称"],
  ["wI", "设备 IP", null, true],
  ["wM", "MAC 地址", null, true],
  ["mF", "闪存大小", (v) => formatBytes(v)],
  ["fV", "固件版本"],
  ["fU", "固件日期"],
  ["hV", "硬件版本"],
  ["hU", "硬件日期"],
];

export function openDrawer(id) {
  if (S.currentId && S.currentId !== id) stopProgressPoll();
  S.currentId = id;
  const item = S.overview.find((x) => x.device.id === id);
  if (!item) return;
  renderDrawer(item);
  $("#drawer").classList.add("open");
  $("#drawer-mask").classList.remove("hidden");
  // 打开时拉取一次最新数据
  refreshOverview(false);
}

export function closeDrawer() {
  S.currentId = null;
  stopProgressPoll();
  $("#drawer").classList.remove("open");
  $("#drawer-mask").classList.add("hidden");
  const content = $("#drawer-content");
  if (content) content.innerHTML = "";
}
$("#drawer-mask").addEventListener("click", closeDrawer);

export function badgesHTML(item) {
  const info = item.info || {};
  const status = item.status || {};
  const state = item.deviceState || {};
  const out = [];
  out.push(item.online
    ? `<span class="badge ok"><svg class="icon"><use href="#i-check"/></svg>设备在线</span>`
    : `<span class="badge err">设备离线</span>`);
  if (item.online) {
    const oL = info.oL !== undefined ? info.oL : status.oL;
    out.push(oL ? `<span class="badge ok"><svg class="icon"><use href="#i-wifi"/></svg>已联网</span>`
                : `<span class="badge warn"><svg class="icon"><use href="#i-wifi"/></svg>未联网</span>`);
    if (status.pE === true) out.push(`<span class="badge err">WiFi 密码错误</span>`);
    if (status.wP === false) out.push(`<span class="badge warn">未配网</span>`);
    if (item.deviceState) {
      out.push(typeof state.pW !== "boolean"
        ? `<span class="badge warn"><svg class="icon"><use href="#i-monitor"/></svg>电源状态未知</span>`
        : state.pW === true
        ? `<span class="badge ok"><svg class="icon"><use href="#i-monitor"/></svg>主机已开机</span>`
        : `<span class="badge"><svg class="icon"><use href="#i-monitor"/></svg>主机已关机</span>`);
      if (typeof state.tP === "number") {
        out.push(`<span class="badge"><svg class="icon"><use href="#i-thermometer"/></svg>${esc(state.tP)} °C</span>`);
      }
    }
  }
  return out.join("");
}

export function kvHTML(item) {
  const info = item.info || {};
  if (!item.info) {
    return `<div class="card-err">${esc(item.error || "无法获取设备信息")}</div>`;
  }
  return `<div class="kv">` + INFO_FIELDS.map(([key, label, fmt, mono]) => {
    let v = info[key];
    v = fmt ? fmt(v) : (v === undefined || v === "" ? "-" : String(v));
    return `<div class="item"><div class="k">${label}</div><div class="v${mono ? " mono" : ""}" title="${esc(v)}">${esc(v)}</div></div>`;
  }).join("") + `</div>`;
}

export function renderDrawer(item) {
  const d = item.device;
  S.drawerSnap = { b: badgesHTML(item), k: kvHTML(item) };
  $("#drawer-content").innerHTML = `
  <div class="drawer-head">
    <span class="dev-avatar"><svg class="icon"><use href="#i-chip"/></svg></span>
    <div class="card-title">
      <b>${esc(d.name)}</b>
      <span>${esc(d.addr)}</span>
    </div>
    <button class="btn-icon" data-act="drawer-refresh" title="刷新"><svg class="icon"><use href="#i-restart"/></svg></button>
    <button class="btn-icon" data-act="drawer-close" title="关闭"><svg class="icon"><use href="#i-x"/></svg></button>
  </div>
  <div class="drawer-body">

    <div id="d-badges" style="display:flex;gap:8px;flex-wrap:wrap">${badgesHTML(item)}</div>

    <div class="section">
      <div class="section-head"><h4><svg class="icon"><use href="#i-info"/></svg>设备信息</h4></div>
      <div id="d-kv">${kvHTML(item)}</div>
    </div>

    <div class="section">
      <div class="section-head"><h4><svg class="icon"><use href="#i-power"/></svg>电源控制</h4></div>
      <div class="ctrl-grid">
        <button class="btn btn-success" data-act="power-on" data-id="${d.id}"><svg class="icon"><use href="#i-power"/></svg>开机</button>
        <button class="btn" data-act="power-off" data-id="${d.id}"><svg class="icon"><use href="#i-power"/></svg>关机</button>
        <button class="btn" data-act="sleep" data-id="${d.id}"><svg class="icon"><use href="#i-moon"/></svg>睡眠</button>
        <button class="btn" data-act="ssh-test" data-id="${d.id}" ${d.sshReady ? "" : "disabled"}><svg class="icon"><use href="#i-check"/></svg>测试 SSH</button>
        <button class="btn" data-act="dev-restart" data-id="${d.id}"><svg class="icon"><use href="#i-restart"/></svg>重启开机卡</button>
        <button class="btn btn-warn" data-act="force-shutdown" data-id="${d.id}"><svg class="icon"><use href="#i-bolt"/></svg>强制关机</button>
      </div>
      <p class="note">${d.sshReady
        ? "关机由路由器向主机发送写死的 Windows 正常关机指令,浏览器不会直连 SSH,也不能传入命令。睡眠仍走开机卡短按电源键。"
        : "尚未配置主机 SSH 时,关机仍走开机卡短按电源键。可在编辑设备中填写主机地址和自定义用户名;已配置公钥时不必填密码。"}</p>
      <p class="note">强制关机相当于长按主机电源键,可能导致数据丢失</p>
    </div>

    <div class="section">
      <div class="section-head"><h4><svg class="icon"><use href="#i-gear"/></svg>开关设置</h4></div>
      <div class="toggle-row">
        <div class="t-label">
          <svg class="icon"><use href="#i-bolt"/></svg>
          <div><div class="t-title">来电自启动</div><div class="t-sub">通电后自动开机</div></div>
        </div>
        <label class="switch"><input type="checkbox" id="tg-autostart" ${item.deviceState && item.deviceState.aS ? "checked" : ""}><span class="slider"></span></label>
      </div>
      <div class="toggle-row">
        <div class="t-label">
          <svg class="icon"><use href="#i-shield"/></svg>
          <div><div class="t-title">童锁</div><div class="t-sub">锁定设备实体按键</div></div>
        </div>
        <label class="switch"><input type="checkbox" id="tg-childlock" ${item.deviceState && item.deviceState.cL ? "checked" : ""}><span class="slider"></span></label>
      </div>
      <p class="note">开关状态由设备实时返回</p>
    </div>

    <div class="section">
      <div class="section-head">
        <h4><svg class="icon"><use href="#i-wifi"/></svg>WiFi 设置</h4>
        <button class="btn btn-sm btn-ghost" data-act="wifi-scan" data-id="${d.id}">扫描附近 WiFi</button>
      </div>
      <div id="wifi-list-box"></div>
      <form id="wifi-form" autocomplete="off" style="margin-top:12px">
        <div class="field"><label>WiFi 名称 (SSID)</label><input id="wifi-ssid" required placeholder="选择上方扫描结果或手动输入"></div>
        <div class="field"><label>WiFi 密码</label><input id="wifi-pass" type="password" placeholder="留空表示开放网络"></div>
        <button type="submit" class="btn btn-primary btn-block" id="wifi-save">保存 WiFi 配置</button>
      </form>
      <p class="note">修改 WiFi 后设备将重新联网,若 IP 变化请在"编辑设备"中更新地址</p>
    </div>

    <div class="section">
      <div class="section-head">
        <h4><svg class="icon"><use href="#i-download"/></svg>固件更新</h4>
        <span class="muted" style="font-size:12px">当前版本 ${esc((item.info && item.info.fV) || "-")}</span>
      </div>
      <div class="ctrl-grid">
        <button class="btn" data-act="check-update" data-id="${d.id}">检查更新</button>
        <button class="btn btn-primary" data-act="firmware-update" data-id="${d.id}">执行更新</button>
      </div>
      <div class="progress-row hidden" id="fw-progress-row">
        <div class="progress"><i id="fw-progress-bar"></i></div>
        <span class="pct" id="fw-progress-pct">0%</span>
      </div>
    </div>

    <div class="section danger">
      <div class="section-head"><h4><svg class="icon"><use href="#i-alert"/></svg>设备管理</h4></div>
      <div class="ctrl-grid">
        <button class="btn" data-act="dev-edit" data-id="${d.id}"><svg class="icon"><use href="#i-edit"/></svg>编辑设备</button>
        <button class="btn" data-act="dev-test" data-id="${d.id}"><svg class="icon"><use href="#i-check"/></svg>测试连接</button>
        <button class="btn btn-outline-danger" data-act="factory-reset" data-id="${d.id}"><svg class="icon"><use href="#i-alert"/></svg>恢复出厂设置</button>
        <button class="btn btn-outline-danger" data-act="dev-delete" data-id="${d.id}"><svg class="icon"><use href="#i-trash"/></svg>删除设备</button>
      </div>
    </div>
  </div>`;

  // 开关事件
  $("#tg-autostart").addEventListener("change", (e) => setFlag(d.id, "autostart", e.target));
  $("#tg-childlock").addEventListener("change", (e) => setFlag(d.id, "childlock", e.target));

  // WiFi 表单
  $("#wifi-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const ssid = $("#wifi-ssid").value.trim();
    const ok = await confirmDialog({
      title: "修改设备 WiFi",
      text: `确定将设备 WiFi 切换到「${ssid}」吗?配置错误可能导致设备离线。`,
      confirmText: "确认修改",
    });
    if (!ok) return;
    await withBusy($("#wifi-save"), async () => {
      try {
        const res = await api(`/api/devices/${d.id}/wifi`, { method: "POST", body: { ssid, password: $("#wifi-pass").value } });
        toast((res && res.message) || "WiFi 配置已下发", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });
  });

  // 若固件正在升级,恢复进度轮询
  if (item.info && typeof item.info.fG === "number" && item.info.fG > 0 && item.info.fG < 100) {
    startProgressPoll(d.id);
  }
}

// 轮询时仅更新动态数据,且内容无变化时不动 DOM,避免闪烁和打断表单输入
export function updateDrawerLive(item) {
  const badges = $("#d-badges");
  const kv = $("#d-kv");
  const bh = badgesHTML(item);
  const kh = kvHTML(item);
  if (badges && S.drawerSnap.b !== bh) { badges.innerHTML = bh; S.drawerSnap.b = bh; }
  if (kv && S.drawerSnap.k !== kh) { kv.innerHTML = kh; S.drawerSnap.k = kh; }
  const state = item.deviceState;
  const autoStart = $("#tg-autostart");
  const childLock = $("#tg-childlock");
  if (state && autoStart && !autoStart.disabled) autoStart.checked = state.aS === true;
  if (state && childLock && !childLock.disabled) childLock.checked = state.cL === true;
}

// ---------- 设备操作 ----------
export async function setFlag(id, kind, inputEl) {
  const state = inputEl.checked;
  inputEl.disabled = true;
  try {
    await api(`/api/devices/${id}/${kind}`, { method: "POST", body: { state } });
    toast(`${kind === "autostart" ? "来电自启动" : "童锁"}已${state ? "开启" : "关闭"}`, "success");
  } catch (err) {
    inputEl.checked = !state; // 失败回滚
    toast(err.message, "error");
  } finally {
    inputEl.disabled = false;
  }
}

export async function doPower(id, on, btn) {
  await withBusy(btn, async () => {
    try {
      const res = await api(`/api/devices/${id}/power`, { method: "POST", body: { state: on } });
      toast((res && res.message) || "指令已发送", "success");
      setTimeout(() => refreshOverview(false), 800);
    } catch (err) {
      toast(err.message, "error");
    }
  });
}

// 固件升级进度
export function startProgressPoll(id) {
  stopProgressPoll();
  const row = $("#fw-progress-row");
  if (row) row.classList.remove("hidden");
  S.progressTimer = setInterval(async () => {
    if (S.currentId !== id) {
      stopProgressPoll();
      return;
    }
    try {
      const res = await api(`/api/devices/${id}/update-progress`);
      if (S.currentId !== id) return;
      const p = parseInt(res.progress, 10) || 0;
      const bar = $("#fw-progress-bar"), pct = $("#fw-progress-pct");
      if (bar) bar.style.width = p + "%";
      if (pct) pct.textContent = p + "%";
      if (p >= 100) {
        stopProgressPoll();
        toast("固件更新完成", "success");
        refreshOverview(false);
      }
    } catch (err) {
      if (S.currentId !== id) return;
      stopProgressPoll();
      toast("获取更新进度失败: " + err.message, "error");
    }
  }, 1000);
}
export function stopProgressPoll() {
  if (S.progressTimer) { clearInterval(S.progressTimer); S.progressTimer = null; }
}

