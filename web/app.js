import { S, $ } from "./state.js";
import { esc, formatBytes, signalLevel, fmtTime, b64u, passkeySupport, pkErrMsg } from "./util.js";
import { api, setToken } from "./api.js";
import { toast, openModal, closeModal, confirmDialog, withBusy, applyTheme, initTheme } from "./ui.js";
import { powerLabel } from "./logic.js";

import { showAuth, showApp } from "./auth.js";
import { startPolling, stopPolling, refreshOverview } from "./poll.js";
import { renderGrid } from "./dashboard.js";
import { openDrawer, closeDrawer, updateDrawerLive, doPower, setFlag, startProgressPoll, stopProgressPoll } from "./drawer.js";
import { openSystemSettings } from "./settings.js";

// ---------- 添加 / 编辑设备 ----------
export function deviceModal(dev) {
  const isEdit = !!dev;
  openModal(`
    <h3>${isEdit ? "编辑设备" : "添加开机卡"}</h3>
    <p class="modal-sub">${isEdit ? "修改设备信息,保存后自动重新连接" : "填写局域网内 HA-WBC-2 开机卡的信息"}</p>
    <form id="dev-form">
      <div class="field">
        <label>设备名称</label>
        <input id="dev-name" required maxlength="30" placeholder="例如:客厅电脑" value="${isEdit ? esc(dev.name) : ""}">
      </div>
      <div class="field">
        <label>设备地址</label>
        <input id="dev-addr" required placeholder="例如:10.10.0.139" value="${isEdit ? esc(dev.addr) : ""}">
        <div class="hint">开机卡在局域网中的 IP 地址,可在其官方 App 或路由器中查看</div>
      </div>
      <div class="field">
        <label>WiFi 密码</label>
        <input id="dev-pass" type="password" ${isEdit ? "" : "required"} placeholder="${isEdit ? "留空表示不修改" : "开机卡所连 WiFi 的密码,用于登录设备"}">
        <div class="hint">设备使用所连 WiFi 的密码作为登录凭证</div>
      </div>
      <div class="field">
        <label>主机地址</label>
        <input id="dev-host" placeholder="例如:192.168.123.2" value="${isEdit ? esc(dev.hostAddr || "") : ""}">
        <div class="hint">Windows 主机的局域网 IP。安全关机由路由器发起,不经过浏览器直连</div>
      </div>
      <div class="field">
        <label>SSH 用户名</label>
        <input id="dev-ssh-user" maxlength="32" placeholder="例如:windows-user" value="${isEdit ? esc(dev.sshUser || "") : ""}">
        <div class="hint">可自定义,保存后由路由器使用该用户名登录主机</div>
      </div>
      <div class="field">
        <label>SSH 密码</label>
        <input id="dev-ssh-pass" type="password" placeholder="${isEdit ? "留空表示不修改;已配置公钥可留空" : "已配置公钥可留空"}">
        <div class="hint">已配置公钥登录时不必填写。密码仅保存在控制台,不会回传给浏览器。也可留空主机地址以关闭安全关机</div>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="dev-cancel">取消</button>
        <button type="submit" class="btn btn-primary" id="dev-save">${isEdit ? "保存" : "添加并连接"}</button>
      </div>
    </form>`);
  $("#dev-cancel").onclick = closeModal;
  $("#dev-form").onsubmit = async (e) => {
    e.preventDefault();
    const body = {
      name: $("#dev-name").value.trim(),
      addr: $("#dev-addr").value.trim(),
      password: $("#dev-pass").value,
      hostAddr: $("#dev-host").value.trim(),
      sshUser: $("#dev-ssh-user").value.trim(),
      sshPassword: $("#dev-ssh-pass").value,
    };
    await withBusy($("#dev-save"), async () => {
      try {
        let saved;
        if (isEdit) {
          saved = await api(`/api/devices/${dev.id}`, { method: "PUT", body });
        } else {
          saved = await api("/api/devices", { method: "POST", body });
        }
        closeModal();
        toast(isEdit ? "设备已更新" : "设备已添加", "success");
        // 自动测试连通性
        try {
          await api(`/api/devices/${saved.id}/test`, { method: "POST" });
          toast("设备连接成功", "success");
        } catch (err) {
          toast("设备已保存,但连接失败: " + err.message, "error");
        }
        await refreshOverview(false);
      } catch (err) {
        toast(err.message, "error");
      }
    });
  };
  setTimeout(() => $("#dev-name").focus(), 60);
}

$("#btn-add").addEventListener("click", () => deviceModal(null));
$("#btn-add-empty").addEventListener("click", () => deviceModal(null));

// ---------- 全局动作分发 ----------
document.addEventListener("click", async (e) => {
  const el = e.target.closest("[data-act]");
  if (!el) return;
  const act = el.dataset.act;
  const id = el.dataset.id;
  const item = id ? S.overview.find((x) => x.device.id === id) : null;
  const dev = item ? item.device : null;

  switch (act) {
    case "open":
      openDrawer(id);
      break;
    case "drawer-close":
      closeDrawer();
      break;
    case "drawer-refresh":
      await withBusy(el, () => refreshOverview(false));
      toast("已刷新", "success");
      break;

    case "power-on":
      doPower(id, true, el);
      break;
    case "power-off": {
      const sshReady = !!(dev && dev.sshReady);
      const ok = await confirmDialog({
        title: "关机确认",
        text: sshReady
          ? `确定通过路由器向「${dev ? dev.name : ""}」发送 Windows 正常关机指令吗?`
          : `确定要关闭「${dev ? dev.name : ""}」的主机吗?`,
        confirmText: "关机",
      });
      if (ok) doPower(id, false, el);
      break;
    }
    case "sleep": {
      const ok = await confirmDialog({ title: "睡眠确认", text: `将对「${dev ? dev.name : ""}」短按电源键。若系统电源键设为睡眠,主机将进入睡眠。`, confirmText: "睡眠", danger: false });
      if (!ok) break;
      await withBusy(el, async () => {
        try {
          const res = await api(`/api/devices/${id}/sleep`, { method: "POST" });
          toast((res && res.message) || "已发送睡眠指令", "success");
          setTimeout(() => refreshOverview(false), 800);
        } catch (err) { toast(err.message, "error"); }
      });
      break;
    }
    case "ssh-test": {
      await withBusy(el, async () => {
        try {
          const res = await api(`/api/devices/${id}/ssh-test`, { method: "POST" });
          toast((res && res.message) || "SSH 连接正常", "success");
        } catch (err) { toast(err.message, "error"); }
      });
      break;
    }
    case "dev-restart": {
      const ok = await confirmDialog({ title: "重启开机卡", text: "重启期间设备将短暂离线,确定继续吗?", confirmText: "重启", danger: false });
      if (!ok) break;
      await withBusy(el, async () => {
        try {
          const res = await api(`/api/devices/${id}/restart`, { method: "POST" });
          toast((res && res.message) || "重启指令已发送", "success");
        } catch (err) { toast(err.message, "error"); }
      });
      break;
    }
    case "force-shutdown": {
      const ok = await confirmDialog({ title: "强制关机", text: "相当于长按电源键,未保存的数据将丢失!确定强制关机吗?", confirmText: "强制关机" });
      if (!ok) break;
      await withBusy(el, async () => {
        try {
          const res = await api(`/api/devices/${id}/force-shutdown`, { method: "POST" });
          toast((res && res.message) || "已发送强制关机指令", "success");
          setTimeout(() => refreshOverview(false), 800);
        } catch (err) { toast(err.message, "error"); }
      });
      break;
    }

    case "wifi-scan": {
      const box = $("#wifi-list-box");
      box.innerHTML = `<div class="skeleton" style="height:120px;margin-top:10px"></div>`;
      await withBusy(el, async () => {
        try {
          const res = await api(`/api/devices/${id}/wifi-list`);
          const list = (res && res.list) || [];
          if (!list.length) {
            box.innerHTML = `<p class="note">未扫描到 WiFi</p>`;
            return;
          }
          list.sort((a, b) => (b.r || -99) - (a.r || -99));
          box.innerHTML = `<div class="wifi-list">` + list.map((w) => `
            <div class="wifi-item" data-ssid="${esc(w.s)}">
              <div class="w-name"><svg class="icon"><use href="#i-wifi"/></svg><span>${esc(w.s)}</span></div>
              <div class="w-meta">
                <span>${w.r} dBm</span>
                <span class="bars" data-level="${signalLevel(w.r)}"><i></i><i></i><i></i><i></i></span>
              </div>
            </div>`).join("") + `</div>`;
          box.querySelectorAll(".wifi-item").forEach((n) => {
            n.addEventListener("click", () => {
              box.querySelectorAll(".wifi-item").forEach((m) => m.classList.remove("selected"));
              n.classList.add("selected");
              $("#wifi-ssid").value = n.dataset.ssid;
              $("#wifi-pass").focus();
            });
          });
        } catch (err) {
          box.innerHTML = "";
          toast(err.message, "error");
        }
      });
      break;
    }

    case "check-update":
      await withBusy(el, async () => {
        try {
          const res = await api(`/api/devices/${id}/check-update?fs_version=1.0.3`);
          toast(res && res.latest ? (res.message || "已经是最新版本") : "已完成更新检查", "success");
        } catch (err) { toast(err.message, "error"); }
      });
      break;
    case "firmware-update": {
      const ok = await confirmDialog({ title: "固件更新", text: "更新期间请勿断开设备电源。确定开始更新固件吗?", confirmText: "开始更新", danger: false });
      if (!ok) break;
      await withBusy(el, async () => {
        try {
          await api(`/api/devices/${id}/firmware-update`, { method: "POST" });
          toast("固件更新已开始", "success");
          startProgressPoll(id);
        } catch (err) { toast(err.message, "error"); }
      });
      break;
    }

    case "dev-test":
      await withBusy(el, async () => {
        try {
          await api(`/api/devices/${id}/test`, { method: "POST" });
          toast("设备连接正常,登录成功", "success");
          refreshOverview(false);
        } catch (err) { toast(err.message, "error"); }
      });
      break;
    case "dev-edit":
      if (dev) deviceModal(dev);
      break;
    case "factory-reset": {
      const ok = await confirmDialog({ title: "恢复出厂设置", text: `设备「${dev ? dev.name : ""}」的所有配置(包括配网信息)将被清除!确定继续吗?`, confirmText: "恢复出厂" });
      if (!ok) break;
      await withBusy(el, async () => {
        try {
          const res = await api(`/api/devices/${id}/factory-reset`, { method: "POST" });
          toast((res && res.message) || "已恢复出厂设置", "success");
          refreshOverview(false);
        } catch (err) { toast(err.message, "error"); }
      });
      break;
    }
    case "dev-delete": {
      const ok = await confirmDialog({ title: "删除设备", text: `确定从控制台删除「${dev ? dev.name : ""}」吗?仅移除记录,不影响设备本身。`, confirmText: "删除" });
      if (!ok) break;
      try {
        await api(`/api/devices/${id}`, { method: "DELETE" });
        toast("设备已删除", "success");
        closeDrawer();
        refreshOverview(false);
      } catch (err) { toast(err.message, "error"); }
      break;
    }
  }
});

// ---------- 启动 ----------
export async function boot() {
  initTheme();
  try {
    const st = await api("/api/state", { keepSession: true });
    S.passkeys = st.passkeys || 0;
    S.rpId = st.rpId || "";
    if (!st.initialized) showAuth("setup");
    else if (st.authed) showApp();
    else showAuth("login");
  } catch (err) {
    toast(err.message, "error");
    showAuth("login");
  }
}
$("#btn-theme").addEventListener("click", () => {
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
});
boot();
