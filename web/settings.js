import { S, $ } from "./state.js";
import { esc, formatBytes, signalLevel, fmtTime, b64u, passkeySupport, pkErrMsg } from "./util.js";
import { api, setToken } from "./api.js";
import { toast, openModal, closeModal, confirmDialog, withBusy, applyTheme, initTheme } from "./ui.js";
import { powerLabel } from "./logic.js";

import { registerPasskey } from "./auth.js";

// ---------- 系统设置(密码 + 通行密钥 + Apple 家庭) ----------
$("#btn-settings").addEventListener("click", openSystemSettings);

export function openSystemSettings() {
  const sup = passkeySupport();
  openModal(`
    <h3>系统设置</h3>
    <div class="settings-sub"><svg class="icon"><use href="#i-home"/></svg>Apple 家庭</div>
    <div id="hk-panel"><div class="skeleton" style="height:164px"></div></div>
    <div class="settings-sub"><svg class="icon"><use href="#i-shield"/></svg>修改管理员密码</div>
    <form id="pwd-form">
      <div class="field"><label>原密码</label><input type="password" id="pwd-old" required></div>
      <div class="field"><label>新密码</label><input type="password" id="pwd-new" required minlength="6" placeholder="至少 6 位"></div>
      <div class="field"><label>确认新密码</label><input type="password" id="pwd-new2" required></div>
      <button type="submit" class="btn btn-primary btn-block" id="pwd-save">保存新密码</button>
    </form>
    <div class="settings-sub"><svg class="icon"><use href="#i-key"/></svg>通行密钥</div>
    <div class="pk-list" id="pk-list"><p class="muted" style="font-size:12.5px">加载中...</p></div>
    ${sup.ok ? `
    <form id="pk-add-form">
      <div class="field">
        <input id="pk-name" maxlength="30" placeholder="名称,如:MacBook 指纹(可留空)">
      </div>
      <button type="submit" class="btn btn-block" id="pk-add-btn"><svg class="icon"><use href="#i-plus"/></svg>添加通行密钥</button>
    </form>
    <p class="pk-hint" style="text-align:left">通行密钥与当前访问的域名绑定,换用其他地址访问时需另行注册</p>
    ` : `<p class="pk-hint" style="text-align:left">无法在此添加通行密钥:${esc(sup.why)}</p>`}
    <div class="settings-sub"><svg class="icon"><use href="#i-key"/></svg>API Token（助手 / 自动化）</div>
    <p class="pk-hint" style="text-align:left;margin-top:0">给 Grok Bot 等助手长期调用接口用。明文只在创建时显示一次；默认权限：读总览 + 电源控制。不可用 Token 管理 Token。</p>
    <div class="pk-list" id="tok-list"><p class="muted" style="font-size:12.5px">加载中...</p></div>
    <form id="tok-add-form">
      <div class="field"><input id="tok-name" maxlength="40" placeholder="名称,如:grok-bot" required></div>
      <div class="field" style="display:flex;gap:16px;flex-wrap:wrap;align-items:center">
        <label style="display:flex;gap:6px;align-items:center;font-size:13px"><input type="checkbox" id="tok-scope-read" checked> 只读 (read)</label>
        <label style="display:flex;gap:6px;align-items:center;font-size:13px"><input type="checkbox" id="tok-scope-power" checked> 电源 (power)</label>
      </div>
      <button type="submit" class="btn btn-block" id="tok-add-btn"><svg class="icon"><use href="#i-plus"/></svg>创建 API Token</button>
    </form>
    <div id="tok-once" class="hidden" style="margin-top:10px"></div>
    <div class="modal-actions">
      <button type="button" class="btn btn-ghost" id="settings-close">关闭</button>
    </div>`);
  $("#modal").classList.add("modal-settings");
  $("#settings-close").onclick = closeModal;

  $("#pwd-form").onsubmit = async (e) => {
    e.preventDefault();
    if ($("#pwd-new").value !== $("#pwd-new2").value) {
      toast("两次输入的新密码不一致", "error");
      return;
    }
    await withBusy($("#pwd-save"), async () => {
      try {
        await api("/api/password", { method: "POST", body: { old: $("#pwd-old").value, new: $("#pwd-new").value } });
        toast("密码已修改", "success");
        $("#pwd-old").value = $("#pwd-new").value = $("#pwd-new2").value = "";
      } catch (err) {
        toast(err.message, "error");
      }
    });
  };

  const addForm = $("#pk-add-form");
  if (addForm) {
    addForm.onsubmit = async (e) => {
      e.preventDefault();
      await withBusy($("#pk-add-btn"), async () => {
        try {
          await registerPasskey($("#pk-name").value.trim());
          toast("通行密钥添加成功", "success");
          $("#pk-name").value = "";
          loadPasskeyList();
        } catch (err) {
          toast(pkErrMsg(err), "error");
        }
      });
    };
  }

  S.homeKitSnap = "";
  loadHomeKitPanel(true);
  loadPasskeyList();
  loadAPITokenList();

  $("#tok-add-form").onsubmit = async (e) => {
    e.preventDefault();
    const scopes = [];
    if ($("#tok-scope-read").checked) scopes.push("read");
    if ($("#tok-scope-power").checked) scopes.push("power");
    if (!scopes.length) {
      toast("请至少选择一项权限", "error");
      return;
    }
    await withBusy($("#tok-add-btn"), async () => {
      try {
        const data = await api("/api/tokens", {
          method: "POST",
          body: { name: $("#tok-name").value.trim(), scopes },
        });
        $("#tok-name").value = "";
        showAPITokenOnce(data.token, data.record);
        loadAPITokenList();
        toast("API Token 已创建，请立即复制保存", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });
  };
}

export function stopHomeKitStatusPoll() {
  if (S.homeKitTimer) {
    clearInterval(S.homeKitTimer);
    S.homeKitTimer = null;
  }
}

export async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const input = document.createElement("textarea");
  input.value = text;
  input.style.position = "fixed";
  input.style.opacity = "0";
  document.body.appendChild(input);
  input.select();
  document.execCommand("copy");
  input.remove();
}

export async function loadHomeKitPanel(forceRender) {
  const box = $("#hk-panel");
  if (!box) return;
  let h;
  try {
    h = await api("/api/homekit");
  } catch (err) {
    box.innerHTML = `<div class="card-err">${esc(err.message)}</div>`;
    return;
  }
  const snap = JSON.stringify(h);
  if (!forceRender && snap === S.homeKitSnap) return;
  S.homeKitSnap = snap;
  renderHomeKitPanel(box, h);

  stopHomeKitStatusPoll();
  if (h.enabled && h.running && !h.paired) {
    S.homeKitTimer = setInterval(() => loadHomeKitPanel(false), 2500);
  }
}

export function renderHomeKitPanel(box, h) {
  const state = !h.enabled
    ? { cls: "", text: "已停用", sub: h.paired ? "已保留现有配对,重新启用后自动恢复" : "启用后可用家庭 App、Siri 与自动化控制" }
    : h.error
      ? { cls: "err", text: "运行异常", sub: h.error }
      : h.running && h.paired
        ? { cls: "ok", text: "已配对", sub: `已授权 ${h.pairingCount || 1} 个 Apple 家庭控制器` }
        : h.running
          ? { cls: "warn", text: "等待配对", sub: "桥已在局域网广播,可从家庭 App 添加" }
          : { cls: "warn", text: "正在启动", sub: "正在准备 HomeKit 桥" };
  const pairing = h.enabled && h.running && !h.paired ? `
    <div class="hk-pairing">
      <div class="hk-qr-wrap">
        ${h.qrCode ? `<img class="hk-qr" src="${h.qrCode}" alt="Apple 家庭配对二维码">` : `<div class="hk-qr-missing">二维码生成失败</div>`}
      </div>
      <div class="hk-pair-copy">
        <span class="hk-eyebrow">HOMEKIT SETUP CODE</span>
        <strong class="hk-code">${esc(h.pin)}</strong>
        <button type="button" class="btn btn-sm" id="hk-copy"><svg class="icon"><use href="#i-copy"/></svg>复制配对码</button>
      </div>
    </div>
    <ol class="hk-steps">
      <li>打开 iPhone 或 iPad 的「家庭」App</li>
      <li>点右上角「+」→「添加配件」；扫码，或在「更多选项」中选择此桥</li>
      <li>确认添加 ${h.deviceCount} 台开机卡；配对状态会在这里自动更新</li>
    </ol>` : "";
  const paired = h.enabled && h.running && h.paired ? `
    <div class="hk-paired-note">
      <svg class="icon"><use href="#i-check"/></svg>
      <div><b>Apple 家庭已接管设备</b><span>每台开机卡包含电源、来电自启、童锁和温度组件</span></div>
    </div>` : "";

  box.innerHTML = `
    <div class="hk-card">
      <div class="hk-status-row">
        <div class="hk-mark"><svg class="icon"><use href="#i-home"/></svg></div>
        <div class="hk-status-copy"><b>${esc(h.name)}</b><span>${esc(state.sub)}</span></div>
        <span class="badge ${state.cls}">${esc(state.text)}</span>
      </div>
      ${pairing}
      ${paired}
      <form id="hk-form" class="hk-form">
        <div class="hk-field-grid">
          <div class="field"><label>桥名称</label><input id="hk-name" required maxlength="64" value="${esc(h.name)}"></div>
          <div class="field"><label>监听端口</label><input id="hk-port" required type="number" min="1" max="65535" value="${esc(h.port)}"></div>
        </div>
        <div class="field"><label>配对 PIN</label><input id="hk-pin" required inputmode="numeric" maxlength="10" value="${esc(h.pin)}" ${h.paired ? "readonly" : ""}><div class="hint">8 位数字；桥已配对时需先重置配对才能修改</div></div>
        <div class="toggle-row hk-enable-row">
          <div class="t-label"><div><div class="t-title">启用 Apple 家庭桥</div><div class="t-sub">占用 TCP ${esc(h.port)} 与局域网 UDP 5353 (mDNS)</div></div></div>
          <label class="switch"><input type="checkbox" id="hk-enabled" ${h.enabled ? "checked" : ""}><span class="slider"></span></label>
        </div>
        <button type="submit" class="btn btn-primary btn-block" id="hk-save">${h.enabled ? "保存并重启桥" : "启用并准备配对"}</button>
      </form>
      ${h.paired ? `<button type="button" class="btn btn-outline-danger btn-block hk-reset" id="hk-reset">重置 Apple 家庭配对</button>` : ""}
    </div>`;

  $("#hk-form").onsubmit = async (e) => {
    e.preventDefault();
    stopHomeKitStatusPoll();
    const submitted = {
      enabled: $("#hk-enabled").checked,
      name: $("#hk-name").value.trim(),
      pin: $("#hk-pin").value.trim(),
      port: Number($("#hk-port").value),
    };
    await withBusy($("#hk-save"), async () => {
      try {
        await api("/api/homekit", { method: "PUT", body: submitted });
        toast(submitted.enabled ? "Apple 家庭桥已启动" : "Apple 家庭桥已停用", "success");
        S.homeKitSnap = "";
        await loadHomeKitPanel(true);
      } catch (err) {
        toast(err.message, "error");
        await loadHomeKitPanel(true);
      }
    });
  };

  const copyBtn = $("#hk-copy");
  if (copyBtn) {
    copyBtn.onclick = async () => {
      try {
        await copyText(h.pin);
        toast("HomeKit 配对码已复制", "success");
      } catch (err) {
        toast("无法复制配对码", "error");
      }
    };
  }

  const resetBtn = $("#hk-reset");
  if (resetBtn) {
    resetBtn.onclick = async () => {
      const yes = await confirmDialog({
        title: "重置 Apple 家庭配对",
        text: "控制台会撤销现有家庭授权。请同时在 Apple 家庭 App 中移除此桥，之后才能重新添加。",
        confirmText: "重置配对",
      });
      if (!yes) { openSystemSettings(); return; }
      try {
        await api("/api/homekit/reset", { method: "POST" });
        toast("Apple 家庭配对已重置", "success");
      } catch (err) {
        toast(err.message, "error");
      }
      openSystemSettings();
    };
  }
}

// 加载并渲染通行密钥列表(系统设置弹窗内)
export async function loadPasskeyList() {
  const box = $("#pk-list");
  if (!box) return;
  let list;
  try {
    list = await api("/api/passkey/list");
  } catch (err) {
    box.innerHTML = `<p class="muted" style="font-size:12.5px">${esc(err.message)}</p>`;
    return;
  }
  if (!list.length) {
    box.innerHTML = `<p class="muted" style="font-size:12.5px">尚未注册通行密钥,注册后可用指纹/面容一键登录</p>`;
    return;
  }
  box.innerHTML = list.map((p) => {
    const used = fmtTime(p.lastUsedAt);
    return `
    <div class="pk-item">
      <svg class="icon"><use href="#i-key"/></svg>
      <div class="pk-meta">
        <div class="pk-name">${esc(p.name)}</div>
        <div class="pk-sub">${esc(p.rpId)} · 注册于 ${fmtTime(p.createdAt)}${used ? " · 最近使用 " + used : ""}</div>
      </div>
      <button class="btn-icon" data-pk-del="${esc(p.id)}" title="删除"><svg class="icon"><use href="#i-trash"/></svg></button>
    </div>`;
  }).join("");
  box.querySelectorAll("[data-pk-del]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.pkDel;
      // confirmDialog 复用同一模态容器,结束后重新打开设置弹窗
      const yes = await confirmDialog({ title: "删除通行密钥", text: "删除后将无法再用它登录本控制台(设备系统里的通行密钥记录需自行清理)。", confirmText: "删除" });
      if (yes) {
        try {
          await api("/api/passkey/" + encodeURIComponent(id), { method: "DELETE" });
          toast("通行密钥已删除", "success");
          try {
            const st = await api("/api/state", { keepSession: true });
            S.passkeys = st.passkeys || 0;
          } catch (e) { /* 忽略 */ }
        } catch (err) {
          toast(err.message, "error");
        }
      }
      $("#btn-settings").click();
    });
  });
}


export function showAPITokenOnce(plain, record) {
  const box = $("#tok-once");
  if (!box) return;
  box.classList.remove("hidden");
  const name = (record && record.name) || "token";
  const scopes = (record && record.scopes) ? record.scopes.join(", ") : "";
  box.innerHTML = `
    <div class="hk-card" style="border-color:var(--warn, #d97706)">
      <div class="hk-status-copy"><b>请立即复制 Token</b>
        <span>关闭后无法再次查看明文。名称：${esc(name)}${scopes ? " · " + esc(scopes) : ""}</span>
      </div>
      <code id="tok-plain" style="display:block;word-break:break-all;font-size:12px;margin:10px 0;padding:10px;background:rgba(0,0,0,.06);border-radius:8px">${esc(plain)}</code>
      <button type="button" class="btn btn-primary btn-block" id="tok-copy"><svg class="icon"><use href="#i-copy"/></svg>复制 Token</button>
    </div>`;
  $("#tok-copy").onclick = async () => {
    try {
      await copyText(plain);
      toast("Token 已复制到剪贴板", "success");
    } catch (err) {
      toast("复制失败，请手动选中复制", "error");
    }
  };
}

export async function loadAPITokenList() {
  const box = $("#tok-list");
  if (!box) return;
  let list;
  try {
    list = await api("/api/tokens");
  } catch (err) {
    box.innerHTML = `<p class="muted" style="font-size:12.5px">${esc(err.message)}</p>`;
    return;
  }
  if (!list.length) {
    box.innerHTML = `<p class="muted" style="font-size:12.5px">尚未创建 API Token</p>`;
    return;
  }
  box.innerHTML = list.map((t) => {
    const used = fmtTime(t.lastUsedAt);
    const scopes = (t.scopes || []).join(", ");
    return `
    <div class="pk-item">
      <svg class="icon"><use href="#i-key"/></svg>
      <div class="pk-meta">
        <div class="pk-name">${esc(t.name)} <span class="muted" style="font-weight:400">${esc(t.prefix)}…</span></div>
        <div class="pk-sub">${esc(scopes)} · 创建于 ${fmtTime(t.createdAt)}${used ? " · 最近使用 " + used : ""}</div>
      </div>
      <button class="btn-icon" data-tok-del="${esc(t.id)}" title="吊销"><svg class="icon"><use href="#i-trash"/></svg></button>
    </div>`;
  }).join("");
  box.querySelectorAll("[data-tok-del]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.tokDel;
      const yes = await confirmDialog({
        title: "吊销 API Token",
        text: "吊销后使用该 Token 的助手将立即无法调用接口。此操作不可恢复。",
        confirmText: "吊销",
      });
      if (yes) {
        try {
          await api("/api/tokens/" + encodeURIComponent(id), { method: "DELETE" });
          toast("API Token 已吊销", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      }
      $("#btn-settings").click();
    });
  });
}


window.__wbcStopHomeKitStatusPoll = stopHomeKitStatusPoll;
$("#btn-settings").addEventListener("click", openSystemSettings);
