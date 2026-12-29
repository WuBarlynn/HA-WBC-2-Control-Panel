import { S, $ } from "./state.js";
import { esc, formatBytes, signalLevel, fmtTime, b64u, passkeySupport, pkErrMsg } from "./util.js";
import { api, setToken } from "./api.js";
import { toast, openModal, closeModal, confirmDialog, withBusy, applyTheme, initTheme } from "./ui.js";
import { powerLabel } from "./logic.js";

import { startPolling, stopPolling, refreshOverview } from "./poll.js";
import { closeDrawer } from "./drawer.js";

// ---------- 视图切换 ----------
export function showAuth(mode) {
  S.authMode = mode;
  stopPolling();
  $("#view-app").classList.add("hidden");
  $("#view-auth").classList.remove("hidden");
  closeDrawer();
  closeModal();
  const isSetup = mode === "setup";
  $("#auth-title").textContent = isSetup ? "初始化系统" : "登录";
  $("#auth-sub").textContent = isSetup ? "首次使用,请设置管理员密码(至少 6 位)" : "请输入管理员密码";
  $("#auth-confirm-wrap").classList.toggle("hidden", !isSetup);
  $("#auth-confirm").required = isSetup;
  $("#auth-submit").textContent = isSetup ? "完成初始化" : "登 录";
  $("#auth-password").value = "";
  $("#auth-confirm").value = "";
  setupPasskeyUI();
  setTimeout(() => $("#auth-password").focus(), 50);
}

// 根据可用性决定登录页通行密钥按钮的展示
export function setupPasskeyUI() {
  const btn = $("#btn-passkey-login");
  const divider = $("#pk-divider");
  const hint = $("#pk-unavailable");
  btn.classList.add("hidden");
  divider.classList.add("hidden");
  hint.classList.add("hidden");
  if (S.authMode !== "login" || S.passkeys <= 0) return;
  const sup = passkeySupport();
  if (sup.ok) {
    btn.classList.remove("hidden");
    divider.classList.remove("hidden");
  } else {
    hint.textContent = "已注册通行密钥,但" + sup.why;
    hint.classList.remove("hidden");
  }
}

// 通行密钥登录
$("#btn-passkey-login").addEventListener("click", async (e) => {
  await withBusy(e.currentTarget, async () => {
    try {
      const opts = await api("/api/passkey/login/begin", { method: "POST", keepSession: true });
      const pk = opts.publicKey;
      pk.challenge = b64u.dec(pk.challenge);
      pk.allowCredentials = (pk.allowCredentials || []).map((c) => ({ ...c, id: b64u.dec(c.id) }));
      const cred = await navigator.credentials.get({ publicKey: pk });
      const data = await api("/api/passkey/login/finish", {
        method: "POST",
        keepSession: true,
        body: {
          id: cred.id,
          clientDataJSON: b64u.enc(cred.response.clientDataJSON),
          authenticatorData: b64u.enc(cred.response.authenticatorData),
          signature: b64u.enc(cred.response.signature),
        },
      });
      setToken(data.token);
      toast("通行密钥登录成功", "success");
      showApp();
    } catch (err) {
      toast(pkErrMsg(err), "error");
    }
  });
});

// 注册通行密钥(在系统设置中调用)
export async function registerPasskey(name) {
  const opts = await api("/api/passkey/register/begin", { method: "POST" });
  const pk = opts.publicKey;
  pk.challenge = b64u.dec(pk.challenge);
  pk.user.id = b64u.dec(pk.user.id);
  pk.excludeCredentials = (pk.excludeCredentials || []).map((c) => ({ ...c, id: b64u.dec(c.id) }));
  const cred = await navigator.credentials.create({ publicKey: pk });
  await api("/api/passkey/register/finish", {
    method: "POST",
    body: {
      name,
      clientDataJSON: b64u.enc(cred.response.clientDataJSON),
      attestationObject: b64u.enc(cred.response.attestationObject),
    },
  });
  S.passkeys++;
}

export function showApp() {
  $("#view-auth").classList.add("hidden");
  $("#view-app").classList.remove("hidden");
  refreshOverview(true);
  startPolling();
}

// ---------- 认证 ----------
$("#auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pwd = $("#auth-password").value;
  if (S.authMode === "setup") {
    if (pwd !== $("#auth-confirm").value) {
      toast("两次输入的密码不一致", "error");
      return;
    }
  }
  await withBusy($("#auth-submit"), async () => {
    try {
      const path = S.authMode === "setup" ? "/api/setup" : "/api/login";
      const data = await api(path, { method: "POST", body: { password: pwd }, keepSession: true });
      setToken(data.token);
      toast(S.authMode === "setup" ? "初始化完成,欢迎使用" : "登录成功", "success");
      showApp();
    } catch (err) {
      toast(err.message, "error");
    }
  });
});

$("#btn-logout").addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST", keepSession: true }); } catch (e) { /* 忽略 */ }
  setToken("");
  S.pollSeq++;
  stopPolling();
  showAuth("login");
});


window.__wbcShowAuth = showAuth;
