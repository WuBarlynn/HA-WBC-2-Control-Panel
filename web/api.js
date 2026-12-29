import { S } from "./state.js";

export function setToken(t) {
  S.token = t || "";
  if (t) localStorage.setItem("wbc_token", t);
  else localStorage.removeItem("wbc_token");
}

export async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {} };
  if (opts.signal) init.signal = opts.signal;
  if (S.token) init.headers["Authorization"] = "Bearer " + S.token;
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  let resp;
  try {
    resp = await fetch(path, init);
  } catch (e) {
    if (e && e.name === "AbortError") throw e;
    throw new Error("无法连接控制台服务");
  }
  let data = null;
  try { data = await resp.json(); } catch (e) { /* 非 JSON */ }
  if (resp.status === 401 && !opts.keepSession) {
    setToken("");
    if (typeof window.__wbcShowAuth === "function") window.__wbcShowAuth("login");
    throw new Error((data && data.error) || "会话已过期,请重新登录");
  }
  if (!data || data.ok !== true) {
    throw new Error((data && data.error) || ("请求失败(HTTP " + resp.status + ")"));
  }
  return data.data;
}
