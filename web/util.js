export function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

export function formatBytes(n) {
  if (typeof n !== "number" || !isFinite(n)) return "-";
  if (n >= 1 << 20) return (n / (1 << 20)).toFixed(n % (1 << 20) ? 1 : 0) + " MB";
  if (n >= 1 << 10) return (n / (1 << 10)).toFixed(0) + " KB";
  return n + " B";
}

export function signalLevel(rssi) {
  if (rssi >= -55) return 4;
  if (rssi >= -65) return 3;
  if (rssi >= -75) return 2;
  return 1;
}

export function fmtTime(s) {
  if (!s) return "";
  const d = new Date(s);
  if (isNaN(d) || d.getFullYear() < 2000) return "";
  return d.toLocaleString("zh-CN", { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export const b64u = {
  enc(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(s) {
    s = String(s).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    const bin = atob(s);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  },
};

export function passkeySupport() {
  if (!window.PublicKeyCredential || !navigator.credentials) return { ok: false, why: "当前浏览器不支持通行密钥" };
  if (!window.isSecureContext) return { ok: false, why: "通行密钥需要通过 HTTPS 或 localhost 访问" };
  if (/^\d+\.\d+\.\d+\.\d+$/.test(location.hostname) || location.hostname.includes(":")) {
    return { ok: false, why: "通行密钥无法在 IP 地址下使用,请通过 localhost 或域名访问" };
  }
  return { ok: true, why: "" };
}

export function pkErrMsg(e) {
  if (e && e.name === "NotAllowedError") return "操作被取消或超时";
  if (e && e.name === "SecurityError") return "浏览器拒绝:请通过域名(或 localhost)+ HTTPS 访问";
  if (e && e.name === "InvalidStateError") return "此设备可能已注册过通行密钥";
  return (e && e.message) || String(e);
}
