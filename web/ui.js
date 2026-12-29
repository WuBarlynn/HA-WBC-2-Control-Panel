import { $ } from "./state.js";
import { esc } from "./util.js";

export function toast(msg, type) {
  type = type || "info";
  const iconId = type === "success" ? "i-check" : type === "error" ? "i-alert" : "i-info";
  const el = document.createElement("div");
  el.className = "toast " + type;
  el.innerHTML = `<svg class="icon"><use href="#${iconId}"/></svg><span>${esc(msg)}</span>`;
  $("#toasts").appendChild(el);
  setTimeout(() => {
    el.classList.add("out");
    setTimeout(() => el.remove(), 260);
  }, 3600);
}

export function openModal(html) {
  if (typeof window.__wbcStopHomeKitStatusPoll === "function") window.__wbcStopHomeKitStatusPoll();
  $("#modal").className = "modal";
  $("#modal").innerHTML = html;
  $("#modal-mask").classList.remove("hidden");
}
export function closeModal() {
  if (typeof window.__wbcStopHomeKitStatusPoll === "function") window.__wbcStopHomeKitStatusPoll();
  $("#modal-mask").classList.add("hidden");
  $("#modal").className = "modal";
  $("#modal").innerHTML = "";
}

export function confirmDialog({ title, text, confirmText = "确认", danger = true }) {
  return new Promise((resolve) => {
    openModal(`
      <h3>${esc(title)}</h3>
      <p class="modal-sub"></p>
      ${danger ? `<div class="modal-warning"><svg class="icon"><use href="#i-alert"/></svg><span>${esc(text)}</span></div>`
                : `<p class="modal-sub">${esc(text)}</p>`}
      <div class="modal-actions">
        <button class="btn btn-ghost" id="cfm-no">取消</button>
        <button class="btn ${danger ? "btn-danger" : "btn-primary"}" id="cfm-yes">${esc(confirmText)}</button>
      </div>`);
    $("#cfm-no").onclick = () => { closeModal(); resolve(false); };
    $("#cfm-yes").onclick = () => { closeModal(); resolve(true); };
  });
}

export async function withBusy(btn, fn) {
  if (!btn || btn.disabled) return;
  const old = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<svg class="icon spin"><use href="#i-restart"/></svg><span>请稍候</span>`;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.innerHTML = old;
  }
}

export function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem("wbc_theme", theme);
  const use = $("#btn-theme use");
  if (use) use.setAttribute("href", theme === "dark" ? "#i-moon" : "#i-sun");
}
export function initTheme() {
  const saved = localStorage.getItem("wbc_theme");
  const prefer = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  applyTheme(saved || prefer);
}
