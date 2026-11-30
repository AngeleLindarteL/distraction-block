/* Blocked-site notice window. Text comes from logic.mjs (noticeView); this
   file only renders, animates and dismisses. */
import { noticeView } from "./logic.mjs";

const TAURI = window.__TAURI__;
const invoke = (cmd, args) => (TAURI && TAURI.core ? TAURI.core.invoke(cmd, args) : Promise.resolve());
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const ic = (name) => `<svg class="i" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const reduced = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
/** Auto-dismiss delay (also the progress bar's animation length in notice.css). */
const SHOW_MS = 8000;

const root = document.getElementById("notice");
let timer = 0;
let leaving = false;

function dismiss() {
  if (leaving || !root.firstChild) return;
  leaving = true;
  clearTimeout(timer);
  root.classList.add("out");
  setTimeout(() => {
    root.innerHTML = "";
    root.classList.remove("out");
    leaving = false;
    invoke("dismiss_notice");
  }, reduced() ? 0 : 320);
}

export function show(status) {
  const v = noticeView(status);
  if (!v) return;
  clearTimeout(timer);
  leaving = false;
  root.classList.remove("out");
  root.style.setProperty("--c", v.net.tile_color);
  root.style.setProperty("--ink", v.net.ink_color);
  root.innerHTML = `<div class="nt-card">
    <div class="nt-glow" aria-hidden="true"></div>
    <div class="nt-art" aria-hidden="true">
      <svg class="nt-ring" viewBox="0 0 132 132"><circle class="nt-track" cx="66" cy="66" r="56"/><circle class="nt-arc" cx="66" cy="66" r="56"/></svg>
      <span class="nt-tile"><svg class="i"><use href="#b-${esc(v.net.id)}"/></svg></span>
      <span class="nt-badge">${ic("lock")}</span>
    </div>
    <h1 id="nt-title">${esc(v.title)}</h1>
    <p class="nt-reason">${esc(v.reason)}</p>
    <p class="nt-host">${esc(v.host)}</p>
    <div class="nt-acts">
      <button class="btn primary" id="nt-ok">Volver a lo mío</button>
      ${v.unlock ? `<button class="btn" id="nt-unlock">${ic("hourglass")}${esc(v.unlock)}</button>` : ""}
    </div>
    <div class="nt-bar" aria-hidden="true"><i></i></div>
  </div>`;
  // Restart the animations even when replacing a notice already on screen.
  root.classList.remove("in");
  void root.offsetWidth;
  root.classList.add("in");
  document.getElementById("nt-ok").addEventListener("click", dismiss);
  const unlock = document.getElementById("nt-unlock");
  if (unlock) {
    unlock.addEventListener("click", () => {
      clearTimeout(timer);
      root.innerHTML = "";
      invoke("open_network", { networkId: v.net.id });
    });
  }
  // The countdown bar drives auto-dismiss (it pauses while hovered); without
  // animations a plain timer does.
  if (reduced()) timer = setTimeout(dismiss, SHOW_MS);
  else root.querySelector(".nt-bar i").addEventListener("animationend", dismiss);
}

document.addEventListener("keydown", (e) => { if (e.key === "Escape") dismiss(); });
fetch("icons.svg").then((r) => r.text()).then((svg) => {
  document.body.insertAdjacentHTML("afterbegin", svg);
}).catch(() => { /* icons are decorative */ });
if (TAURI && TAURI.event) TAURI.event.listen("notice", (e) => show(e.payload));
