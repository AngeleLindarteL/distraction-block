/* Distraction Block — visual layer ("Glass"). Renders daemon state; all
   formatting and state→view decisions come from logic.mjs. */
import {
  fmtMin, fmtHM, fmtClock, fmtLong, plural, progress, activeNetworks, cardView, sideStatus,
  protectionView, notices, todayTotals, ladderChips, historyRows, chartLabel, stepLimit,
  limitLabel, splitQuiet, parseRoute,
} from "./logic.mjs";

const TAURI = window.__TAURI__;
/** Client error meaning no daemon socket exists (ipc::NOT_INSTALLED). */
const NOT_INSTALLED = "servicio-no-instalado";
const invoke = (cmd, args) =>
  TAURI && TAURI.core ? TAURI.core.invoke(cmd, args) : Promise.reject("Sin conexión con la app");

const app = {
  status: null,
  connected: null, // null = not known yet
  down: false, // installed but not answering
  offset: 0,
  route: parseRoute(location.hash),
  sig: "",
  lastRoute: "",
  history: {},
  historyAt: {},
  range: 7,
  installing: false,
  installError: "",
  busy: false,
};

/* ---------- helpers ---------- */

const $ = (sel, root = document) => root.querySelector(sel);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const nowSec = () => Date.now() / 1000 + app.offset;
const clone = (o) => JSON.parse(JSON.stringify(o));
const ic = (name, cls = "") => `<svg class="i ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const br = (id, cls = "") => `<svg class="i b ${cls}" aria-hidden="true"><use href="#b-${esc(id)}"/></svg>`;
const appIcon = (n) => `<span class="app" style="--c:${esc(n.tile_color)}">${br(n.id)}</span>`;
const netById = (id) => app.status.networks.find((n) => n.id === id);
const errMsg = (e) => (typeof e === "string" ? e : (e && e.message) || "Error inesperado");

let toastTimer = null;
function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

function getTheme() {
  try { return localStorage.getItem("theme") || "system"; } catch (_) { return "system"; }
}
function setTheme(t) {
  try { localStorage.setItem("theme", t); } catch (_) { /* ignore */ }
  if (t === "system") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", t);
}

/* ---------- daemon ---------- */

function accept(r) {
  if (r && r.type === "Status") {
    app.status = r.data;
    app.offset = r.data.now - Date.now() / 1000;
  }
}

async function poll() {
  try {
    accept(await invoke("get_status"));
    app.connected = true;
    app.failures = 0;
    app.down = false;
  } catch (e) {
    if (errMsg(e) === NOT_INSTALLED) app.connected = false;
    else { app.down = true; if (app.connected === null) app.connected = true; }
  }
  render();
}

async function loadHistory(days) {
  if (app.historyAt[days] && Date.now() - app.historyAt[days] < 30000) return;
  app.historyAt[days] = Date.now();
  try {
    const r = await invoke("get_history", { days });
    if (r && r.type === "History") {
      const changed = JSON.stringify(app.history[days]) !== JSON.stringify(r.data.days);
      app.history[days] = r.data.days;
      if (changed) { app.sig = ""; render(); }
    }
  } catch (_) { app.historyAt[days] = 0; }
}

async function act(fn, okMsg) {
  if (app.busy) return;
  app.busy = true;
  try {
    accept(await fn());
    if (okMsg) toast(okMsg);
  } catch (e) {
    toast(errMsg(e));
  } finally {
    app.busy = false;
    app.sig = "";
    render();
  }
}

function updateSettings(mutate) {
  const s = clone(app.status.settings);
  mutate(s);
  return act(() => invoke("update_settings", { settings: s }));
}

/* ---------- shell ---------- */

function shell(page) {
  const s = app.status;
  const r = app.route.name;
  const red = r === "red" && netById(app.route.param);
  const titles = { hoy: "Hoy", historial: "Historial", ajustes: "Ajustes", red: red ? red.name : "" };
  const tool = r === "historial"
    ? `<div class="seg"><button class="${app.range === 7 ? "sel" : ""}" data-act="range" data-id="7">7 días</button><button class="${app.range === 30 ? "sel" : ""}" data-act="range" data-id="30">30 días</button></div>`
    : "";
  const nav = [["hoy", "house", "Hoy"], ["historial", "chart-column", "Historial"], ["ajustes", "settings", "Ajustes"]]
    .map(([k, i, l]) => `<a class="nav ${r === k ? "cur" : ""}" href="#/${k}">${ic(i)} ${l}</a>`).join("");
  const nets = activeNetworks(s).map((n) => {
    const st = sideStatus(n, s);
    let side = "";
    if (st) {
      const inner = st.until ? `<span data-until="${st.until}"></span>` : esc(st.text);
      side = `<span class="st ${st.tone}">${st.icon ? ic(st.icon, "sm") : ""}${inner}</span>`;
    }
    return `<a class="nav ${r === "red" && app.route.param === n.id ? "cur" : ""}" href="#/red/${encodeURIComponent(n.id)}"><span class="bi" style="--c:${esc(n.tile_color)}">${br(n.id)}</span>${esc(n.name)}${side}</a>`;
  }).join("");
  const p = s.protection;
  const foot = `<div class="side-foot"><span class="dot ${p.on ? "on" : ""}"></span><div>${p.on ? "Protegido" : "Sin protección"}<small>${p.deactivation_at ? "Se desactiva pronto" : "Modo " + (p.mode === "total" ? "Total" : "Suave")}</small></div></div>`;
  return `<aside class="side"><div class="tls" data-tauri-drag-region></div>${nav}
    <h6>Redes</h6><div class="nets">${nets}</div>${foot}</aside>
    <main class="main"><div class="toolbar" data-tauri-drag-region>${r === "red" ? `<a class="back" href="#/hoy" aria-label="Volver">${ic("chevron-left")}</a>` : ""}<h1 data-tauri-drag-region>${esc(titles[r])}</h1><span class="sp" data-tauri-drag-region></span>${tool}</div>
    <div class="scroll">${page}</div></main>`;
}

function noticesHtml() {
  const list = app.down ? ["El servicio no responde. Reintentando…"] : notices(app.status);
  return list.map((t) => `<div class="notice">${ic("shield-off")}<span>${esc(t)}</span></div>`).join("");
}

/* ---------- Hoy ---------- */

function hero() {
  const s = app.status;
  const v = protectionView(s);
  const t = todayTotals(s);
  const hm = fmtHM(t.minutes);
  let action;
  if (v.kind === "off") action = `<button class="pill blue" data-act="turn-on">${ic("power")} Activar</button>`;
  else if (v.kind === "pending") action = `<button class="pill" data-act="off-cancel">${ic("undo-2")} Cancelar solicitud</button>`;
  else action = `<button class="pill" data-act="off-ask">${ic("power")} ${s.protection.mode === "total" ? "Solicitar desactivación" : "Desactivar"}</button>`;
  const title = v.kind === "pending"
    ? `${esc(v.title)} <span data-until="${v.until}" data-fmt="long">${fmtLong(v.until - nowSec())}</span>`
    : esc(v.title);
  const mode = v.mode;
  return `<section class="hero glass" style="--hc:${v.color}"><div class="orb">${ic(v.icon)}</div>
    <div style="z-index:1"><span class="modepill">${ic(mode === "Total" ? "shield" : "feather", "sm")} Modo ${mode}</span><h2>${title}</h2><p>${esc(v.text)}</p><div class="acts">${action}</div></div>
    <div class="total"><b>${hm.h ? `${hm.h}<small> h </small>` : ""}${hm.m}<small> min</small></b><span>en redes hoy · ${plural(t.attempts, "intento bloqueado", "intentos bloqueados")}</span></div></section>`;
}

function ring(v, color, icon) {
  return `<div class="ring" style="--rc:${color}" data-prog="${v.from},${v.until}"><svg viewBox="0 0 54 54"><circle class="tr" cx="27" cy="27" r="22"/><circle class="pr" cx="27" cy="27" r="22"/></svg>${ic(icon)}</div>`;
}

function card(n) {
  const v = cardView(n, app.status);
  const cap = v.cap ? `<span class="cap ${v.cap.tone}">${ic(v.cap.icon, "sm")} ${v.cap.text}</span>` : "";
  let body = "";
  if (v.kind === "off") {
    body = `<div class="blk"><span>${ic("shield-off", "sm")} Sin bloqueo</span></div>`;
  } else if (v.kind === "blocked") {
    const att = n.blocked_attempts_today ? `${ic("hand", "sm")} ${plural(n.blocked_attempts_today, "intento", "intentos")} hoy` : "";
    const btn = app.status.ladder_available
      ? `<button class="pill small" data-act="unlock-ask" data-id="${esc(n.id)}" ${v.unlockable ? "" : "disabled title=\"Hay otra espera en curso\""}>${ic("lock-open", "sm")} Desbloquear</button>`
      : "";
    body = `<div class="blk"><span>${att}</span>${btn}</div>`;
  } else if (v.kind === "free") {
    const p = n.limit_min ? n.usage_today_min / n.limit_min : 0;
    body = `<div style="margin-top:auto"><div class="free-n">${v.free} <small>min libres</small></div><div class="lin" style="--p:${p};--c:${esc(n.ink_color)};margin-top:10px"><i></i></div></div>`;
  } else if (v.kind === "waiting") {
    body = `<div class="cb">${ring(v, "var(--orange)", "hourglass")}<div><div class="cd" data-until="${v.until}"></div><small>para desbloquear</small></div><button class="pill small" style="margin-left:auto" data-act="unlock-cancel">Cancelar</button></div>`;
  } else {
    body = `<div class="cb">${ring(v, "var(--green)", "timer")}<div><div class="cd" data-until="${v.until}"></div><small>de uso restante</small></div></div>`;
  }
  return `<article class="card glass"><div class="ch">${appIcon(n)}<a href="#/red/${encodeURIComponent(n.id)}">${esc(n.name)}<small>${esc(v.sub)}</small></a>${cap}</div>${body}</article>`;
}

function viewHoy() {
  const { cards, quiet } = splitQuiet(app.status);
  const quietRow = quiet.length
    ? `<div class="glass quiet">${ic(app.status.protection.on ? "lock" : "moon", "sm")}<span>${app.status.protection.on ? "Siempre bloqueadas" : "Sin uso hoy"}</span><span class="quiet-icons">${quiet.map((n) => `<a href="#/red/${encodeURIComponent(n.id)}" title="${esc(n.name)}">${appIcon(n)}</a>`).join("")}</span></div>`
    : "";
  const body = cards.length || quiet.length
    ? `${cards.length ? `<div class="cards">${cards.map(card).join("")}</div>` : ""}${quietRow}`
    : `<div class="glass empty">No hay redes controladas. Actívalas en <a href="#/ajustes">Ajustes</a>.</div>`;
  return `<section class="page">${noticesHtml()}${hero()}${body}</section>`;
}

/* ---------- chart ---------- */

function chart(days, nets, o) {
  const W = o.w, H = o.h, pad = 22, len = days.length, gap = o.gap;
  const bw = (W - (len - 1) * gap) / len;
  const tot = (d) => nets.reduce((a, n) => a + ((d.networks[n.id] || {}).minutes || 0), 0);
  const max = Math.max(1, ...days.map(tot));
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H + pad}" role="img" aria-label="Uso diario">`;
  [0.5, 1].forEach((f) => { const y = H - H * f * 0.92; s += `<line x1="0" x2="${W}" y1="${y}" y2="${y}" class="grid"/>`; });
  days.forEach((d, i) => {
    let y = H;
    const x = i * (bw + gap);
    nets.forEach((n) => {
      const v = (d.networks[n.id] || {}).minutes || 0;
      if (!v) return;
      const h = (v / max) * H * 0.92;
      y -= h;
      s += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(h - o.seam, 0.5).toFixed(1)}" rx="${o.r}" style="fill:${o.color(n)};--d:${i * 18}ms"><title>${esc(n.name)}: ${fmtMin(v)}</title></rect>`;
    });
    const lbl = chartLabel(d.date, i, len);
    if (lbl) s += `<text x="${(x + bw / 2).toFixed(1)}" y="${H + 16}" text-anchor="middle" class="lbl">${lbl}</text>`;
  });
  return s + "</svg>";
}

/* ---------- Historial ---------- */

function viewHistorial() {
  const days = app.history[app.range];
  loadHistory(app.range);
  if (!days) return `<div class="loading">${ic("rotate-ccw", "spin")}</div>`;
  const rows = historyRows(days, activeNetworks(app.status));
  const sum = rows.reduce((a, r) => a + r.minutes, 0);
  const att = rows.reduce((a, r) => a + r.attempts, 0);
  const top = Math.max(1, rows.length ? rows[0].minutes : 1);
  return `<section class="page"><div class="stats">
    <div class="stat glass" style="--sc:var(--blue)"><span class="si">${ic("clock")}</span><div><b>${fmtMin(sum)}</b><span>Tiempo total</span></div></div>
    <div class="stat glass" style="--sc:#af52de"><span class="si">${ic("activity")}</span><div><b>${fmtMin(sum / days.length)}</b><span>Media diaria</span></div></div>
    <div class="stat glass" style="--sc:var(--orange)"><span class="si">${ic("hand")}</span><div><b>${att}</b><span>Intentos bloqueados</span></div></div></div>
    <div class="chartcard glass">${chart(days, rows.map((r) => r.n), { w: 760, h: 190, gap: app.range === 7 ? 30 : 7, r: 3, seam: 2, color: (n) => n.ink_color })}</div>
    <div class="glass list">${rows.map((r) => `<div class="row">${appIcon(r.n)}<a class="nm" href="#/red/${encodeURIComponent(r.n.id)}">${esc(r.n.name)}</a><div class="lin" style="--p:${r.minutes / top};--c:${esc(r.n.ink_color)}"><i></i></div><span class="v">${fmtMin(r.minutes)}</span><span class="sub">${plural(r.attempts, "intento", "intentos")}</span></div>`).join("")}</div></section>`;
}

/* ---------- Red (detail) ---------- */

function viewRed(id) {
  const n = netById(id);
  if (!n) return `<div class="glass empty">Esta red no existe.</div>`;
  const s = app.status;
  const v = cardView(n, s);
  const lk = s.locked_reason;
  const stTxt = {
    off: ["shield-off", "Sin protección"],
    blocked: ["lock", v.sub],
    free: ["timer", `${v.free} min libres hoy`],
    waiting: ["hourglass", "Esperando desbloqueo"],
    unlocked: ["lock-open", "Desbloqueada temporalmente"],
  }[v.kind];
  let acts = "";
  if (v.kind === "blocked" && s.ladder_available) acts = `<button class="pill blue" data-act="unlock-ask" data-id="${esc(n.id)}" ${v.unlockable ? "" : "disabled"}>${ic("lock-open")} Desbloquear</button>`;
  if (v.kind === "waiting") acts = `${ring(v, "var(--orange)", "hourglass")}<div><div class="cd" data-until="${v.until}"></div><small style="color:var(--text-2);font-size:12px">luego ${v.grant} min</small></div><button class="pill" data-act="unlock-cancel">Cancelar</button>`;
  if (v.kind === "unlocked") acts = `<div><div class="cd" data-until="${v.until}"></div><small style="color:var(--text-2);font-size:12px">restantes</small></div>`;
  const days = app.history[30];
  loadHistory(30);
  const last7 = days ? days.slice(-7).reduce((a, d) => a + ((d.networks[n.id] || {}).minutes || 0), 0) : 0;
  const custom = n.editable_domains;
  const doms = n.domains.map((d) => `<div class="dom">${ic("ban", "sm")} ${esc(d.domain)}${custom && !lk ? `<button data-act="dom-del" data-v="${esc(d.domain)}" aria-label="Quitar">${ic("x", "sm")}</button>` : ""}</div>`).join("");
  const add = custom && !lk ? `<div class="addrow"><input id="dom-in" data-enter="1" placeholder="Añadir dominio" spellcheck="false"><button class="pill small blue" data-act="dom-add" aria-label="Añadir">${ic("plus", "sm")}</button></div>` : "";
  return `<section class="page"><div class="dhead glass">${appIcon(n)}<div><h2>${esc(n.name)}</h2><p>${ic(stTxt[0], "sm")} ${esc(stTxt[1])}</p></div><div class="acts">${acts}</div></div>
    <div class="stats"><div class="stat glass" style="--sc:var(--blue)"><span class="si">${ic("clock")}</span><div><b>${fmtMin(n.usage_today_min)}</b><span>Hoy</span></div></div>
    <div class="stat glass" style="--sc:#af52de"><span class="si">${ic("calendar")}</span><div><b>${days ? fmtMin(last7) : "—"}</b><span>Últimos 7 días</span></div></div>
    <div class="stat glass" style="--sc:var(--orange)"><span class="si">${ic("hand")}</span><div><b>${n.blocked_attempts_today}</b><span>Intentos hoy</span></div></div></div>
    <div class="chartcard glass">${days ? chart(days.slice(-14), [n], { w: 760, h: 140, gap: 12, r: 6, seam: 1.5, color: () => n.ink_color }) : ""}</div>
    <div class="two"><div><div class="gh">${ic("globe", "sm")} Dominios</div><div class="glass" style="border-radius:16px">${doms || `<div class="dom">${ic("globe", "sm")} Sin dominios todavía</div>`}${add}</div></div>
    <div><div class="gh">${ic("timer", "sm")} Límite diario</div><div class="glass" style="border-radius:16px;padding:16px"><div class="stepper"><button ${lk ? "disabled" : ""} data-act="limit" data-id="${esc(n.id)}" data-v="-1" aria-label="Menos">${ic("minus", "sm")}</button><span>${limitLabel(n.limit_min)}</span><button ${lk ? "disabled" : ""} data-act="limit" data-id="${esc(n.id)}" data-v="1" aria-label="Más">${ic("plus", "sm")}</button></div>
    <p class="hint">Minutos libres al día antes de bloquear. Con 0 queda siempre bloqueada.</p>${lk ? `<p class="lockhint">${ic("lock", "sm")} ${esc(lk)}</p>` : ""}</div></div></div></section>`;
}

/* ---------- Ajustes ---------- */

function lockBan(lk) {
  const p = app.status.protection;
  const right = p.deactivation_at
    ? `<span class="pill small" style="margin-left:auto">${ic("clock", "sm")} <span data-until="${p.deactivation_at}" data-fmt="long"></span></span>`
    : `<button class="pill small" data-act="off-ask">${ic("power", "sm")} ${p.mode === "total" ? "Solicitar desactivación" : "Desactivar"}</button>`;
  return `<div class="lockban"><span class="li">${ic("lock")}</span><span><b>Ajustes bloqueados.</b> ${esc(lk)}.</span>${right}</div>`;
}

function viewAjustes() {
  const s = app.status;
  const cfg = s.settings;
  const lk = s.locked_reason;
  const mode = s.protection.mode;
  const theme = getTheme();
  const rows = s.networks.map((n) => {
    const ns = cfg.networks[n.id] || { managed: true, daily_limit_min: 0 };
    const lim = limitLabel(ns.daily_limit_min);
    const ctl = lk
      ? `<span class="lim">${ns.managed ? lim : ""}</span>`
      : `<div class="stepper"><button data-act="limit" data-id="${esc(n.id)}" data-v="-1" aria-label="Menos">${ic("minus", "sm")}</button><span>${lim}</span><button data-act="limit" data-id="${esc(n.id)}" data-v="1" aria-label="Más">${ic("plus", "sm")}</button></div>`;
    return `<div class="srow ${ns.managed ? "" : "off"}"><button class="sw ${ns.managed ? "on" : ""}" data-act="net-toggle" data-id="${esc(n.id)}" aria-label="${esc(n.name)}" aria-pressed="${ns.managed}" ${lk ? "disabled" : ""}></button>${appIcon(n)}<span class="lbl">${esc(n.name)}</span>${ctl}</div>`;
  }).join("");
  const chips = ladderChips(s, false).map((c) => `<li><span class="lw">${fmtMin(c.min)}</span><span class="la">${ic("arrow-right")}</span><span class="lg">${fmtMin(c.min)}</span></li>`).join("");
  const doms = cfg.custom_domains.map((d) => `<span class="chip">${ic("globe")} ${esc(d)}${lk ? "" : `<button data-act="dom-del" data-v="${esc(d)}" aria-label="Quitar">${ic("x")}</button>`}</span>`).join("");
  const domAdd = lk ? "" : `<div class="addrow"><input id="dom-in" data-enter="1" placeholder="ejemplo.com" spellcheck="false"><button class="pill small blue" data-act="dom-add" aria-label="Añadir">${ic("plus", "sm")}</button></div>`;
  const svc = s.mode === "dev" ? ["Servicio en modo de prueba", "No aplica el bloqueo al sistema"] : ["Servicio instalado", "En ejecución desde el arranque"];
  const uninstall = `<button class="pill small" data-act="uninstall" ${s.protection.on ? "disabled title=\"Desactiva la protección para desinstalar\"" : ""}>Desinstalar</button>`;
  return `<section class="page ${lk ? "ro" : ""}">${lk ? lockBan(lk) : ""}
    <div class="group"><div class="gt">Modo <small>Se elige con la protección desactivada</small></div><div class="glass" style="border-radius:18px"><div class="modes">
    <button class="mode ${mode === "total" ? "sel" : ""}" data-act="set-mode" data-id="total" ${lk ? "disabled" : ""}><span class="mi">${ic("shield")}</span><div><b>Total</b><span>Desactivar exige 24 h. Desbloqueos por red con espera creciente.</span></div></button>
    <button class="mode ${mode === "suave" ? "sel" : ""}" data-act="set-mode" data-id="suave" ${lk ? "disabled" : ""}><span class="mi">${ic("feather")}</span><div><b>Suave</b><span>Activa y desactiva libremente, sin esperas.</span></div></button></div></div></div>
    <div class="group"><div class="gt">Redes y límites <small>0 = siempre bloqueada</small></div><div class="glass netgrid" style="border-radius:18px">${rows}</div></div>
    <div class="two"><div class="group"><div class="gt">Escalera de desbloqueo <small>Modo Total · se reinicia a diario</small></div><div class="glass" style="border-radius:18px"><ol class="ladder">${chips}</ol><p class="hint" style="padding:0 16px 14px;margin:0">Esperas X minutos y obtienes X minutos de uso.</p></div></div>
    <div class="group"><div class="gt">Dominios personalizados</div><div class="glass" style="border-radius:18px"><div class="chips">${doms || `<span class="hint" style="margin:0">Se bloquean junto con sus subdominios.</span>`}</div>${domAdd}</div></div></div>
    <div class="two"><div class="group"><div class="gt">Apariencia</div><div class="glass themes" style="border-radius:18px">${[["system", "t-sys", "Sistema"], ["light", "t-l", "Claro"], ["dark", "t-d", "Oscuro"]].map(([k, c, l]) => `<button class="th ${theme === k ? "sel" : ""}" data-act="set-theme" data-id="${k}"><i class="${c}"></i>${l}</button>`).join("")}</div></div>
    <div class="group"><div class="gt">Servicio</div><div class="glass" style="border-radius:18px"><div class="srow"><span class="ok">${ic("circle-check")}</span><span class="lbl">${svc[0]}<small>${svc[1]}</small></span>${uninstall}</div></div></div></div></section>`;
}

/* ---------- Onboarding ---------- */

function viewOnboarding() {
  const btn = app.installing
    ? `<button class="pill blue busy" disabled>${ic("rotate-ccw", "spin")} Instalando…</button>`
    : `<button class="pill blue" data-act="install">${ic("download")} Instalar servicio</button>`;
  return `<section class="page ob"><div class="obc glass"><div class="appicon">${ic("shield-check")}</div><h2>Bienvenido a Distraction Block</h2>
    <p>Bloquea las redes sociales en todo el Mac, en navegadores y apps. Para ello necesita un pequeño servicio del sistema.</p>
    <div class="steps"><div class="step"><span class="si">${ic("download")}</span><div><b>Instala el servicio</b><span>macOS pedirá tu contraseña de administrador una vez.</span></div></div>
    <div class="step"><span class="si">${ic("layers")}</span><div><b>Elige tus redes</b><span>Y los minutos libres de cada una al día.</span></div></div>
    <div class="step"><span class="si">${ic("shield")}</span><div><b>Decide el modo</b><span>Suave para empezar, Total para ponértelo difícil.</span></div></div></div>
    ${btn}${app.installError ? `<p class="ob-err">${esc(app.installError)}</p>` : ""}<p class="fine">${ic("lock", "sm")} Todo ocurre en tu Mac. Nada sale de él.</p></div></section>`;
}

/* ---------- modals ---------- */

function openModal(html) {
  closeModal(true);
  const b = document.createElement("div");
  b.className = "modal-backdrop";
  b.innerHTML = `<div class="modal" role="dialog" aria-modal="true">${html}</div>`;
  $(".window").appendChild(b);
  requestAnimationFrame(() => b.classList.add("in"));
  const p = b.querySelector(".btn.primary");
  if (p) p.focus({ preventScroll: true });
}

function closeModal(now) {
  document.querySelectorAll(".modal-backdrop").forEach((b) => {
    if (now) { b.remove(); return; }
    b.classList.remove("in");
    b.classList.add("out");
    setTimeout(() => b.remove(), 260);
  });
}

const xBtn = `<button class="m-x" data-act="modal-close" aria-label="Cerrar">${ic("x")}</button>`;

function modalUnlock(n) {
  const s = app.status;
  const w = s.next_ladder_step_min;
  const chips = ladderChips(s).map((c) => `<li class="${c.cls}"><span class="lw">${fmtMin(c.min)}</span><span class="la">${ic("arrow-right")}</span><span class="lg">${fmtMin(c.min)}</span></li>`).join("");
  return `<div class="m-head"><span class="m-icon" style="--c:${esc(n.tile_color)}">${br(n.id)}</span>${xBtn}</div>
    <h2 class="m-title">¿Desbloquear ${esc(n.name)}?</h2>
    <p class="m-cost">${ic("hourglass")}<span>Espera <b>${fmtMin(w)}</b> ${ic("arrow-right", "sm")} <b>${fmtMin(w)}</b> de uso</span></p>
    <p class="m-body">Cada desbloqueo de hoy pide más paciencia que el anterior. Si cambias de idea mientras esperas, puedes cancelarlo sin coste. El contador vuelve a empezar mañana.</p>
    <ol class="ladder">${chips}</ol>
    <div class="m-actions"><button class="btn ghost" data-act="modal-close">Mejor no</button><button class="btn primary" data-act="unlock-confirm" data-id="${esc(n.id)}">${ic("timer")} Empezar espera</button></div>`;
}

const modalOff = () => `<div class="m-head"><span class="m-icon">${ic("shield-off")}</span>${xBtn}</div>
  <h2 class="m-title">Solicitar desactivación</h2>
  <p class="m-cost">${ic("clock")}<span>La protección se apagará dentro de <b>24 horas</b></span></p>
  <p class="m-body">El modo Total protege tus decisiones de los impulsos. Mientras esperas, todo sigue bloqueado y puedes cancelar la solicitud cuando quieras. Al terminar podrás editar redes, límites y modo.</p>
  <div class="m-actions"><button class="btn ghost" data-act="modal-close">Seguir protegido</button><button class="btn primary danger" data-act="off-confirm">${ic("power")} Solicitar</button></div>`;

const modalTotalOn = () => `<div class="m-head"><span class="m-icon" style="--c:var(--blue)">${ic("shield")}</span>${xBtn}</div>
  <h2 class="m-title">¿Activar el modo Total?</h2>
  <p class="m-cost">${ic("clock")}<span>Para apagarlo tendrás que esperar <b>24 horas</b></span></p>
  <p class="m-body">Mientras esté activo no podrás cambiar redes, límites ni modo. Podrás pedir desbloqueos por red con una espera que crece en cada uso.</p>
  <div class="m-actions"><button class="btn ghost" data-act="modal-close">Todavía no</button><button class="btn primary" data-act="turn-on-confirm">${ic("shield-check")} Activar Total</button></div>`;

const modalUninstall = () => `<div class="m-head"><span class="m-icon">${ic("power")}</span>${xBtn}</div>
  <h2 class="m-title">¿Desinstalar el servicio?</h2>
  <p class="m-body">Se detiene el bloqueo, se restaura la red y se borran ajustes e historial. Después puedes arrastrar la app a la papelera.</p>
  <div class="m-actions"><button class="btn ghost" data-act="modal-close">Cancelar</button><button class="btn primary danger" data-act="uninstall-confirm">${ic("power")} Desinstalar</button></div>`;

const modalSuaveOff = () => `<div class="m-head"><span class="m-icon">${ic("shield-off")}</span>${xBtn}</div>
  <h2 class="m-title">¿Desactivar el bloqueo?</h2>
  <p class="m-body">En modo Suave puedes apagarlo al momento. Las redes quedarán accesibles hasta que lo vuelvas a activar.</p>
  <div class="m-actions"><button class="btn ghost" data-act="modal-close">Cancelar</button><button class="btn primary danger" data-act="suave-off">${ic("power")} Desactivar</button></div>`;

/* ---------- actions ---------- */

function addDomain() {
  const inp = $("#dom-in");
  const raw = ((inp && inp.value) || "").trim();
  if (!raw) return;
  const before = app.status.settings.custom_domains.length;
  updateSettings((s) => s.custom_domains.push(raw)).then(() => {
    if (app.status.settings.custom_domains.length === before) toast("Ese dominio no es válido o ya está en la lista");
  });
}

const A = {
  "unlock-ask": (id) => openModal(modalUnlock(netById(id))),
  "unlock-confirm": (id) => { closeModal(); act(() => invoke("request_unlock", { networkId: id }), "Espera iniciada"); },
  "unlock-cancel": () => act(() => invoke("cancel_unlock"), "Espera cancelada"),
  "off-ask": () => openModal(app.status.protection.mode === "total" ? modalOff() : modalSuaveOff()),
  "off-confirm": () => { closeModal(); act(() => invoke("request_deactivation"), "Se desactivará en 24 h"); },
  "suave-off": () => { closeModal(); act(() => invoke("set_protection", { on: false, mode: "suave" }), "Protección desactivada"); },
  "off-cancel": () => act(() => invoke("cancel_deactivation"), "Solicitud cancelada"),
  "turn-on": () => (app.status.protection.mode === "total" ? openModal(modalTotalOn()) : A["turn-on-confirm"]()),
  "turn-on-confirm": () => {
    closeModal();
    act(() => invoke("set_protection", { on: true, mode: app.status.protection.mode }), "Protección activada");
  },
  "set-mode": (m) => act(() => invoke("set_protection", { on: false, mode: m })),
  uninstall: () => openModal(modalUninstall()),
  "uninstall-confirm": async () => {
    closeModal();
    try {
      await invoke("uninstall_service");
      toast("Servicio desinstalado");
    } catch (e) {
      toast(errMsg(e));
    }
    poll();
  },
  "set-theme": (t) => { setTheme(t); render(); },
  range: (r) => { app.range = Number(r); render(); },
  limit: (id, d) => updateSettings((s) => {
    const ns = s.networks[id] || { managed: true, daily_limit_min: 0 };
    s.networks[id] = { ...ns, daily_limit_min: stepLimit(app.status, ns.daily_limit_min, Number(d)) };
  }),
  "net-toggle": (id) => updateSettings((s) => {
    const ns = s.networks[id] || { managed: true, daily_limit_min: 0 };
    s.networks[id] = { ...ns, managed: !ns.managed };
  }),
  "dom-add": addDomain,
  "dom-del": (_, d) => updateSettings((s) => { s.custom_domains = s.custom_domains.filter((x) => x !== d); }),
  "modal-close": () => closeModal(),
  install: async () => {
    app.installing = true;
    app.installError = "";
    render();
    try {
      await invoke("install_service");
      toast("Servicio instalado");
    } catch (e) {
      app.installError = errMsg(e);
    } finally {
      app.installing = false;
      poll();
    }
  },
};

document.addEventListener("click", (e) => {
  const t = e.target.closest("[data-act]");
  if (!t) { if (e.target.classList.contains("modal-backdrop")) closeModal(); return; }
  if (t.disabled) return;
  const f = A[t.dataset.act];
  if (f) f(t.dataset.id, t.dataset.v);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeModal();
  if (e.key === "Enter" && e.target.matches("[data-enter]")) addDomain();
});

/* ---------- render ---------- */

function signature() {
  const s = app.status;
  const base = [app.route, app.connected, app.down, app.installing, app.installError, app.range, getTheme()];
  if (!s) return JSON.stringify(base);
  const nets = s.networks.map((n) => [n.id, n.managed, n.state, n.usage_today_min, n.limit_min, n.blocked_attempts_today, n.domains.length]);
  return JSON.stringify([base, nets, s.protection, s.settings, s.unlocks_today, s.next_ladder_step_min, s.mode, s.dns_layer_active, s.hosts_layer_active, Object.keys(app.history)]);
}

function render() {
  const sig = signature();
  if (sig !== app.sig) {
    app.sig = sig;
    const root = $("#app");
    let html;
    if (app.connected === null) html = `<main class="main"><div class="loading">${ic("rotate-ccw", "spin")}</div></main>`;
    else if (app.connected === false) html = `<main class="main"><div class="scroll" style="padding:0">${viewOnboarding()}</div></main>`;
    else if (!app.status) html = `<main class="main"><div class="scroll">${noticesHtml()}<div class="loading">${ic("rotate-ccw", "spin")}</div></div></main>`;
    else {
      const r = app.route.name;
      const page = r === "historial" ? viewHistorial() : r === "ajustes" ? viewAjustes() : r === "red" ? viewRed(app.route.param) : viewHoy();
      html = shell(page);
    }
    const key = app.connected === true ? app.route.name + "/" + (app.route.param || "") : "onb";
    const sc = root.querySelector(".scroll");
    const top = key === app.lastRoute && sc ? sc.scrollTop : 0;
    const active = document.activeElement;
    const focusId = active && active.id;
    const focusVal = focusId ? active.value : null;
    root.innerHTML = html;
    const sc2 = root.querySelector(".scroll");
    if (sc2) sc2.scrollTop = top;
    if (key !== app.lastRoute) { const pg = root.querySelector(".page"); if (pg) pg.classList.add("enter"); }
    if (focusId) { const el = document.getElementById(focusId); if (el) { el.focus(); if (focusVal != null) el.value = focusVal; } }
    app.lastRoute = key;
  }
  tick();
}

/* Live countdowns and rings without re-rendering. */
function tick() {
  const t = nowSec();
  document.querySelectorAll("[data-until]").forEach((el) => {
    const sec = Number(el.dataset.until) - t;
    el.textContent = el.dataset.fmt === "long" ? fmtLong(sec) : fmtClock(sec);
  });
  document.querySelectorAll("[data-prog]").forEach((el) => {
    const [a, b] = el.dataset.prog.split(",").map(Number);
    el.style.setProperty("--p", progress(a, b, t));
  });
}

window.addEventListener("hashchange", () => {
  closeModal(true);
  app.route = parseRoute(location.hash);
  render();
});
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => { app.sig = ""; render(); });

/* ---------- boot ---------- */

fetch("icons.svg").then((r) => r.text()).then((svg) => {
  document.body.insertAdjacentHTML("afterbegin", svg);
}).catch(() => { /* icons are decorative */ });
// The blocked-site notice asks to open a network (to request an unlock).
if (TAURI && TAURI.event) TAURI.event.listen("open-network", (e) => { location.hash = `#/red/${encodeURIComponent(e.payload)}`; });
render();
poll();
setInterval(() => { if (document.visibilityState === "visible") poll(); else tick(); }, 1000);
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") poll(); });
