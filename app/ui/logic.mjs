// Pure UI logic: formatting, countdowns and daemon state → view mapping.
// Single source for this logic (the visual layer only renders); tested with `node --test`.

export function fmtMin(m) {
  m = Math.max(0, Math.round(m));
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  const r = m % 60;
  return r ? `${h} h ${r} min` : `${h} h`;
}

/** Minutes → {h, m} for big numbers. */
export function fmtHM(m) {
  m = Math.max(0, Math.round(m));
  return { h: Math.floor(m / 60), m: m % 60 };
}

/** Seconds → "4:05" / "1:02:03" countdown. */
export function fmtClock(sec) {
  sec = Math.max(0, Math.ceil(sec));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  const pad = (n) => String(n).padStart(2, "0");
  return h ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
}

/** Seconds → "23 h 41 min" for long waits. */
export function fmtLong(sec) {
  const m = Math.max(0, Math.ceil(sec / 60));
  const h = Math.floor(m / 60);
  return h ? `${h} h ${m % 60} min` : `${m} min`;
}

export function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

/** Fraction (0..1) of an interval that has elapsed. */
export function progress(from, to, now) {
  return Math.min(1, Math.max(0, (now - from) / Math.max(1, to - from)));
}

/** Networks shown in the app: managed ones (custom only with domains). */
export function activeNetworks(status) {
  return status.networks.filter((n) => n.managed && (n.id !== "custom" || n.domains.length > 0));
}

/** 'off' | 'free' | 'blocked' | 'waiting' | 'unlocked'. */
export function netKind(n, status) {
  if (!status.protection.on) return "off";
  return { Allowed: "free", Blocked: "blocked", Waiting: "waiting", Unlocked: "unlocked" }[n.state.kind] || "free";
}

/**
 * View model of a network card / detail header.
 * {kind, sub, cap: null|{tone, icon, text}, free, until, from, grant, unlockable}
 */
export function cardView(n, status, minuteSecs = 60) {
  const kind = netKind(n, status);
  const st = n.state;
  const v = { kind, sub: "", cap: null, free: 0, until: 0, from: 0, grant: 0, unlockable: false };
  switch (kind) {
    case "off":
      v.sub = `${fmtMin(n.usage_today_min)} hoy`;
      break;
    case "free":
      v.sub = `${n.usage_today_min} de ${n.limit_min} min usados`;
      v.free = st.remaining_free_min;
      break;
    case "blocked":
      v.sub = n.limit_min ? `Límite de ${n.limit_min} min alcanzado` : "Siempre bloqueada";
      v.cap = { tone: "", icon: "lock", text: "Bloqueada" };
      v.unlockable = n.can_unlock;
      break;
    case "waiting":
      v.sub = `Luego ${st.grant_min} min de uso`;
      v.cap = { tone: "or", icon: "hourglass", text: "Esperando" };
      v.until = st.until;
      v.grant = st.grant_min;
      v.from = st.until - st.grant_min * minuteSecs;
      break;
    case "unlocked":
      v.sub = "Desbloqueo temporal";
      v.cap = { tone: "gr", icon: "lock-open", text: "Abierta" };
      v.until = st.until;
      v.grant = st.grant_min;
      v.from = st.until - st.grant_min * minuteSecs;
      break;
  }
  return v;
}

/** Short status for the sidebar: {tone, icon, text, until}. */
export function sideStatus(n, status) {
  const kind = netKind(n, status);
  if (kind === "waiting") return { tone: "live", icon: "hourglass", text: "", until: n.state.until };
  if (kind === "unlocked") return { tone: "unl", icon: "", text: "", until: n.state.until };
  if (kind === "blocked") return { tone: "", icon: "lock", text: "", until: 0 };
  if (kind === "free") return { tone: "", icon: "", text: `${n.state.remaining_free_min} min`, until: 0 };
  return null;
}

/** Hero / protection state. */
export function protectionView(status) {
  const p = status.protection;
  const mode = p.mode === "total" ? "Total" : "Suave";
  if (!p.on) {
    return { kind: "off", color: "#8e8e93", icon: "shield-off", title: "Protección desactivada",
      text: "Las redes están accesibles. Actívala cuando quieras volver a la calma.", mode, until: 0 };
  }
  if (p.deactivation_at) {
    return { kind: "pending", color: "var(--orange)", icon: "clock", title: "Se desactiva en",
      text: "Todo sigue bloqueado hasta entonces. Puedes cancelar la solicitud cuando quieras.", mode, until: p.deactivation_at };
  }
  return { kind: "on", color: "var(--green)", icon: "shield-check", title: "Protección activada",
    text: p.mode === "total"
      ? "Desactivar requiere 24 h de espera. Puedes pedir desbloqueos temporales por red."
      : "Modo Suave: puedes desactivarlo cuando lo necesites, sin esperas.",
    mode, until: 0 };
}

/** Today's totals over active networks. */
export function todayTotals(status) {
  const nets = activeNetworks(status);
  return {
    minutes: nets.reduce((a, n) => a + n.usage_today_min, 0),
    attempts: nets.reduce((a, n) => a + n.blocked_attempts_today, 0),
  };
}

/** Ladder chips for the unlock modal / settings: [{min, cls}]. */
export function ladderChips(status, highlight = true) {
  return status.ladder_preview.map((m, i) => ({
    min: m,
    cls: !highlight ? "" : i < status.unlocks_today ? "done" : i === status.unlocks_today ? "now" : "",
  }));
}

/** Per-network totals over history days, sorted by minutes desc. */
export function historyRows(days, nets) {
  return nets
    .map((n) => ({
      n,
      minutes: days.reduce((a, d) => a + ((d.networks[n.id] || {}).minutes || 0), 0),
      attempts: days.reduce((a, d) => a + ((d.networks[n.id] || {}).blocked_attempts || 0), 0),
    }))
    .sort((a, b) => b.minutes - a.minutes);
}

const DAYS = ["dom", "lun", "mar", "mié", "jue", "vie", "sáb"];

/** Bar label: weekday for ≤7 days, day number every 5 bars otherwise, "hoy" last. */
export function chartLabel(dateStr, i, len) {
  if (i === len - 1) return "hoy";
  if (len > 7 && i % 5 !== 4) return null;
  const d = new Date(dateStr + "T12:00:00");
  return len <= 7 ? DAYS[d.getDay()] : String(d.getDate());
}

/** Limit stepper: next value within the daemon's range (one step per click). */
export function stepLimit(status, current, dir) {
  return Math.max(0, Math.min(status.limit_max_min, current + dir * status.limit_step_min));
}

/** Label for a daily limit. */
export function limitLabel(min) {
  return min ? `${min} min` : "0 min · bloqueada";
}

/** Notices to show: daemon-reported problems, plus dev mode. */
export function notices(status) {
  return status.mode === "dev"
    ? [...status.problems, "Servicio en modo de prueba: el bloqueo no se aplica al sistema."]
    : status.problems;
}

/**
 * Networks with nothing to say are grouped in one quiet row: while on, the
 * always-blocked ones without activity; while off, those without usage.
 */
export function splitQuiet(status) {
  const cards = [];
  const quiet = [];
  for (const n of activeNetworks(status)) {
    const idle = n.usage_today_min === 0 && n.blocked_attempts_today === 0;
    const silent = status.protection.on
      ? idle && n.state.kind === "Blocked" && n.limit_min === 0
      : n.usage_today_min === 0;
    (silent ? quiet : cards).push(n);
  }
  return { cards, quiet };
}

/** Parses "#/red/instagram" style hashes. */
export function parseRoute(hash) {
  const h = (hash || "#/hoy").replace(/^#\/?/, "");
  const [name, param] = h.split("/");
  const valid = ["hoy", "historial", "ajustes", "red"];
  return { name: valid.includes(name) ? name : "hoy", param: param ? decodeURIComponent(param) : null };
}

/**
 * Blocked-site notice for `status.blocked_attempt`, or null when there is
 * nothing to show: {net, title, reason, host, unlock: null|label}.
 */
export function noticeView(status) {
  const a = status.blocked_attempt;
  const n = a && status.networks.find((x) => x.id === a.network_id);
  if (!n) return null;
  const v = cardView(n, status);
  const reason = {
    blocked: `Protección ${protectionView(status).mode} · ${v.sub}`,
    waiting: `Tu desbloqueo llega en ${fmtLong(v.until - status.now)}`,
    unlocked: "Desbloqueo temporal activo",
    free: `Te quedan ${fmtMin(v.free)} hoy`,
    off: "Protección desactivada",
  }[v.kind];
  return {
    net: n,
    title: `${n.id === "custom" ? a.host : n.name} está bloqueado`,
    reason,
    host: a.host,
    unlock: v.unlockable ? `Pedir desbloqueo · espera de ${fmtMin(status.next_ladder_step_min)}` : null,
  };
}
