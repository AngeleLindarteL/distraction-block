import { test } from "node:test";
import assert from "node:assert/strict";
import * as L from "./logic.mjs";

const net = (id, state, extra = {}) => ({
  id, name: id, color: "#123456", managed: true, state, can_unlock: state?.kind === "Blocked",
  usage_today_min: 0, limit_min: 0, blocked_attempts_today: 0, domains: [{ domain: id + ".com" }], ...extra,
});
const prot = (on, mode = "total", deactivation_at = null) => ({ on, mode, deactivation_at });
const status = (networks, extra = {}) => ({
  networks, next_ladder_step_min: 15, unlocks_today: 1, ladder_preview: [5, 15, 30, 60, 120],
  mode: "root", problems: [], protection: prot(true), limit_max_min: 240, limit_step_min: 5, ...extra,
});

test("formatting", () => {
  assert.equal(L.fmtMin(0), "0 min");
  assert.equal(L.fmtMin(45), "45 min");
  assert.equal(L.fmtMin(60), "1 h");
  assert.equal(L.fmtMin(65), "1 h 5 min");
  assert.equal(L.fmtMin(-3), "0 min");
  assert.deepEqual(L.fmtHM(125), { h: 2, m: 5 });
  assert.deepEqual(L.fmtHM(-1), { h: 0, m: 0 });
  assert.equal(L.fmtClock(0), "0:00");
  assert.equal(L.fmtClock(59.2), "1:00");
  assert.equal(L.fmtClock(605), "10:05");
  assert.equal(L.fmtClock(3600 + 62), "1:01:02");
  assert.equal(L.fmtClock(-5), "0:00");
  assert.equal(L.fmtLong(59), "1 min");
  assert.equal(L.fmtLong(3600 * 23 + 41 * 60), "23 h 41 min");
  assert.equal(L.fmtLong(-1), "0 min");
  assert.equal(L.plural(1, "intento", "intentos"), "1 intento");
  assert.equal(L.plural(3, "intento", "intentos"), "3 intentos");
});

test("progress", () => {
  assert.equal(L.progress(0, 100, 50), 0.5);
  assert.equal(L.progress(0, 100, -1), 0);
  assert.equal(L.progress(0, 100, 200), 1);
  assert.equal(L.progress(5, 5, 6), 1);
});

test("activeNetworks and todayTotals", () => {
  const a = net("a", { kind: "Blocked" }, { usage_today_min: 3, blocked_attempts_today: 2 });
  const b = net("b", { kind: "Allowed", remaining_free_min: 0 }, { managed: false, usage_today_min: 50 });
  const c = net("custom", { kind: "Blocked" }, { domains: [] });
  const s = status([a, b, c]);
  assert.deepEqual(L.activeNetworks(s).map((n) => n.id), ["a"]);
  assert.deepEqual(L.todayTotals(s), { minutes: 3, attempts: 2 });
});

test("netKind", () => {
  const s = status([]);
  assert.equal(L.netKind(net("a", { kind: "Blocked" }), s), "blocked");
  assert.equal(L.netKind(net("a", { kind: "Waiting" }), s), "waiting");
  assert.equal(L.netKind(net("a", { kind: "Unlocked" }), s), "unlocked");
  assert.equal(L.netKind(net("a", { kind: "Allowed" }), s), "free");
  assert.equal(L.netKind(net("a", { kind: "?" }), s), "free");
  assert.equal(L.netKind(net("a", { kind: "Blocked" }), status([], { protection: prot(false) })), "off");
});

test("cardView per state", () => {
  const free = net("f", { kind: "Allowed", remaining_free_min: 18 }, { limit_min: 30, usage_today_min: 12 });
  let v = L.cardView(free, status([free]));
  assert.equal(v.sub, "12 de 30 min usados");
  assert.equal(v.free, 18);
  assert.equal(v.cap, null);

  const b0 = net("b", { kind: "Blocked" });
  v = L.cardView(b0, status([b0]));
  assert.equal(v.sub, "Siempre bloqueada");
  assert.deepEqual(v.cap, { tone: "", icon: "lock", text: "Bloqueada" });
  assert.equal(v.unlockable, true);
  const b30 = net("c", { kind: "Blocked" }, { limit_min: 30 });
  assert.equal(L.cardView(b30, status([b30])).sub, "Límite de 30 min alcanzado");

  const w = net("w", { kind: "Waiting", until: 1000, grant_min: 5 });
  v = L.cardView(w, status([b0, w]));
  assert.equal(v.sub, "Luego 5 min de uso");
  assert.equal(v.cap.tone, "or");
  assert.equal(v.until, 1000);
  assert.equal(v.from, 700);
  assert.equal(v.grant, 5);
  assert.equal(L.cardView(w, status([w]), 1).from, 995);
  assert.equal(L.cardView({ ...b0, can_unlock: false }, status([b0, w])).unlockable, false);

  const u = net("u", { kind: "Unlocked", until: 2000, grant_min: 5 });
  v = L.cardView(u, status([u]));
  assert.equal(v.cap.tone, "gr");
  assert.equal(v.until, 2000);
  assert.equal(v.from, 1700);
  assert.equal(v.grant, 5);
  assert.equal(v.sub, "Desbloqueo temporal");

  const off = net("o", { kind: "Allowed", remaining_free_min: 0 }, { usage_today_min: 7 });
  assert.equal(L.cardView(off, status([off], { protection: prot(false) })).sub, "7 min hoy");

});

test("sideStatus", () => {
  const s = status([]);
  assert.equal(L.sideStatus(net("a", { kind: "Waiting", until: 9 }), s).until, 9);
  assert.equal(L.sideStatus(net("a", { kind: "Waiting", until: 9 }), s).tone, "live");
  assert.equal(L.sideStatus(net("a", { kind: "Unlocked", until: 8 }), s).tone, "unl");
  assert.equal(L.sideStatus(net("a", { kind: "Blocked" }), s).icon, "lock");
  assert.equal(L.sideStatus(net("a", { kind: "Allowed", remaining_free_min: 4 }), s).text, "4 min");
  assert.equal(L.sideStatus(net("a", { kind: "Blocked" }), status([], { protection: prot(false) })), null);
});

test("protectionView", () => {
  const off = L.protectionView(status([], { protection: prot(false, "suave") }));
  assert.equal(off.kind, "off");
  assert.equal(off.mode, "Suave");
  const on = L.protectionView(status([]));
  assert.equal(on.kind, "on");
  assert.match(on.text, /24 h/);
  assert.match(L.protectionView(status([], { protection: prot(true, "suave") })).text, /Suave/);
  const pend = L.protectionView(status([], { protection: prot(true, "total", 99) }));
  assert.equal(pend.kind, "pending");
  assert.equal(pend.until, 99);
});

test("ladderChips", () => {
  const c = L.ladderChips(status([]));
  assert.deepEqual(c.map((x) => x.cls), ["done", "now", "", "", ""]);
  assert.deepEqual(c.map((x) => x.min), [5, 15, 30, 60, 120]);
  assert.deepEqual(L.ladderChips(status([]), false).map((x) => x.cls), ["", "", "", "", ""]);
});

test("historyRows", () => {
  const days = [
    { date: "2026-01-01", networks: { a: { minutes: 10, blocked_attempts: 1 } } },
    { date: "2026-01-02", networks: { a: { minutes: 5, blocked_attempts: 0 }, b: { minutes: 20, blocked_attempts: 4 } } },
  ];
  const r = L.historyRows(days, [net("a"), net("b"), net("c")]);
  assert.deepEqual(r.map((x) => [x.n.id, x.minutes, x.attempts]), [["b", 20, 4], ["a", 15, 1], ["c", 0, 0]]);
});

test("chartLabel", () => {
  assert.equal(L.chartLabel("2026-11-27", 6, 7), "hoy");
  assert.equal(L.chartLabel("2026-11-26", 5, 7), "jue");
  assert.equal(L.chartLabel("2026-11-05", 4, 30), "5");
  assert.equal(L.chartLabel("2026-11-05", 3, 30), null);
});

test("parseRoute", () => {
  assert.deepEqual(L.parseRoute(""), { name: "hoy", param: null });
  assert.deepEqual(L.parseRoute("#/red/x%20y"), { name: "red", param: "x y" });
  assert.deepEqual(L.parseRoute("#/nope"), { name: "hoy", param: null });
  assert.deepEqual(L.parseRoute("#/ajustes"), { name: "ajustes", param: null });
});

test("stepLimit and limitLabel use the daemon's range", () => {
  const s = status([]);
  assert.equal(L.stepLimit(s, 0, -1), 0);
  assert.equal(L.stepLimit(s, 10, 1), 15);
  assert.equal(L.stepLimit(s, 240, 1), 240);
  assert.equal(L.stepLimit({ ...s, limit_step_min: 10 }, 10, 1), 20);
  assert.equal(L.limitLabel(0), "0 min · bloqueada");
  assert.equal(L.limitLabel(30), "30 min");
});

test("notices: problems plus dev mode", () => {
  assert.deepEqual(L.notices(status([])), []);
  assert.deepEqual(L.notices(status([], { problems: ["p"] })), ["p"]);
  assert.equal(L.notices(status([], { mode: "dev" })).length, 1);
});

test("splitQuiet groups silent always-blocked networks", () => {
  const quiet = net("q", { kind: "Blocked" });
  const tried = net("t", { kind: "Blocked" }, { blocked_attempts_today: 1 });
  const used = net("u", { kind: "Blocked" }, { usage_today_min: 3 });
  const limited = net("l", { kind: "Blocked" }, { limit_min: 10 });
  const free = net("f", { kind: "Allowed", remaining_free_min: 3 }, { limit_min: 5 });
  const r = L.splitQuiet(status([quiet, tried, used, limited, free]));
  assert.deepEqual(r.quiet.map((n) => n.id), ["q"]);
  assert.deepEqual(r.cards.map((n) => n.id), ["t", "u", "l", "f"]);
  const off = L.splitQuiet(status([quiet, used, free], { protection: prot(false) }));
  assert.deepEqual(off.quiet.map((n) => n.id), ["q", "f"]);
  assert.deepEqual(off.cards.map((n) => n.id), ["u"]);
});

test("noticeView", () => {
  const attempt = (network_id, host = network_id + ".com") => ({ id: 1, network_id, host, at: 100 });
  const ig = net("instagram", { kind: "Blocked" }, { name: "Instagram", tile_color: "#E4405F" });
  const rd = net("reddit", { kind: "Blocked" }, { name: "Reddit", limit_min: 30, can_unlock: false });
  const yt = net("youtube", { kind: "Waiting", until: 100 + 12 * 60, grant_min: 15 }, { name: "YouTube" });
  const custom = net("custom", { kind: "Blocked" }, { name: "Personalizado" });
  const nets = [ig, rd, yt, custom];
  const st = (a, extra = {}) => status(nets, { now: 100, blocked_attempt: a, ...extra });

  assert.equal(L.noticeView(st(null)), null);
  assert.equal(L.noticeView(st(undefined)), null);
  assert.equal(L.noticeView(st(attempt("tiktok"))), null, "unknown network");

  const v = L.noticeView(st(attempt("instagram", "www.instagram.com")));
  assert.equal(v.net, ig);
  assert.equal(v.title, "Instagram está bloqueado");
  assert.equal(v.reason, "Protección Total · Siempre bloqueada");
  assert.equal(v.host, "www.instagram.com");
  assert.equal(v.unlock, "Pedir desbloqueo · espera de 15 min");

  const r = L.noticeView(st(attempt("reddit"), { protection: prot(true, "suave") }));
  assert.equal(r.reason, "Protección Suave · Límite de 30 min alcanzado");
  assert.equal(r.unlock, null);

  assert.equal(L.noticeView(st(attempt("youtube"))).reason, "Tu desbloqueo llega en 12 min");
  assert.equal(L.noticeView(st(attempt("custom", "foo.example"))).title, "foo.example está bloqueado");

  // State changed since the attempt.
  const free = net("instagram", { kind: "Allowed", remaining_free_min: 75 }, { name: "Instagram" });
  assert.equal(L.noticeView(status([free], { now: 100, blocked_attempt: attempt("instagram") })).reason, "Te quedan 1 h 15 min hoy");
  const unl = net("instagram", { kind: "Unlocked", until: 900, grant_min: 5 }, { name: "Instagram" });
  assert.equal(L.noticeView(status([unl], { blocked_attempt: attempt("instagram") })).reason, "Desbloqueo temporal activo");
  assert.equal(L.noticeView(st(attempt("instagram"), { protection: prot(false) })).reason, "Protección desactivada");
});
