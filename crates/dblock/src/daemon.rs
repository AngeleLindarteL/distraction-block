//! Daemon runtime: shared state, enforcement, IPC server, restore and shutdown.

use crate::clock::{https_time, local_clock, monotonic_secs, TrustedClock};
use crate::dns;
use crate::enforce::{browsers, dnsconfig, flush_dns_cache, hosts, pf, System};
use crate::ipc::{DaemonMode, Request, Response, Status, MAX_LINE};
use crate::ips::SeenIps;
use crate::notice::{self, Notices};
use crate::rules::{Clock, Engine, Verdict};
use crate::settings::Settings;
use crate::storage::{DaemonState, Store};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Notify;

/// Network time: retry until the first success, then re-anchor periodically.
const TIME_RETRY: Duration = Duration::from_secs(30);
const TIME_RESYNC: Duration = Duration::from_secs(4 * 3600);
/// Cheap check that system DNS still points at us.
const DNS_CHECK: Duration = Duration::from_secs(5);

pub struct Config {
    pub mode: DaemonMode,
    pub system: Box<dyn System>,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub dns_addrs: Vec<SocketAddr>,
    /// Loopback listeners that see connections to blocked names (notices).
    pub notice_addrs: Vec<SocketAddr>,
    /// Fixed upstreams; empty = discover from the system.
    pub upstreams: Vec<SocketAddr>,
    pub hosts_path: PathBuf,
    pub minute_secs: i64,
    /// Anchor the clock to network time (off in dev/tests: no network needed).
    pub time_sync: bool,
}

struct Inner {
    engine: Engine,
    dstate: DaemonState,
    clock: TrustedClock,
}

/// Enforcement layers that failed (reported to the UI as problems).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Failures {
    dns_bind: bool,
    dns_config: bool,
    pf: bool,
    dns_guard: bool,
    hosts: bool,
    browsers: bool,
    browser_conflict: bool,
    clock_unsynced: bool,
    vpn: bool,
}

impl Failures {
    fn messages(&self) -> Vec<String> {
        [
            (
                self.dns_bind,
                "El filtro DNS no pudo arrancar: el bloqueo es incompleto.",
            ),
            (
                self.dns_config,
                "No se pudo configurar el DNS del sistema: el bloqueo es incompleto.",
            ),
            (self.pf, "No se pudo cargar el cortafuegos (pf)."),
            (self.dns_guard, "pf rechazó la regla que impide cambiar el DNS: cambiarlo a mano puede saltarse el filtro."),
            (self.hosts, "No se pudo actualizar /etc/hosts."),
            (self.vpn, "VPN activa: el filtro DNS no se aplica."),
            (self.clock_unsynced, "Reloj sin sincronizar: se usa la última hora conocida."),
            (self.browser_conflict, "Una política de navegador existente impide desactivar su DNS cifrado."),
            (
                self.browsers,
                "No se pudieron aplicar las políticas de los navegadores.",
            ),
        ]
        .into_iter()
        .filter(|(failed, _)| *failed)
        .map(|(_, m)| m.to_string())
        .collect()
    }
}

/// What enforcement last applied.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Snapshot {
    domains: BTreeSet<String>,
    ips: BTreeSet<IpAddr>,
}

pub struct Shared {
    sys: Box<dyn System>,
    mode: DaemonMode,
    store: Store,
    hosts_path: PathBuf,
    fixed_upstreams: Vec<SocketAddr>,
    inner: Mutex<Inner>,
    seen: Mutex<SeenIps>,
    /// The primary network's own DNS servers (DHCP/RDNSS).
    network_dns: Mutex<Vec<IpAddr>>,
    /// Resolvers currently allowed by the pf DNS guard (besides loopback).
    dns_allow: Mutex<Vec<IpAddr>>,
    /// Whether browser policies are currently applied (None = unknown).
    browsers_on: Mutex<Option<bool>>,
    upstreams: RwLock<Vec<SocketAddr>>,
    usage_dirty: AtomicBool,
    notify: Notify,
    failures: Mutex<Failures>,
    notices: Mutex<Notices>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Inner {
    fn now(&self) -> Clock {
        local_clock(self.clock.at(monotonic_secs()))
    }
}

impl Shared {
    fn new(cfg: Config, store: Store) -> Self {
        let settings: Settings = store.load("settings.json");
        let dstate: DaemonState = store.load("state.json");
        let wall = chrono::Utc::now().timestamp();
        let clock = TrustedClock::start(None, wall, dstate.trusted_ts, monotonic_secs());
        let engine = Engine::new(settings, dstate.engine.clone(), store.load("usage.json"))
            .with_minute_secs(cfg.minute_secs);
        Self {
            sys: cfg.system,
            mode: cfg.mode,
            store,
            hosts_path: cfg.hosts_path,
            fixed_upstreams: cfg.upstreams,
            inner: Mutex::new(Inner {
                engine,
                dstate,
                clock,
            }),
            seen: Mutex::new(SeenIps::default()),
            network_dns: Mutex::new(Vec::new()),
            dns_allow: Mutex::new(Vec::new()),
            browsers_on: Mutex::new(None),
            upstreams: RwLock::new(vec![]),
            usage_dirty: AtomicBool::new(false),
            notify: Notify::new(),
            failures: Mutex::new(Failures::default()),
            notices: Mutex::new(Notices::default()),
        }
    }

    #[cfg(test)]
    fn now(&self) -> Clock {
        lock(&self.inner).now()
    }

    pub(crate) fn on_query(&self, name: &str) -> Verdict {
        let (v, dirty) = {
            let mut g = lock(&self.inner);
            let now = g.now();
            g.engine.on_query(name, &now)
        };
        if dirty {
            self.usage_dirty.store(true, Ordering::Relaxed);
        }
        v
    }

    pub(crate) fn record_ips(&self, domain: &str, dedicated: bool, ips: &[IpAddr]) {
        if dedicated {
            lock(&self.seen).record(domain, ips);
        }
    }

    /// A connection reached a notice listener asking for `host`: record it
    /// when it is a blocked network's front door (cooldown per network).
    pub(crate) fn on_blocked_connection(&self, host: &str) {
        let (network, ts) = {
            let g = lock(&self.inner);
            let now = g.now();
            (g.engine.blocked_front_door(host, &now), now.ts)
        };
        if let Some(id) = network {
            if lock(&self.notices).record(&id, host, ts) {
                crate::log!("intento bloqueado: {id} ({host})");
            }
        }
    }

    pub(crate) fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn status(&self) -> Status {
        let view = {
            let g = lock(&self.inner);
            g.engine.view(&g.now())
        };
        Status {
            view,
            mode: self.mode,
            problems: lock(&self.failures).messages(),
            blocked_attempt: lock(&self.notices).last().cloned(),
        }
    }

    fn set_failure(&self, f: impl FnOnce(&mut Failures)) {
        f(&mut lock(&self.failures));
    }

    /// Writes settings + state (snapshot taken under the store lock, so the
    /// latest data always lands last).
    fn save_state(&self) {
        self.store.transaction(|w| {
            let (settings, state) = {
                let mut g = lock(&self.inner);
                let ts = g.now().ts;
                g.dstate.engine = g.engine.state.clone();
                g.dstate.trusted_ts = Some(ts);
                (g.engine.settings.clone(), g.dstate.clone())
            };
            let _ = w.write("settings.json", &settings);
            let _ = w.write("state.json", &state);
        });
    }

    fn save_usage(&self) {
        self.store.transaction(|w| {
            let history = lock(&self.inner).engine.history.clone();
            let _ = w.write("usage.json", &history);
        });
        self.usage_dirty.store(false, Ordering::Relaxed);
    }

    fn snapshot(&self) -> Snapshot {
        let domains = {
            let g = lock(&self.inner);
            g.engine.blocked_domains(&g.now())
        };
        let ips = lock(&self.seen).blocked_ips(&domains);
        Snapshot { domains, ips }
    }

    /// Hosts, pf table, then DNS cache flush.
    fn apply(&self, old: &Snapshot, new: &Snapshot) {
        let hosts_ok = hosts::apply(&*self.sys, &self.hosts_path, &new.domains)
            .map_err(|e| crate::log!("no se pudo actualizar /etc/hosts: {e}"))
            .is_ok();
        self.set_failure(|f| f.hosts = !hosts_ok);
        let added: Vec<IpAddr> = new.ips.difference(&old.ips).copied().collect();
        let removed: Vec<IpAddr> = old.ips.difference(&new.ips).copied().collect();
        pf::update_table(&*self.sys, &added, &removed);
        flush_dns_cache(&*self.sys);
        crate::log!(
            "bloqueo aplicado: {} dominios, {} IPs",
            new.domains.len(),
            new.ips.len()
        );
    }

    /// After a day rollover, forgets IPs that no longer keep anything blocked.
    fn roll_day(&self, seen_day: &mut Option<chrono::NaiveDate>, blocked: &BTreeSet<String>) {
        let today = lock(&self.inner).engine.state.day;
        if today != *seen_day {
            *seen_day = today;
            lock(&self.seen).prune(blocked);
        }
    }

    fn refresh_upstreams(&self) {
        let list = if self.fixed_upstreams.is_empty() {
            let backup = lock(&self.inner).dstate.dns.clone();
            let d = dnsconfig::discover(&*self.sys, &backup);
            *lock(&self.network_dns) = d.network_dns;
            d.upstreams
        } else {
            self.fixed_upstreams.clone()
        };
        if let Ok(mut w) = self.upstreams.write() {
            if *w != list {
                crate::log!("servidores DNS de origen: {list:?}");
                *w = list;
            }
        }
    }

    /// Points every network service's DNS at us. Returns whether anything
    /// changed (the caller then flushes the DNS cache).
    fn assert_dns(&self) -> bool {
        let mut backup = lock(&self.inner).dstate.dns.clone();
        let out = dnsconfig::assert_override(&*self.sys, &mut backup, |b| {
            lock(&self.inner).dstate.dns = b.clone();
            self.save_state();
        });
        lock(&self.inner).dstate.dns = backup;
        self.set_failure(|f| f.dns_config = !out.ok);
        out.changed
    }

    /// Cheap periodic check (`scutil --dns`): keeps the pf DNS allow-list in
    /// sync, reports an active VPN and re-asserts our DNS if normal
    /// lookups would go elsewhere, flushing the cache when it had to fix it.
    fn check_dns(&self, guard: bool) {
        let Some(out) = self.sys.query("scutil", &["--dns"]) else {
            return;
        };
        let r = dnsconfig::parse_scutil_dns(&out.stdout);
        let tunnel = dnsconfig::tunnel_routed(&*self.sys, &r.tunnel);
        self.set_failure(|f| f.vpn = !tunnel.is_empty());
        if guard {
            // Domain-scoped (split-DNS), full-tunnel VPN and the network's own
            // (captive portal) resolvers stay reachable for mDNSResponder.
            let mut want: Vec<IpAddr> = r.supplemental.clone();
            want.extend(&tunnel);
            want.extend(lock(&self.network_dns).iter());
            let mut allow = lock(&self.dns_allow);
            if *allow != want {
                pf::set_dns_allow(&*self.sys, &want);
                *allow = want;
            }
        }
        if r.bypassed() && self.assert_dns() {
            flush_dns_cache(&*self.sys);
        }
    }

    /// Browser DoH policies follow protection: applied when it turns on,
    /// removed when it turns off (and at start-up if left over). With
    /// `recheck`, missing keys are re-applied while on.
    fn sync_browsers(&self, recheck: bool) {
        let on = lock(&self.inner).engine.state.protection.on;
        let mut cur = lock(&self.browsers_on);
        if *cur == Some(on) && !(on && recheck) {
            return;
        }
        if on {
            let a = browsers::apply(&*self.sys);
            let mut g = lock(&self.inner);
            for k in a.written {
                if !g.dstate.browser_keys.contains(&k) {
                    g.dstate.browser_keys.push(k);
                }
            }
            drop(g);
            self.set_failure(|f| {
                f.browsers = !a.ok;
                f.browser_conflict = a.conflicts > 0;
            });
        } else {
            let keys = std::mem::take(&mut lock(&self.inner).dstate.browser_keys);
            browsers::remove(&*self.sys, &keys);
            self.set_failure(|f| {
                f.browsers = false;
                f.browser_conflict = false;
            });
        }
        *cur = Some(on);
        drop(cur);
        self.save_state();
    }

    fn handle(&self, req: Request) -> Response {
        let mut g = lock(&self.inner);
        let clock = g.now();
        let e = &mut g.engine;
        let result = match req {
            Request::GetStatus => {
                drop(g);
                return Response::Status(Box::new(self.status()));
            }
            Request::GetHistory { days } => return Response::History(e.history(days, &clock)),
            Request::RequestUnlock { network_id } => e.request_unlock(&network_id, &clock),
            Request::CancelUnlock => {
                e.cancel_unlock();
                Ok(())
            }
            Request::UpdateSettings { settings } => e.update_settings(settings),
            Request::SetProtection { on, mode } => e.set_protection(on, mode),
            Request::RequestDeactivation => e.request_deactivation(&clock),
            Request::CancelDeactivation => {
                e.cancel_deactivation();
                Ok(())
            }
        };
        drop(g);
        if let Err(message) = result {
            return Response::Error { message };
        }
        self.save_state();
        self.notify.notify_one();
        Response::Status(Box::new(self.status()))
    }
}

/// Undoes every system change recorded in `state`. Used on shutdown and by
/// `dblockd --restore` (uninstall). Never touches DNS we didn't set.
pub fn restore_system(sys: &dyn System, state: &mut DaemonState, hosts_path: &Path) {
    dnsconfig::restore(sys, &mut state.dns);
    pf::unload(sys, state.pf_token.take().as_deref());
    if let Err(e) = hosts::apply(sys, hosts_path, &BTreeSet::new()) {
        crate::log!("no se pudo limpiar /etc/hosts: {e}");
    }
    browsers::remove(sys, &std::mem::take(&mut state.browser_keys));
    flush_dns_cache(sys);
}

/// `dblockd --restore`: restore from the persisted state, then exit.
pub fn restore_from_disk(sys: &dyn System, state_dir: &Path, hosts_path: &Path) -> i32 {
    let Ok(store) = Store::new(state_dir.to_path_buf()) else {
        return 1;
    };
    let mut state: DaemonState = store.load("state.json");
    restore_system(sys, &mut state, hosts_path);
    // Uninstalling must never leave a service without internet.
    dnsconfig::reset_orphans(sys);
    let _ = store.save("state.json", &state);
    crate::log!("configuración del sistema restaurada");
    0
}

fn bind_ipc(path: &Path) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(l)
}

/// Parses one request line (already length-checked).
fn parse_request(line: &[u8]) -> Result<Request, Response> {
    serde_json::from_slice(line).map_err(|e| Response::Error {
        message: format!("Petición inválida: {e}"),
    })
}

async fn ipc_conn(shared: Arc<Shared>, stream: UnixStream) -> std::io::Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    loop {
        let mut line = Vec::new();
        let n = (&mut reader)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut line)
            .await?;
        if n == 0 {
            return Ok(());
        }
        let too_long = line.len() > MAX_LINE;
        let resp = if too_long {
            Response::Error {
                message: "Petición demasiado larga".into(),
            }
        } else if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        } else {
            match parse_request(&line) {
                Ok(req) => {
                    let s = shared.clone();
                    tokio::task::spawn_blocking(move || s.handle(req))
                        .await
                        .unwrap_or(Response::Error {
                            message: "error interno".into(),
                        })
                }
                Err(resp) => resp,
            }
        };
        let mut out = serde_json::to_string(&resp).unwrap_or_default();
        out.push('\n');
        w.write_all(out.as_bytes()).await?;
        if too_long {
            return Ok(());
        }
    }
}

async fn blocking(shared: &Arc<Shared>, f: impl FnOnce(&Shared) + Send + 'static) {
    let s = shared.clone();
    let _ = tokio::task::spawn_blocking(move || f(&s)).await;
}

/// Re-anchors the trusted clock with the HTTPS `Date` header: every
/// `TIME_RETRY` until the first success, then every `TIME_RESYNC`. Never
/// blocks start-up. Until it succeeds the UI reports an unsynced clock.
fn spawn_clock_sync(shared: Arc<Shared>) {
    shared.set_failure(|f| f.clock_unsynced = true);
    tokio::spawn(async move {
        loop {
            let s = shared.clone();
            let t = tokio::task::spawn_blocking(move || https_time(&*s.sys))
                .await
                .ok()
                .flatten();
            let wait = match t {
                Some(t) => {
                    lock(&shared.inner).clock.resync(t, monotonic_secs());
                    shared.set_failure(|f| f.clock_unsynced = false);
                    TIME_RESYNC
                }
                None => TIME_RETRY,
            };
            tokio::time::sleep(wait).await;
        }
    });
}

/// Runs the daemon until SIGTERM/SIGINT. Returns the process exit code.
pub async fn run(cfg: Config) -> i32 {
    let store = match Store::new(cfg.state_dir.clone()) {
        Ok(s) => s,
        Err(e) => {
            crate::log!("no se pudo crear {}: {e}", cfg.state_dir.display());
            return 1;
        }
    };
    let time_sync = cfg.time_sync;
    let socket = cfg.socket.clone();
    let dns_addrs = cfg.dns_addrs.clone();
    let notice_addrs = cfg.notice_addrs.clone();
    let shared = Arc::new(Shared::new(cfg, store));
    crate::log!("dblockd iniciado ({:?})", shared.mode);
    if lock(&shared.inner).dstate.dns.overridden {
        crate::log!("cierre inesperado detectado: se conservan los DNS originales guardados");
    }
    shared.refresh_upstreams();

    // 1. Bind DNS first; only then touch system DNS settings.
    let listeners = dns::bind(&dns_addrs).await;
    let dns_ok = !listeners.udp.is_empty();
    shared.set_failure(|f| f.dns_bind = !dns_ok);
    if dns_ok {
        dns::serve(shared.clone(), listeners);
        blocking(&shared, |s| {
            s.assert_dns();
            s.refresh_upstreams();
        })
        .await;
    } else {
        crate::log!("no se pudo abrir el puerto DNS: la configuración DNS no se modifica");
    }
    // Blocked-site notices: optional, failures only logged.
    notice::serve(shared.clone(), notice::bind(&notice_addrs).await);
    if time_sync {
        spawn_clock_sync(shared.clone());
    }

    // 2. pf (releasing a token left by a crash first). The DNS guard only
    //    makes sense while our listener answers.
    let guard = {
        let s = shared.clone();
        tokio::task::spawn_blocking(move || {
            let old = lock(&s.inner).dstate.pf_token.take();
            pf::unload(&*s.sys, old.as_deref());
            let loaded = pf::load(&*s.sys, &s.store.dir, dns_ok);
            let guard = loaded.as_ref().is_some_and(|l| l.dns_guard);
            s.set_failure(|f| {
                f.pf = loaded.is_none();
                f.dns_guard = dns_ok && loaded.is_some() && !guard;
            });
            lock(&s.inner).dstate.pf_token = loaded.map(|l| l.token);
            s.save_state();
            guard
        })
        .await
        .unwrap_or(false)
    };

    // 3. IPC.
    match bind_ipc(&socket) {
        Ok(listener) => {
            let shared = shared.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(ipc_conn(shared.clone(), stream));
                }
            });
            crate::log!("socket IPC en {}", socket.display());
        }
        Err(e) => crate::log!("no se pudo abrir el socket {}: {e}", socket.display()),
    }

    // 4. Main loop.
    let (Ok(mut sigterm), Ok(mut sigint)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return 1;
    };
    let mut applied: Option<Snapshot> = None;
    let mut day = lock(&shared.inner).engine.state.day;
    let mut last_save = Instant::now();
    let mut last_dns_check = Instant::now();
    let mut last_upstreams = Instant::now();
    loop {
        tokio::select! {
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = tokio::time::sleep(Duration::from_millis(250)) => {},
            _ = shared.notify.notified() => {},
        }
        let changed = {
            let mut g = lock(&shared.inner);
            let now = g.now();
            g.engine.tick(&now)
        };
        if changed {
            blocking(&shared, |s| s.save_state()).await;
        }
        let snap = shared.snapshot();
        shared.roll_day(&mut day, &snap.domains);
        if applied.as_ref() != Some(&snap) {
            let old = applied.take().unwrap_or_default();
            let new = snap.clone();
            blocking(&shared, move |s| s.apply(&old, &new)).await;
            applied = Some(snap);
        }
        blocking(&shared, |s| s.sync_browsers(false)).await;
        // Persist at least every minute (also keeps the trusted time fresh).
        if last_save.elapsed() >= Duration::from_secs(60) {
            last_save = Instant::now();
            blocking(&shared, |s| {
                if s.usage_dirty.load(Ordering::Relaxed) {
                    s.save_usage();
                }
                s.sync_browsers(true);
                s.save_state();
            })
            .await;
        }
        if dns_ok && last_dns_check.elapsed() >= DNS_CHECK {
            last_dns_check = Instant::now();
            blocking(&shared, move |s| s.check_dns(guard)).await;
        }
        if last_upstreams.elapsed() >= Duration::from_secs(30) {
            last_upstreams = Instant::now();
            blocking(&shared, |s| s.refresh_upstreams()).await;
        }
    }

    crate::log!("deteniendo: restaurando la configuración del sistema");
    blocking(&shared, |s| {
        let mut state = lock(&s.inner).dstate.clone();
        restore_system(&*s.sys, &mut state, &s.hosts_path);
        lock(&s.inner).dstate = state;
        s.save_usage();
        s.save_state();
    })
    .await;
    let _ = std::fs::remove_file(&socket);
    crate::log!("dblockd detenido");
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::fake::Fake;
    use crate::ipc::Mode;

    fn shared(tag: &str) -> (Shared, Arc<Fake>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("dbd-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hosts = dir.join("hosts");
        let store = Store::new(dir.clone()).unwrap();
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        let fake = Arc::new(Fake::default());
        let cfg = Config {
            mode: DaemonMode::Root,
            system: Box::new(fake.clone()),
            state_dir: dir.clone(),
            socket: dir.join("s.sock"),
            dns_addrs: vec![],
            notice_addrs: vec![],
            upstreams: vec!["127.0.0.2:53".parse().unwrap()],
            hosts_path: hosts,
            minute_secs: 60,
            time_sync: false,
        };
        (Shared::new(cfg, store), fake, dir)
    }

    #[test]
    fn snapshot_and_apply_drive_hosts_and_pf() {
        let (s, fake, dir) = shared("apply");
        assert!(s.snapshot().domains.is_empty(), "off: nothing blocked");
        s.record_ips("x.com", true, &["10.0.0.4".parse().unwrap()]);
        s.record_ips("reddit.com", false, &["10.0.0.1".parse().unwrap()]);
        assert!(matches!(
            s.handle(Request::SetProtection {
                on: true,
                mode: Mode::Suave
            }),
            Response::Status(_)
        ));
        let snap = s.snapshot();
        assert!(snap.domains.contains("x.com") && snap.domains.contains("reddit.com"));
        assert_eq!(
            snap.ips,
            ["10.0.0.4".parse().unwrap()].into(),
            "only dedicated IPs"
        );
        s.apply(&Snapshot::default(), &snap);
        let c = fake.calls.lock().unwrap().clone();
        assert!(c
            .iter()
            .any(|c| c.ends_with("-t db_blocked -T add 10.0.0.4")));
        assert!(c.iter().any(|c| c == "dscacheutil -flushcache"));
        assert!(fake
            .files
            .lock()
            .unwrap()
            .keys()
            .any(|f| f.ends_with("/hosts")));
        assert!(s.status().problems.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn status_reports_failures_and_errors_are_returned() {
        let (s, _fake, dir) = shared("status");
        s.set_failure(|f| f.pf = true);
        let st = s.status();
        assert_eq!(st.problems, vec!["No se pudo cargar el cortafuegos (pf)."]);
        assert_eq!(st.mode, DaemonMode::Root);
        assert_eq!(st.view.now, s.now().ts);
        let r = s.handle(Request::RequestUnlock {
            network_id: "nope".into(),
        });
        assert_eq!(
            r,
            Response::Error {
                message: "Red desconocida".into()
            }
        );
        assert!(
            matches!(s.handle(Request::GetHistory { days: 3 }), Response::History(h) if h.days.len() == 3)
        );
        assert!(matches!(
            s.handle(Request::CancelUnlock),
            Response::Status(_)
        ));
        assert!(matches!(
            s.handle(Request::CancelDeactivation),
            Response::Status(_)
        ));
        assert!(matches!(s.handle(Request::GetStatus), Response::Status(_)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn failure_messages() {
        let all = Failures {
            dns_bind: true,
            dns_config: true,
            pf: true,
            dns_guard: true,
            hosts: true,
            browsers: true,
            browser_conflict: true,
            clock_unsynced: true,
            vpn: true,
        };
        assert_eq!(all.messages().len(), 9);
        assert!(Failures::default().messages().is_empty());
        let one = Failures {
            browsers: true,
            ..Default::default()
        };
        assert_eq!(
            one.messages(),
            vec!["No se pudieron aplicar las políticas de los navegadores."]
        );
    }

    #[test]
    fn concurrent_saves_never_fail_and_keep_latest() {
        let (s, _fake, dir) = shared("save");
        let s = Arc::new(s);
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let s = s.clone();
                std::thread::spawn(move || {
                    for _ in 0..20 {
                        s.save_state();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        lock(&s.inner)
            .engine
            .set_protection(true, Mode::Total)
            .unwrap();
        s.save_state();
        let st: DaemonState = s.store.load("state.json");
        assert!(st.engine.protection.on);
        let saved = st.trusted_ts.unwrap();
        assert!(
            (s.now().ts - saved).abs() <= 1,
            "saved trusted time is current"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn browser_conflict_is_reported() {
        let (s, _fake, dir) = shared("browsers-conflict");
        let mut f = Fake::default();
        f.canned.insert(
            "test -e /Library/Managed Preferences/com.google.Chrome.plist".into(),
            String::new(),
        );
        f.canned.insert(
            "plutil -convert json -o - /Library/Managed Preferences/com.google.Chrome.plist".into(),
            r#"{"DnsOverHttpsMode":"secure"}"#.into(),
        );
        let s = Shared {
            sys: Box::new(f),
            ..s
        };
        s.handle(Request::SetProtection {
            on: true,
            mode: Mode::Suave,
        });
        s.sync_browsers(false);
        assert!(s.status().problems.iter().any(|m| m.contains("existente")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn restore_system_undoes_everything() {
        let f = Fake::default();
        f.dns
            .lock()
            .unwrap()
            .insert("Wi-Fi".into(), vec!["127.0.0.1".into()]);
        let mut st = DaemonState::default();
        st.dns
            .originals
            .insert("Wi-Fi".into(), vec!["8.8.8.8".into()]);
        st.dns.overridden = true;
        st.pf_token = Some("9".into());
        st.browser_keys = vec![("/L/M/com.google.Chrome".into(), "DnsOverHttpsMode".into())];
        let hosts = std::env::temp_dir().join(format!("dbd-restore-{}", std::process::id()));
        std::fs::write(
            &hosts,
            format!("a\n{}\n0.0.0.0 x.com\n{}\n", hosts::BEGIN, hosts::END),
        )
        .unwrap();
        restore_system(&f, &mut st, &hosts);
        assert_eq!(f.dns.lock().unwrap()["Wi-Fi"], vec!["8.8.8.8"]);
        assert!(st.pf_token.is_none() && !st.dns.overridden);
        let c = f.calls.lock().unwrap().clone();
        assert!(c.contains(&"pfctl -X 9".to_string()));
        assert!(
            c.contains(&"plutil -remove DnsOverHttpsMode /L/M/com.google.Chrome.plist".to_string())
        );
        assert!(st.browser_keys.is_empty());
        assert_eq!(
            f.files.lock().unwrap()[&hosts.display().to_string()],
            b"a\n"
        );
        let _ = std::fs::remove_file(hosts);
    }

    #[test]
    fn constants() {
        assert_eq!(TIME_RESYNC.as_secs(), 4 * 3600);
        assert_eq!(TIME_RETRY.as_secs(), 30);
        assert_eq!(DNS_CHECK.as_secs(), 5);
    }

    #[test]
    fn assert_dns_sets_dns_and_reports_failures() {
        let (s, fake, dir) = shared("assert");
        fake.dns
            .lock()
            .unwrap()
            .insert("Wi-Fi".into(), vec!["1.1.1.1".into()]);
        assert!(s.assert_dns());
        assert!(!s.assert_dns(), "second pass changes nothing");
        assert_eq!(fake.dns.lock().unwrap()["Wi-Fi"], vec!["127.0.0.1"]);
        assert_eq!(
            lock(&s.inner).dstate.dns.originals["Wi-Fi"],
            vec!["1.1.1.1"]
        );
        assert!(s.status().problems.is_empty());
        let _ = std::fs::remove_dir_all(dir);

        let (s, _fake, dir) = shared("assert-fail");
        let failing = Arc::new(Fake {
            fail_cmds: vec!["networksetup".into()],
            ..Default::default()
        });
        failing
            .dns
            .lock()
            .unwrap()
            .insert("Wi-Fi".into(), vec!["1.1.1.1".into()]);
        let s = Shared {
            sys: Box::new(failing),
            ..s
        };
        assert!(!s.assert_dns());
        assert!(s
            .status()
            .problems
            .iter()
            .any(|m| m.contains("DNS del sistema")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn check_dns_reasserts_flushes_and_syncs_allow_list() {
        let (s, _fake, dir) = shared("check");
        let scutil = "DNS configuration\n\nresolver #1\n  nameserver[0] : 8.8.8.8\n\nresolver #2\n  domain : corp\n  nameserver[0] : 10.8.0.1\n\nresolver #3\n  nameserver[0] : 10.9.0.1\n  if_index : 20 (utun4)\n";
        let fake2 = Arc::new(Fake {
            canned: [
                ("scutil --dns".to_string(), scutil.to_string()),
                (
                    "route -n get 10.9.0.1".to_string(),
                    "  interface: utun4\n".to_string(),
                ),
            ]
            .into(),
            ..Default::default()
        });
        fake2
            .dns
            .lock()
            .unwrap()
            .insert("Wi-Fi".into(), vec!["8.8.8.8".into()]);
        let s = Shared {
            sys: Box::new(fake2.clone()),
            ..s
        };
        *lock(&s.network_dns) = vec!["192.168.1.1".parse().unwrap()];
        s.check_dns(true);
        let c = fake2.calls.lock().unwrap().clone();
        assert!(c.iter().any(|c| c
            .ends_with("-t db_dns_allow -T replace 127.0.0.1 ::1 10.8.0.1 10.9.0.1 192.168.1.1")));
        assert!(s.status().problems.iter().any(|m| m.contains("VPN activa")));
        assert!(c
            .iter()
            .any(|c| c == "networksetup -setdnsservers Wi-Fi 127.0.0.1"));
        assert!(c.iter().any(|c| c == "dscacheutil -flushcache"));
        let n = c.len();
        // Allow-list unchanged and DNS already ours: nothing written, no flush.
        s.check_dns(true);
        let c = fake2.calls.lock().unwrap().clone();
        assert!(!c[n..]
            .iter()
            .any(|c| c.contains("db_dns_allow") || c.contains("flushcache")));
        let _ = std::fs::remove_dir_all(dir);

        // Without the guard the allow-list is never touched.
        let (s, _fake, dir) = shared("check-noguard");
        let fake3 = Arc::new(Fake {
            canned: [("scutil --dns".to_string(), scutil.to_string())].into(),
            ..Default::default()
        });
        let s = Shared {
            sys: Box::new(fake3.clone()),
            ..s
        };
        s.check_dns(false);
        assert!(!fake3
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("db_dns_allow")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn browser_policies_follow_protection() {
        let (s, fake, dir) = shared("browsers");
        let count = |p: &str| {
            fake.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.starts_with(p))
                .count()
        };
        s.sync_browsers(false);
        assert_eq!(count("plutil -insert"), 0, "off: no policies");
        s.handle(Request::SetProtection {
            on: true,
            mode: Mode::Suave,
        });
        s.sync_browsers(false);
        let writes = count("plutil -insert");
        assert!(writes > 0);
        assert_eq!(lock(&s.inner).dstate.browser_keys.len(), writes);
        s.sync_browsers(false);
        assert_eq!(count("plutil -insert"), writes, "not re-applied while on");
        s.sync_browsers(true);
        assert_eq!(
            count("plutil -insert"),
            2 * writes,
            "periodic re-check rewrites absent keys"
        );
        assert_eq!(
            lock(&s.inner).dstate.browser_keys.len(),
            writes,
            "no duplicates"
        );
        s.handle(Request::SetProtection {
            on: false,
            mode: Mode::Suave,
        });
        s.sync_browsers(false);
        assert_eq!(count("plutil -remove"), writes);
        s.sync_browsers(true);
        assert_eq!(
            count("plutil -insert"),
            2 * writes,
            "re-check does nothing while off"
        );
        assert!(lock(&s.inner).dstate.browser_keys.is_empty());
        assert!(s.status().problems.is_empty());
        let _ = std::fs::remove_dir_all(dir);

        let (s, _fake, dir) = shared("browsers-fail");
        let failing = Arc::new(Fake {
            fail_cmds: vec!["plutil".into()],
            ..Default::default()
        });
        let s = Shared {
            sys: Box::new(failing),
            ..s
        };
        s.handle(Request::SetProtection {
            on: true,
            mode: Mode::Suave,
        });
        s.sync_browsers(false);
        assert!(!s.status().problems.iter().any(|m| m.contains("existente")));
        assert!(s
            .status()
            .problems
            .iter()
            .any(|m| m.contains("navegadores")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn roll_day_prunes_only_on_change() {
        let (s, _fake, dir) = shared("roll");
        let ip: IpAddr = "10.0.0.4".parse().unwrap();
        s.record_ips("x.com", true, &[ip]);
        let blocked: BTreeSet<String> = ["x.com".to_string()].into();
        let mut seen = lock(&s.inner).engine.state.day;
        s.roll_day(&mut seen, &BTreeSet::new());
        assert_eq!(
            lock(&s.seen).blocked_ips(&blocked).len(),
            1,
            "same day: kept"
        );
        let mut stale = Some(chrono::NaiveDate::MIN);
        s.roll_day(&mut stale, &BTreeSet::new());
        assert_eq!(stale, lock(&s.inner).engine.state.day);
        assert!(
            lock(&s.seen).blocked_ips(&blocked).is_empty(),
            "new day: pruned"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn restore_from_disk_clears_saved_state() {
        let dir = std::env::temp_dir().join(format!("dbd-rfd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let st = DaemonState {
            pf_token: Some("5".into()),
            ..Default::default()
        };
        store.save("state.json", &st).unwrap();
        let f = Fake::default();
        assert_eq!(restore_from_disk(&f, &dir, &dir.join("hosts")), 0);
        assert!(f.calls.lock().unwrap().contains(&"pfctl -X 5".to_string()));
        assert!(store.load::<DaemonState>("state.json").pf_token.is_none());
        assert_eq!(
            restore_from_disk(&f, Path::new("/dev/null/x"), &dir.join("hosts")),
            1
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ipc_conn_caps_line_length() {
        let (s, _fake, dir) = shared("ipc");
        let s = Arc::new(s);
        let ask = |line: Vec<u8>| {
            let s = s.clone();
            async move {
                let (a, b) = UnixStream::pair().unwrap();
                let task = tokio::spawn(ipc_conn(s, a));
                let (r, mut w) = b.into_split();
                w.write_all(&line).await.unwrap();
                w.write_all(b"\n").await.unwrap();
                let mut out = String::new();
                BufReader::new(r).read_line(&mut out).await.unwrap();
                drop(w);
                let _ = task.await;
                out
            }
        };
        let ok = ask(br#"{"type":"GetStatus"}"#.to_vec()).await;
        assert!(ok.starts_with(r#"{"type":"Status""#));
        let max = ask(vec![b'x'; MAX_LINE - 1]).await;
        assert!(max.contains("Petición inválida"), "{}", &max[..60]);
        let long = ask(vec![b'x'; MAX_LINE + 1]).await;
        assert!(long.contains("demasiado larga"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn parse_request_errors() {
        assert!(parse_request(br#"{"type":"GetStatus"}"#).is_ok());
        assert!(matches!(
            parse_request(b"{nope"),
            Err(Response::Error { .. })
        ));
    }

    #[test]
    fn blocked_connections_become_attempts_in_status() {
        let (s, _fake, dir) = shared("notice");
        s.on_blocked_connection("www.instagram.com");
        assert_eq!(s.status().blocked_attempt, None, "protection off");
        s.handle(Request::SetProtection {
            on: true,
            mode: Mode::Suave,
        });
        s.on_blocked_connection("i.instagram.com");
        assert_eq!(s.status().blocked_attempt, None, "not a front door");
        s.on_blocked_connection("www.instagram.com");
        let a = s.status().blocked_attempt.unwrap();
        assert_eq!(
            (a.id, a.network_id.as_str(), a.host.as_str()),
            (1, "instagram", "www.instagram.com")
        );
        assert!((0..=1).contains(&(s.now().ts - a.at)), "trusted time");
        s.on_blocked_connection("instagram.com");
        assert_eq!(s.status().blocked_attempt.unwrap().id, 1, "cooldown");
        s.on_blocked_connection("x.com");
        let a = s.status().blocked_attempt.unwrap();
        assert_eq!((a.id, a.network_id.as_str()), (2, "x"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
