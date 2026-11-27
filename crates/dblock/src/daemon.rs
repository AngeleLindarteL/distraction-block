//! Daemon runtime: shared state, enforcement, IPC server, restore and shutdown.

use crate::clock::{local_clock, monotonic_secs, sntp_now, TrustedClock};
use crate::dns;
use crate::enforce::{browsers, dnsconfig, flush_dns_cache, hosts, pf, System};
use crate::ipc::{DaemonMode, Request, Response, Status, MAX_LINE};
use crate::ips::{SeenIps, CUT_SECS};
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

/// How often the trusted clock re-anchors to SNTP.
const SNTP_RESYNC: Duration = Duration::from_secs(4 * 3600);

pub struct Config {
    pub mode: DaemonMode,
    pub system: Box<dyn System>,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub dns_addrs: Vec<SocketAddr>,
    /// Fixed upstreams; empty = discover from the system.
    pub upstreams: Vec<SocketAddr>,
    pub hosts_path: PathBuf,
    pub minute_secs: i64,
    /// Anchor the clock to SNTP (off in dev/tests: no network needed).
    pub sntp: bool,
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
    hosts: bool,
    browsers: bool,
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
            (self.hosts, "No se pudo actualizar /etc/hosts."),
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
    /// IPs in the transient cut table and when they leave it.
    cut: Mutex<Vec<(IpAddr, i64)>>,
    upstreams: RwLock<Vec<SocketAddr>>,
    usage_dirty: AtomicBool,
    notify: Notify,
    failures: Mutex<Failures>,
    /// Serializes snapshot + write of the state files.
    save_lock: Mutex<()>,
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
    fn new(cfg: Config, store: Store, sntp: Option<i64>) -> Self {
        let settings: Settings = store.load("settings.json");
        let dstate: DaemonState = store.load("state.json");
        let wall = chrono::Utc::now().timestamp();
        let clock = TrustedClock::start(sntp, wall, dstate.trusted_ts, monotonic_secs());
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
            cut: Mutex::new(Vec::new()),
            upstreams: RwLock::new(vec![]),
            usage_dirty: AtomicBool::new(false),
            notify: Notify::new(),
            failures: Mutex::new(Failures::default()),
            save_lock: Mutex::new(()),
        }
    }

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
        let now = self.now().ts;
        lock(&self.seen).record(domain, dedicated, ips, now);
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
        }
    }

    fn set_failure(&self, f: impl FnOnce(&mut Failures)) {
        f(&mut lock(&self.failures));
    }

    /// Writes settings + state. One writer at a time, always the latest data.
    fn save_state(&self) {
        let _guard = lock(&self.save_lock);
        let (settings, state) = {
            let mut g = lock(&self.inner);
            let ts = g.now().ts;
            g.dstate.engine = g.engine.state.clone();
            g.dstate.trusted_ts = Some(ts);
            (g.engine.settings.clone(), g.dstate.clone())
        };
        self.store.save("settings.json", &settings);
        self.store.save("state.json", &state);
    }

    fn save_usage(&self) {
        let _guard = lock(&self.save_lock);
        let history = lock(&self.inner).engine.history.clone();
        self.store.save("usage.json", &history);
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

    /// Hosts, pf tables (permanent + transient cut), then DNS cache flush.
    fn apply(&self, old: &Snapshot, new: &Snapshot) {
        let hosts_ok = hosts::apply(&*self.sys, &self.hosts_path, &new.domains)
            .map_err(|e| crate::log!("no se pudo actualizar /etc/hosts: {e}"))
            .is_ok();
        self.set_failure(|f| f.hosts = !hosts_ok);
        let added: Vec<IpAddr> = new.ips.difference(&old.ips).copied().collect();
        let removed: Vec<IpAddr> = old.ips.difference(&new.ips).copied().collect();
        pf::update_table(&*self.sys, pf::TABLE, &added, &removed);
        let newly: BTreeSet<String> = new.domains.difference(&old.domains).cloned().collect();
        let now = self.now().ts;
        let cut = lock(&self.seen).cut_candidates(&newly, now);
        if !cut.is_empty() {
            pf::update_table(&*self.sys, pf::CUT_TABLE, &cut, &[]);
            lock(&self.cut).extend(cut.iter().map(|ip| (*ip, now + CUT_SECS)));
        }
        flush_dns_cache(&*self.sys);
        crate::log!(
            "bloqueo aplicado: {} dominios, {} IPs, {} cortes",
            new.domains.len(),
            new.ips.len(),
            cut.len()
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

    /// Removes expired entries from the transient cut table.
    fn expire_cuts(&self) {
        let now = self.now().ts;
        let expired: Vec<IpAddr> = {
            let mut c = lock(&self.cut);
            let (gone, keep): (Vec<_>, Vec<_>) = c.drain(..).partition(|(_, until)| *until <= now);
            *c = keep;
            gone.into_iter().map(|(ip, _)| ip).collect()
        };
        if !expired.is_empty() {
            pf::update_table(&*self.sys, pf::CUT_TABLE, &[], &expired);
        }
    }

    fn refresh_upstreams(&self) {
        let list = if self.fixed_upstreams.is_empty() {
            let backup = lock(&self.inner).dstate.dns.clone();
            dnsconfig::discover_upstreams(&*self.sys, &backup)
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

    /// Points system DNS at us and (re)applies browser policies.
    fn assert_system(&self) {
        let mut backup = lock(&self.inner).dstate.dns.clone();
        let ok = dnsconfig::assert_override(&*self.sys, &mut backup, |b| {
            lock(&self.inner).dstate.dns = b.clone();
            self.save_state();
        });
        lock(&self.inner).dstate.dns = backup;
        let browsers_ok = browsers::apply(&*self.sys);
        self.set_failure(|f| {
            f.dns_config = !ok;
            f.browsers = !browsers_ok;
        });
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
    browsers::remove(sys);
    flush_dns_cache(sys);
}

/// `dblockd --restore`: restore from the persisted state, then exit.
pub fn restore_from_disk(sys: &dyn System, state_dir: &Path, hosts_path: &Path) -> i32 {
    let Ok(store) = Store::new(state_dir.to_path_buf()) else {
        return 1;
    };
    let mut state: DaemonState = store.load("state.json");
    restore_system(sys, &mut state, hosts_path);
    store.save("state.json", &state);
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

/// Runs the daemon until SIGTERM/SIGINT. Returns the process exit code.
pub async fn run(cfg: Config) -> i32 {
    let store = match Store::new(cfg.state_dir.clone()) {
        Ok(s) => s,
        Err(e) => {
            crate::log!("no se pudo crear {}: {e}", cfg.state_dir.display());
            return 1;
        }
    };
    let use_sntp = cfg.sntp;
    let sntp = if use_sntp {
        tokio::task::spawn_blocking(sntp_now).await.ok().flatten()
    } else {
        None
    };
    let socket = cfg.socket.clone();
    let dns_addrs = cfg.dns_addrs.clone();
    let shared = Arc::new(Shared::new(cfg, store, sntp));
    crate::log!(
        "dblockd iniciado ({:?}); hora {}",
        shared.mode,
        if sntp.is_some() {
            "SNTP"
        } else {
            "local acotada"
        }
    );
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
            s.assert_system();
            s.refresh_upstreams();
        })
        .await;
    } else {
        crate::log!("no se pudo abrir el puerto DNS: la configuración DNS no se modifica");
    }

    // 2. pf (releasing a token left by a crash first).
    blocking(&shared, |s| {
        let old = lock(&s.inner).dstate.pf_token.take();
        pf::unload(&*s.sys, old.as_deref());
        let token = pf::load(&*s.sys, &s.store.dir);
        s.set_failure(|f| f.pf = token.is_none());
        lock(&s.inner).dstate.pf_token = token;
        s.save_state();
    })
    .await;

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
    let mut last_usage_save = Instant::now();
    let mut last_reassert = Instant::now();
    let mut last_sntp = Instant::now();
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
        blocking(&shared, |s| s.expire_cuts()).await;
        if last_usage_save.elapsed() >= Duration::from_secs(60)
            && shared.usage_dirty.load(Ordering::Relaxed)
        {
            last_usage_save = Instant::now();
            blocking(&shared, |s| {
                s.save_usage();
                s.save_state();
            })
            .await;
        }
        if last_reassert.elapsed() >= Duration::from_secs(30) {
            last_reassert = Instant::now();
            blocking(&shared, move |s| {
                if dns_ok {
                    s.assert_system();
                }
                s.refresh_upstreams();
            })
            .await;
        }
        if use_sntp && last_sntp.elapsed() >= SNTP_RESYNC {
            last_sntp = Instant::now();
            blocking(&shared, |s| {
                if let Some(t) = sntp_now() {
                    lock(&s.inner).clock.resync(t, monotonic_secs());
                }
            })
            .await;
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
            upstreams: vec!["127.0.0.2:53".parse().unwrap()],
            hosts_path: hosts,
            minute_secs: 60,
            sntp: false,
        };
        (Shared::new(cfg, store, Some(1_800_000_000)), fake, dir)
    }

    #[test]
    fn snapshot_and_apply_drive_hosts_pf_and_cut() {
        let (s, fake, dir) = shared("apply");
        let calls = |_: &Shared| fake.calls.lock().unwrap().clone();
        let files = |_: &Shared| {
            fake.files
                .lock()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>()
        };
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
        assert!(snap.domains.contains("x.com"));
        assert_eq!(snap.ips, ["10.0.0.4".parse().unwrap()].into());
        s.apply(&Snapshot::default(), &snap);
        let c = calls(&s);
        assert!(c
            .iter()
            .any(|c| c.ends_with("-t db_blocked -T add 10.0.0.4")));
        assert!(c.iter().any(|c| c.ends_with("-t db_cut -T add 10.0.0.1")));
        assert!(c.iter().any(|c| c == "dscacheutil -flushcache"));
        assert!(files(&s).iter().any(|f| f.ends_with("/hosts")));
        assert_eq!(lock(&s.cut).len(), 1);
        let until = lock(&s.cut)[0].1;
        assert!((until - s.now().ts - CUT_SECS).abs() <= 1);
        s.expire_cuts();
        assert_eq!(lock(&s.cut).len(), 1, "cut lasts CUT_SECS");
        lock(&s.cut)[0].1 = 0;
        s.expire_cuts();
        assert!(lock(&s.cut).is_empty());
        assert!(calls(&s)
            .iter()
            .any(|c| c.ends_with("-t db_cut -T delete 10.0.0.1")));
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
            hosts: true,
            browsers: true,
        };
        assert_eq!(all.messages().len(), 5);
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
        assert_eq!(
            st.trusted_ts,
            Some(s.now().ts).filter(|t| *t >= 1_800_000_000)
        );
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
        assert!(c.iter().any(|c| c.starts_with("defaults delete")));
        assert_eq!(
            f.files.lock().unwrap()[&hosts.display().to_string()],
            b"a\n"
        );
        let _ = std::fs::remove_file(hosts);
    }

    #[test]
    fn constants() {
        assert_eq!(SNTP_RESYNC.as_secs(), 4 * 3600);
    }

    #[test]
    fn assert_system_sets_dns_policies_and_reports_failures() {
        let (s, fake, dir) = shared("assert");
        fake.dns
            .lock()
            .unwrap()
            .insert("Wi-Fi".into(), vec!["1.1.1.1".into()]);
        s.assert_system();
        assert_eq!(fake.dns.lock().unwrap()["Wi-Fi"], vec!["127.0.0.1"]);
        assert_eq!(
            lock(&s.inner).dstate.dns.originals["Wi-Fi"],
            vec!["1.1.1.1"]
        );
        assert!(fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("DnsOverHttpsMode")));
        assert!(s.status().problems.is_empty());
        let _ = std::fs::remove_dir_all(dir);

        let (s, fake, dir) = shared("assert-fail");
        let failing = Arc::new(Fake {
            fail_cmds: vec!["networksetup".into(), "defaults".into()],
            ..Default::default()
        });
        failing
            .dns
            .lock()
            .unwrap()
            .insert("Wi-Fi".into(), vec!["1.1.1.1".into()]);
        drop(fake);
        let s = Shared {
            sys: Box::new(failing),
            ..s
        };
        s.assert_system();
        let p = s.status().problems;
        assert!(p.iter().any(|m| m.contains("DNS del sistema")));
        assert!(p.iter().any(|m| m.contains("navegadores")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn roll_day_prunes_only_on_change() {
        let (s, _fake, dir) = shared("roll");
        s.record_ips("reddit.com", false, &["10.0.0.1".parse().unwrap()]);
        let mut seen = lock(&s.inner).engine.state.day;
        s.roll_day(&mut seen, &BTreeSet::new());
        assert_eq!(
            lock(&s.seen)
                .cut_candidates(&["reddit.com".to_string()].into(), s.now().ts)
                .len(),
            1
        );
        let mut stale = Some(chrono::NaiveDate::MIN);
        s.roll_day(&mut stale, &BTreeSet::new());
        assert_eq!(stale, lock(&s.inner).engine.state.day);
        assert!(lock(&s.seen)
            .cut_candidates(&["reddit.com".to_string()].into(), s.now().ts)
            .is_empty());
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
        store.save("state.json", &st);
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
}
