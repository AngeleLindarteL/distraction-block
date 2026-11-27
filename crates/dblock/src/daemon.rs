//! Daemon runtime: shared state, enforcement loop, IPC server and shutdown.

use crate::dns;
use crate::enforce::{dnsconfig, flush_dns_cache, hosts, pf, System};
use crate::ipc::{DaemonMode, Request, Response, Status};
use crate::rules::{Clock, Engine, Verdict};
use crate::settings::Settings;
use crate::storage::{DaemonState, Store};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Notify;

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
}

pub fn now_clock() -> Clock {
    let now = chrono::Local::now();
    Clock {
        ts: now.timestamp(),
        date: now.date_naive(),
    }
}

struct Inner {
    engine: Engine,
    dstate: DaemonState,
}

#[derive(Debug, Default, Clone, Copy)]
struct Layers {
    dns: bool,
    pf: bool,
    hosts: bool,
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
    pub(crate) ips: Mutex<HashMap<IpAddr, String>>,
    upstreams: RwLock<Vec<SocketAddr>>,
    usage_dirty: AtomicBool,
    notify: Notify,
    layers: Mutex<Layers>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Shared {
    fn new(cfg: Config, store: Store) -> Self {
        let settings: Settings = store.load("settings.json");
        let dstate: DaemonState = store.load("state.json");
        let engine = Engine::new(settings, dstate.engine.clone(), store.load("usage.json"))
            .with_minute_secs(cfg.minute_secs);
        Self {
            sys: cfg.system,
            mode: cfg.mode,
            store,
            hosts_path: cfg.hosts_path,
            fixed_upstreams: cfg.upstreams,
            inner: Mutex::new(Inner { engine, dstate }),
            ips: Mutex::new(HashMap::new()),
            upstreams: RwLock::new(vec![]),
            usage_dirty: AtomicBool::new(false),
            notify: Notify::new(),
            layers: Mutex::new(Layers::default()),
        }
    }

    pub(crate) fn on_query(&self, name: &str) -> Verdict {
        let (v, dirty) = lock(&self.inner).engine.on_query(name, &now_clock());
        if dirty {
            self.usage_dirty.store(true, Ordering::Relaxed);
        }
        v
    }

    pub(crate) fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn status(&self) -> Status {
        let l = *lock(&self.layers);
        lock(&self.inner)
            .engine
            .status(&now_clock(), self.mode, l.dns, l.pf, l.hosts)
    }

    fn save_state(&self) {
        let (settings, state) = {
            let mut g = lock(&self.inner);
            g.dstate.engine = g.engine.state.clone();
            (g.engine.settings.clone(), g.dstate.clone())
        };
        self.store.save("settings.json", &settings);
        self.store.save("state.json", &state);
    }

    fn save_usage(&self) {
        let history = lock(&self.inner).engine.history.clone();
        self.store.save("usage.json", &history);
        self.usage_dirty.store(false, Ordering::Relaxed);
    }

    fn snapshot(&self) -> Snapshot {
        let domains = lock(&self.inner).engine.blocked_domains(&now_clock());
        let ips = lock(&self.ips)
            .iter()
            .filter(|(_, d)| domains.contains(*d))
            .map(|(ip, _)| *ip)
            .collect();
        Snapshot { domains, ips }
    }

    /// Hosts, pf table, then DNS cache flush. Blocking.
    fn apply(&self, old: &Snapshot, new: &Snapshot) {
        let hosts_ok = hosts::apply(&*self.sys, &self.hosts_path, &new.domains)
            .map_err(|e| crate::log!("no se pudo actualizar /etc/hosts: {e}"))
            .is_ok();
        lock(&self.layers).hosts = hosts_ok && self.sys.is_live();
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

    fn refresh_upstreams(&self) {
        let list = if self.fixed_upstreams.is_empty() {
            let backup = lock(&self.inner).dstate.dns.clone();
            let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
            dnsconfig::discover_upstreams(&*self.sys, &backup, &resolv)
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

    fn assert_dns_override(&self) {
        let mut backup = lock(&self.inner).dstate.dns.clone();
        dnsconfig::assert_override(&*self.sys, &mut backup, |b| {
            lock(&self.inner).dstate.dns = b.clone();
            self.save_state();
        });
        lock(&self.inner).dstate.dns = backup;
        lock(&self.layers).dns = true;
    }

    fn handle(&self, req: Request) -> Response {
        let clock = now_clock();
        let result = match req {
            Request::GetStatus => return Response::Status(Box::new(self.status())),
            Request::GetHistory { days } => {
                return Response::History(lock(&self.inner).engine.history(days, &clock))
            }
            Request::RequestUnlock { network_id } => {
                let r = lock(&self.inner).engine.request_unlock(&network_id, &clock);
                if r.is_ok() {
                    crate::log!("espera de desbloqueo iniciada para {network_id}");
                }
                r
            }
            Request::CancelUnlock => {
                lock(&self.inner).engine.cancel_unlock();
                Ok(())
            }
            Request::UpdateSettings { settings } => {
                lock(&self.inner).engine.update_settings(settings)
            }
            Request::SetProtection { on, mode } => {
                lock(&self.inner).engine.set_protection(on, mode)
            }
            Request::RequestDeactivation => lock(&self.inner).engine.request_deactivation(&clock),
            Request::CancelDeactivation => {
                lock(&self.inner).engine.cancel_deactivation();
                Ok(())
            }
        };
        if let Err(message) = result {
            return Response::Error { message };
        }
        self.save_state();
        self.notify.notify_one();
        Response::Status(Box::new(self.status()))
    }
}

fn bind_ipc(path: &std::path::Path) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(l)
}

async fn ipc_conn(shared: Arc<Shared>, stream: UnixStream) -> std::io::Result<()> {
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Request>(&line) {
            Ok(req) => shared.handle(req),
            Err(e) => Response::Error {
                message: format!("Petición inválida: {e}"),
            },
        };
        let mut out = serde_json::to_string(&resp).unwrap_or_default();
        out.push('\n');
        w.write_all(out.as_bytes()).await?;
    }
    Ok(())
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
    let socket = cfg.socket.clone();
    let dns_addrs = cfg.dns_addrs.clone();
    let shared = Arc::new(Shared::new(cfg, store));
    crate::log!("dblockd iniciado ({:?})", shared.mode);

    let old_token = lock(&shared.inner).dstate.pf_token.take();
    if lock(&shared.inner).dstate.dns.overridden {
        crate::log!("cierre inesperado detectado: se conservan los DNS originales guardados");
    }
    shared.refresh_upstreams();

    // 1. Bind DNS first; only then touch system DNS settings.
    let listeners = dns::bind(&dns_addrs).await;
    let dns_ok = !listeners.udp.is_empty();
    if dns_ok {
        dns::serve(shared.clone(), listeners);
        blocking(&shared, |s| s.assert_dns_override()).await;
    } else {
        crate::log!("no se pudo abrir el puerto DNS: la configuración DNS no se modifica");
    }

    // 2. pf.
    blocking(&shared, move |s| {
        pf::unload(&*s.sys, old_token.as_deref());
        let token = pf::load(&*s.sys, &s.store.dir);
        lock(&s.layers).pf = token.is_some() && s.sys.is_live();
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
    let mut last_usage_save = Instant::now();
    let mut last_reassert = Instant::now();
    loop {
        tokio::select! {
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = tokio::time::sleep(Duration::from_millis(250)) => {},
            _ = shared.notify.notified() => {},
        }
        if lock(&shared.inner).engine.tick(&now_clock()) {
            shared.save_state();
        }
        let snap = shared.snapshot();
        if applied.as_ref() != Some(&snap) {
            let old = applied.take().unwrap_or_default();
            let new = snap.clone();
            blocking(&shared, move |s| s.apply(&old, &new)).await;
            applied = Some(snap);
        }
        if last_usage_save.elapsed() >= Duration::from_secs(60)
            && shared.usage_dirty.load(Ordering::Relaxed)
        {
            last_usage_save = Instant::now();
            shared.save_usage();
            shared.save_state();
        }
        if last_reassert.elapsed() >= Duration::from_secs(30) {
            last_reassert = Instant::now();
            blocking(&shared, move |s| {
                s.refresh_upstreams();
                if dns_ok {
                    s.assert_dns_override();
                }
            })
            .await;
        }
    }

    crate::log!("deteniendo: restaurando la configuración del sistema");
    blocking(&shared, |s| {
        let mut backup = std::mem::take(&mut lock(&s.inner).dstate.dns);
        dnsconfig::restore(&*s.sys, &mut backup);
        let token = lock(&s.inner).dstate.pf_token.take();
        pf::unload(&*s.sys, token.as_deref());
        if let Err(e) = hosts::apply(&*s.sys, &s.hosts_path, &BTreeSet::new()) {
            crate::log!("no se pudo limpiar /etc/hosts: {e}");
        }
        flush_dns_cache(&*s.sys);
        s.save_usage();
        s.save_state();
    })
    .await;
    let _ = std::fs::remove_file(&socket);
    crate::log!("dblockd detenido");
    0
}
