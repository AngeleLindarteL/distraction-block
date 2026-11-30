//! dblockd: Distraction Block system daemon (thin entry point).

use dblock::daemon::{restore_from_disk, run, Config};
use dblock::enforce::{DryRun, MacSystem};
use dblock::ipc::{DaemonMode, DEV_SOCKET, ROOT_SOCKET};
use std::net::SocketAddr;
use std::path::PathBuf;

const USAGE: &str = "Uso: dblockd [--dev] [--restore] [opciones de prueba]
  --dev                 modo de prueba sin root: no toca el sistema
  --restore             deshace los cambios guardados en el estado y sale (desinstalación)
  --dns ADDR            dirección DNS (dev: 127.0.0.1:5354)
  --notice ADDR         escucha local para avisos de bloqueo (repetible;
                        por defecto 127.0.0.1:443 y [::1]:443; dev: ninguna)
  --socket PATH         socket IPC (dev: /tmp/dblockd-dev.sock)
  --state-dir DIR       estado (dev: ./.dev-state)
  --upstream ADDR       servidor DNS de origen fijo (repetible)
  --minute-secs N       duración de un \"minuto\" (solo dev, para pruebas)";

fn parse(args: &[String]) -> Result<Config, String> {
    let dev = args.iter().any(|a| a == "--dev");
    let mut cfg = Config {
        mode: DaemonMode::Root,
        system: Box::new(MacSystem),
        state_dir: PathBuf::from("/Library/Application Support/DistractionBlock"),
        socket: PathBuf::from(ROOT_SOCKET),
        dns_addrs: vec![
            SocketAddr::from(([127, 0, 0, 1], 53)),
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 53)),
        ],
        // Only HTTPS: the blocked networks are HTTPS-only (HSTS), and leaving
        // port 80 alone avoids clashing with local web servers.
        notice_addrs: vec![
            SocketAddr::from(([127, 0, 0, 1], 443)),
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443)),
        ],
        upstreams: vec![],
        hosts_path: PathBuf::from("/etc/hosts"),
        minute_secs: 60,
        time_sync: true,
    };
    if dev {
        cfg.mode = DaemonMode::Dev;
        cfg.system = Box::new(DryRun);
        cfg.state_dir = PathBuf::from("./.dev-state");
        cfg.socket = PathBuf::from(DEV_SOCKET);
        cfg.dns_addrs = vec![SocketAddr::from(([127, 0, 0, 1], 5354))];
        cfg.notice_addrs = vec![];
        cfg.time_sync = false;
    }
    let mut notice = vec![];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("falta el valor de {a}"));
        let addr = |s: String| s.parse::<SocketAddr>().map_err(|e| format!("{s}: {e}"));
        match a.as_str() {
            "--dev" | "--restore" => {}
            "--dns" => cfg.dns_addrs = vec![addr(val()?)?],
            "--socket" => cfg.socket = PathBuf::from(val()?),
            "--state-dir" => cfg.state_dir = PathBuf::from(val()?),
            "--upstream" => cfg.upstreams.push(addr(val()?)?),
            "--notice" => notice.push(addr(val()?)?),
            "--minute-secs" if dev => {
                cfg.minute_secs = val()?.parse().map_err(|_| "--minute-secs inválido")?
            }
            other => return Err(format!("opción desconocida: {other}")),
        }
    }
    if !notice.is_empty() {
        cfg.notice_addrs = notice;
    }
    Ok(cfg)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return;
    }
    let cfg = match parse(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            std::process::exit(2);
        }
    };
    // SAFETY: geteuid has no preconditions.
    if cfg.mode == DaemonMode::Root && unsafe { libc::geteuid() } != 0 {
        eprintln!("dblockd debe ejecutarse como root (o usa --dev para pruebas).");
        std::process::exit(1);
    }
    if args.iter().any(|a| a == "--restore") {
        std::process::exit(restore_from_disk(
            &*cfg.system,
            &cfg.state_dir,
            &cfg.hosts_path,
        ));
    }
    let code = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(run(cfg)),
        Err(e) => {
            eprintln!("no se pudo iniciar el runtime: {e}");
            1
        }
    };
    std::process::exit(code);
}
