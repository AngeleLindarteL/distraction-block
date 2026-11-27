//! dblockd: Distraction Block system daemon (thin entry point).

use dblock::daemon::{run, Config};
use dblock::enforce::{DryRun, MacSystem};
use dblock::ipc::{DaemonMode, DEV_SOCKET, ROOT_SOCKET};
use std::net::SocketAddr;
use std::path::PathBuf;

const USAGE: &str = "Uso: dblockd [--dev] [opciones de prueba]
  --dev                 modo de prueba sin root: no toca el sistema
  --dns ADDR            dirección DNS (dev: 127.0.0.1:5354)
  --socket PATH         socket IPC (dev: /tmp/dblockd-dev.sock)
  --state-dir DIR       estado (dev: ./.dev-state)
  --upstream ADDR       servidor DNS de origen fijo (repetible)
  --minute-secs N       duración de un \"minuto\" (solo dev, para pruebas)";

fn parse(args: &[String]) -> Result<Config, String> {
    let dev = args.iter().any(|a| a == "--dev");
    let mut cfg = if dev {
        Config {
            mode: DaemonMode::Dev,
            system: Box::new(DryRun),
            state_dir: PathBuf::from("./.dev-state"),
            socket: PathBuf::from(DEV_SOCKET),
            dns_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 5354))],
            upstreams: vec![],
            hosts_path: PathBuf::from("/etc/hosts"),
            minute_secs: 60,
        }
    } else {
        Config {
            mode: DaemonMode::Root,
            system: Box::new(MacSystem),
            state_dir: PathBuf::from("/Library/Application Support/DistractionBlock"),
            socket: PathBuf::from(ROOT_SOCKET),
            dns_addrs: vec![
                SocketAddr::from(([127, 0, 0, 1], 53)),
                "[::1]:53".parse().map_err(|e| format!("{e}"))?,
            ],
            upstreams: vec![],
            hosts_path: PathBuf::from("/etc/hosts"),
            minute_secs: 60,
        }
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("falta el valor de {a}"));
        let addr = |s: String| s.parse::<SocketAddr>().map_err(|e| format!("{s}: {e}"));
        match a.as_str() {
            "--dev" => {}
            "--dns" => cfg.dns_addrs = vec![addr(val()?)?],
            "--socket" => cfg.socket = PathBuf::from(val()?),
            "--state-dir" => cfg.state_dir = PathBuf::from(val()?),
            "--upstream" => cfg.upstreams.push(addr(val()?)?),
            "--minute-secs" if dev => {
                cfg.minute_secs = val()?.parse().map_err(|_| "--minute-secs inválido")?
            }
            other => return Err(format!("opción desconocida: {other}")),
        }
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
