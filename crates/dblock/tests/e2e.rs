//! End-to-end: spawns the real `dblockd --dev` binary against a fake local
//! upstream DNS server, then drives it over real UDP/TCP DNS and Unix-socket IPC.

use dblock::ipc::{request, BlockedAttempt, EngineView, Mode, NetState, Request, Response};
use dblock::notice::{client_hello, sni_ext};
use dblock::settings::Settings;
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

const UPSTREAM_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

/// Fake upstream: answers every A query with 203.0.113.7 (TTL 300). Names
/// starting with "big." come back truncated over UDP (forcing a TCP retry).
fn answer(raw: &[u8], tcp: bool) -> Option<Vec<u8>> {
    let q = Message::from_vec(raw).ok()?;
    let mut r = Message::new();
    r.set_id(q.id());
    r.set_message_type(MessageType::Response);
    r.set_recursion_available(true);
    for query in q.queries() {
        r.add_query(query.clone());
        if !tcp && query.name().to_ascii().starts_with("big.") {
            r.set_truncated(true);
            continue;
        }
        if query.query_type() == RecordType::A {
            r.add_answer(Record::from_rdata(
                query.name().clone(),
                300,
                RData::A(A::from(UPSTREAM_IP)),
            ));
        }
    }
    r.to_vec().ok()
}

fn start_upstream() -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp.recv_from(&mut buf) {
            if let Some(r) = answer(&buf[..n], false) {
                let _ = udp.send_to(&r, peer);
            }
        }
    });
    let tcp = TcpListener::bind(addr).unwrap();
    std::thread::spawn(move || {
        for mut s in tcp.incoming().flatten() {
            let mut len = [0u8; 2];
            if s.read_exact(&mut len).is_err() {
                continue;
            }
            let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
            if s.read_exact(&mut q).is_ok() {
                if let Some(r) = answer(&q, true) {
                    let _ = s.write_all(&(r.len() as u16).to_be_bytes());
                    let _ = s.write_all(&r);
                }
            }
        }
    });
    addr
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Daemon {
    child: Child,
    dir: PathBuf,
    socket: PathBuf,
    dns: SocketAddr,
    /// Notice listener port (on 127.0.0.1 and [::1]).
    notice: u16,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            let log = std::fs::read_to_string(self.dir.join("daemon.log")).unwrap_or_default();
            eprintln!("--- stderr de dblockd ---\n{log}");
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts `dblockd --dev`; retries with a new port if another process grabbed
/// the one we picked (free_port is inherently racy).
fn spawn_daemon(tag: &str, settings: &Settings) -> Daemon {
    let dir = std::env::temp_dir().join(format!("dblock-e2e-{tag}-{}", std::process::id()));
    let socket = dir.join("d.sock");
    let upstream = start_upstream();
    for _ in 0..5 {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec(settings).unwrap(),
        )
        .unwrap();
        let log = std::fs::File::create(dir.join("daemon.log")).unwrap();
        let dns: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
        let notice = free_port();
        let child = Command::new(env!("CARGO_BIN_EXE_dblockd"))
            .args(["--dev", "--minute-secs", "1"])
            .arg("--dns")
            .arg(dns.to_string())
            .arg("--socket")
            .arg(&socket)
            .arg("--state-dir")
            .arg(&dir)
            .arg("--upstream")
            .arg(upstream.to_string())
            .args(["--notice", &format!("127.0.0.1:{notice}")])
            .args(["--notice", &format!("[::1]:{notice}")])
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("spawn dblockd");
        let mut d = Daemon {
            child,
            dir: dir.clone(),
            socket: socket.clone(),
            dns,
            notice,
        };
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if request(&d.socket, &Request::GetStatus).is_ok() {
                let bound = !std::fs::read_to_string(d.dir.join("daemon.log"))
                    .unwrap_or_default()
                    .contains("no se pudo abrir");
                if bound {
                    return d;
                }
                break;
            }
            if d.child.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = d.child.kill();
        let _ = d.child.wait();
        std::mem::forget(d); // keep the dir for the next attempt
    }
    panic!("dblockd no arrancó");
}

fn wait_for(timeout: Duration, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < timeout, "timeout esperando condición");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn query_msg(name: &str, t: RecordType) -> Vec<u8> {
    let mut m = Message::new();
    m.set_id(rand_id());
    m.set_recursion_desired(true);
    m.add_query(Query::query(Name::from_str(name).unwrap(), t));
    m.to_vec().unwrap()
}

fn rand_id() -> u16 {
    let mut b = [0u8; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("urandom");
    u16::from_ne_bytes(b)
}

fn dns_udp(addr: SocketAddr, name: &str, t: RecordType) -> Message {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.send_to(&query_msg(name, t), addr).unwrap();
    let mut buf = [0u8; 4096];
    let n = s.recv(&mut buf).unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

fn dns_tcp(addr: SocketAddr, name: &str, t: RecordType) -> Message {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let q = query_msg(name, t);
    s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
    s.write_all(&q).unwrap();
    let mut len = [0u8; 2];
    s.read_exact(&mut len).unwrap();
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).unwrap();
    Message::from_vec(&buf).unwrap()
}

fn a_records(m: &Message) -> Vec<(Ipv4Addr, u32)> {
    m.answers()
        .iter()
        .filter_map(|r| match r.data() {
            Some(RData::A(a)) => Some((a.0, r.ttl())),
            _ => None,
        })
        .collect()
}

fn status(sock: &Path) -> EngineView {
    match request(sock, &Request::GetStatus).unwrap() {
        Response::Status(s) => s.view,
        other => panic!("respuesta inesperada {other:?}"),
    }
}

fn net_state(sock: &Path, id: &str) -> NetState {
    status(sock)
        .networks
        .into_iter()
        .find(|n| n.id == id)
        .unwrap()
        .state
}

#[test]
fn full_flow_over_real_dns_and_ipc() {
    let mut settings = Settings {
        ladder: vec![3],
        ..Default::default()
    };
    settings.networks.get_mut("reddit").unwrap().daily_limit_min = 2;
    let d = spawn_daemon("flow", &settings);

    // Truncated upstream answers are retried over TCP for TCP clients; UDP
    // clients get the truncated answer.
    assert_eq!(
        a_records(&dns_tcp(d.dns, "big.example.com.", RecordType::A)),
        vec![(UPSTREAM_IP, 300)]
    );
    assert!(dns_udp(d.dns, "big.example.com.", RecordType::A).truncated());
    match request(&d.socket, &Request::GetStatus).unwrap() {
        Response::Status(st) => assert!(st.problems.is_empty(), "{:?}", st.problems),
        other => panic!("{other:?}"),
    }

    // Fresh install: protection off → nothing blocked, usage still tracked.
    assert!(!status(&d.socket).protection.on);
    assert_eq!(
        a_records(&dns_udp(d.dns, "instagram.com.", RecordType::A)),
        vec![(UPSTREAM_IP, 30)]
    );
    let on = |mode| Request::SetProtection { on: true, mode };
    assert!(matches!(
        request(&d.socket, &on(Mode::Total)).unwrap(),
        Response::Status(_)
    ));
    // Enforcement ran: in dev mode the dry run logs each application.
    wait_for(Duration::from_secs(5), || {
        std::fs::read_to_string(d.dir.join("daemon.log"))
            .unwrap_or_default()
            .lines()
            .any(|l| l.contains("bloqueo aplicado:") && !l.contains("aplicado: 0 "))
    });

    // Non-social traffic is forwarded unchanged (UDP and TCP).
    assert_eq!(
        a_records(&dns_udp(d.dns, "example.com.", RecordType::A)),
        vec![(UPSTREAM_IP, 300)]
    );
    assert_eq!(
        a_records(&dns_tcp(d.dns, "example.com.", RecordType::A)),
        vec![(UPSTREAM_IP, 300)]
    );

    // Blocked network (limit 0): sinkholed.
    let r = dns_udp(d.dns, "instagram.com.", RecordType::A);
    assert_eq!(a_records(&r), vec![(Ipv4Addr::UNSPECIFIED, 10)]);
    assert_eq!(
        a_records(&dns_tcp(d.dns, "sub.cdninstagram.com.", RecordType::A)),
        vec![(Ipv4Addr::UNSPECIFIED, 10)]
    );
    let r = dns_udp(d.dns, "instagram.com.", RecordType::AAAA);
    assert_eq!(r.answers().len(), 1);
    let r = dns_udp(d.dns, "instagram.com.", RecordType::HTTPS);
    assert!(r.answers().is_empty());
    assert_eq!(r.response_code(), ResponseCode::NoError);
    assert_eq!(
        dns_udp(d.dns, "use-application-dns.net.", RecordType::A).response_code(),
        ResponseCode::NXDomain
    );
    assert_eq!(
        a_records(&dns_udp(d.dns, "dns.google.", RecordType::A)),
        vec![(Ipv4Addr::UNSPECIFIED, 10)]
    );
    let st = status(&d.socket);
    let ig = st.networks.iter().find(|n| n.id == "instagram").unwrap();
    assert!(ig.blocked_attempts_today >= 1);

    // Usage: reddit allowed with TTL cap, counted per "minute" (1 s), then blocked.
    let r = dns_udp(d.dns, "www.reddit.com.", RecordType::A);
    assert_eq!(a_records(&r), vec![(UPSTREAM_IP, 30)]);
    wait_for(Duration::from_secs(10), || {
        dns_udp(d.dns, "reddit.com.", RecordType::A);
        net_state(&d.socket, "reddit") == NetState::Blocked
    });
    let reddit = status(&d.socket)
        .networks
        .into_iter()
        .find(|n| n.id == "reddit")
        .unwrap();
    assert_eq!(reddit.usage_today_min, 2);
    assert_eq!(
        a_records(&dns_udp(d.dns, "reddit.com.", RecordType::A)),
        vec![(Ipv4Addr::UNSPECIFIED, 10)]
    );

    // Unlock: waiting → unlocked → resolves upstream → blocked again.
    let r = request(
        &d.socket,
        &Request::RequestUnlock {
            network_id: "instagram".into(),
        },
    )
    .unwrap();
    assert!(matches!(r, Response::Status(_)));
    assert!(matches!(
        net_state(&d.socket, "instagram"),
        NetState::Waiting { grant_min: 3, .. }
    ));
    assert!(matches!(
        request(
            &d.socket,
            &Request::RequestUnlock {
                network_id: "tiktok".into()
            }
        )
        .unwrap(),
        Response::Error { .. }
    ));
    wait_for(Duration::from_secs(10), || {
        matches!(net_state(&d.socket, "instagram"), NetState::Unlocked { .. })
    });
    assert_eq!(
        a_records(&dns_udp(d.dns, "instagram.com.", RecordType::A)),
        vec![(UPSTREAM_IP, 30)]
    );
    assert_eq!(status(&d.socket).unlocks_today, 1);
    assert_eq!(status(&d.socket).next_ladder_step_min, 6);
    wait_for(Duration::from_secs(10), || {
        net_state(&d.socket, "instagram") == NetState::Blocked
    });
    assert_eq!(
        a_records(&dns_udp(d.dns, "instagram.com.", RecordType::A)),
        vec![(Ipv4Addr::UNSPECIFIED, 10)]
    );

    // Cancel does not consume a step.
    request(
        &d.socket,
        &Request::RequestUnlock {
            network_id: "x".into(),
        },
    )
    .unwrap();
    request(&d.socket, &Request::CancelUnlock).unwrap();
    assert_eq!(net_state(&d.socket, "x"), NetState::Blocked);
    assert_eq!(status(&d.socket).next_ladder_step_min, 6);

    // Settings are read-only while protection is on; Total can't be switched off directly.
    let mut sset = status(&d.socket).settings;
    sset.networks.get_mut("tiktok").unwrap().daily_limit_min = 30;
    assert_eq!(
        request(&d.socket, &Request::UpdateSettings { settings: sset }).unwrap(),
        Response::Error {
            message: "Solicita la desactivación (24 h) para editar".into()
        }
    );
    let off = Request::SetProtection {
        on: false,
        mode: Mode::Total,
    };
    assert!(matches!(
        request(&d.socket, &off).unwrap(),
        Response::Error { .. }
    ));
    let Response::Status(st) = request(&d.socket, &Request::RequestDeactivation).unwrap() else {
        panic!("esperaba estado");
    };
    let at = st
        .view
        .protection
        .deactivation_at
        .expect("desactivación pendiente");
    assert!((at - st.view.now - 24 * 3600).abs() <= 1);
    let Response::Status(st) = request(&d.socket, &Request::CancelDeactivation).unwrap() else {
        panic!("esperaba estado");
    };
    assert!(st.view.protection.on && st.view.protection.deactivation_at.is_none());

    // History reflects today's usage.
    let Response::History(h) = request(&d.socket, &Request::GetHistory { days: 7 }).unwrap() else {
        panic!("esperaba historial");
    };
    assert_eq!(h.days.len(), 7);
    assert_eq!(h.days[6].networks["reddit"].minutes, 2);
    // 1 min measured while protection was off + 1 while unlocked.
    assert_eq!(h.days[6].networks["instagram"].minutes, 2);
}

#[test]
fn sigterm_exits_cleanly_and_persists_state() {
    let mut d = spawn_daemon("term", &Settings::default());
    // Suave: instant on/off, no ladder, settings editable only while off.
    let set = |on| Request::SetProtection {
        on,
        mode: Mode::Suave,
    };
    request(&d.socket, &set(true)).unwrap();
    assert_eq!(
        a_records(&dns_udp(d.dns, "instagram.com.", RecordType::A)),
        vec![(Ipv4Addr::UNSPECIFIED, 10)]
    );
    assert!(matches!(
        request(
            &d.socket,
            &Request::RequestUnlock {
                network_id: "instagram".into()
            }
        )
        .unwrap(),
        Response::Error { .. }
    ));
    request(&d.socket, &set(false)).unwrap();
    assert_eq!(
        a_records(&dns_udp(d.dns, "instagram.com.", RecordType::A)),
        vec![(UPSTREAM_IP, 30)]
    );
    let r = request(
        &d.socket,
        &Request::UpdateSettings {
            settings: Settings::default(),
        },
    )
    .unwrap();
    assert!(matches!(r, Response::Status(_)));
    // SAFETY: plain kill(2) on our own child.
    unsafe { libc::kill(d.child.id() as i32, libc::SIGTERM) };
    let code = d.child.wait().unwrap();
    assert!(code.success());
    assert!(!d.socket.exists());
    let state = std::fs::read_to_string(d.dir.join("state.json")).unwrap();
    assert!(state.contains("\"overridden\": false"));
    assert!(d.dir.join("usage.json").exists());
}

/// Connects to a notice listener, sends `bytes` and waits until the daemon
/// closes the connection (it only closes after recording the attempt).
fn knock(addr: SocketAddr, bytes: &[u8]) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(bytes).unwrap();
    let mut rest = Vec::new();
    s.read_to_end(&mut rest)
        .expect("el daemon cierra la conexión");
    assert!(rest.is_empty(), "the daemon never answers");
}

fn attempt(sock: &Path) -> Option<BlockedAttempt> {
    match request(sock, &Request::GetStatus).unwrap() {
        Response::Status(s) => s.blocked_attempt,
        other => panic!("respuesta inesperada {other:?}"),
    }
}

#[test]
fn blocked_site_notice_over_real_tcp() {
    let mut settings = Settings::default();
    settings.networks.get_mut("reddit").unwrap().daily_limit_min = 30;
    let d = spawn_daemon("notice", &settings);
    let v4: SocketAddr = format!("127.0.0.1:{}", d.notice).parse().unwrap();
    let v6: SocketAddr = format!("[::1]:{}", d.notice).parse().unwrap();
    let tls = |host: &str| client_hello(&[(0, sni_ext(&[(0, host.as_bytes())]))]);
    let http = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();

    // Protection off: nothing is blocked, so nothing is recorded.
    knock(v4, &tls("www.instagram.com"));
    assert_eq!(attempt(&d.socket), None);

    let on = Request::SetProtection {
        on: true,
        mode: Mode::Suave,
    };
    assert!(matches!(
        request(&d.socket, &on).unwrap(),
        Response::Status(_)
    ));
    // API/SDK hosts, networks with free minutes and other sites never count.
    knock(v4, &tls("i.instagram.com"));
    knock(v6, &http("graph.facebook.com"));
    knock(v4, &tls("www.reddit.com"));
    knock(v4, &http("example.com"));
    knock(v4, b"garbage that is neither TLS nor HTTP\r\n");
    assert_eq!(attempt(&d.socket), None);

    // A blocked front door over TLS is recorded with the trusted time.
    knock(v4, &tls("www.instagram.com"));
    let a = attempt(&d.socket).expect("intento registrado");
    assert_eq!(
        (a.id, a.network_id.as_str(), a.host.as_str()),
        (1, "instagram", "www.instagram.com")
    );
    assert!((status(&d.socket).now - a.at).abs() <= 2);
    // Retries (also over IPv6) fall in the cooldown.
    knock(v6, &tls("instagram.com"));
    assert_eq!(attempt(&d.socket).unwrap().id, 1);
    // Another network over plain HTTP on [::1].
    knock(v6, &http("m.facebook.com:80"));
    let a = attempt(&d.socket).unwrap();
    assert_eq!((a.id, a.network_id.as_str()), (2, "facebook"));
}
