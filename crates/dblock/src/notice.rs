//! Blocked-site notices.
//!
//! Blocked names resolve to `0.0.0.0` / `::`, and macOS delivers a connection
//! to those addresses to a listener on `127.0.0.1` / `[::1]`. So the daemon
//! listens on loopback (ports 443 and 80), reads which name the client wanted
//! (TLS SNI or the HTTP `Host` header), closes without answering, and records
//! the attempt for the app to show a notice. Loopback only: never reachable
//! from the network. Nothing here may affect DNS or enforcement.

use crate::daemon::Shared;
use crate::ipc::BlockedAttempt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// Most bytes read from one connection (a ClientHello fits easily).
pub const MAX_READ: usize = 8 * 1024;
/// How long a connection may take to say which host it wants.
pub const READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Connections handled at once; extra ones are closed immediately.
pub const MAX_CONNS: usize = 32;
/// One notice per network within this many seconds (retries, both IP families).
pub const COOLDOWN_SECS: i64 = 180;

/// Bounds-checked big-endian reader over a byte slice.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn num(&mut self, bytes: usize) -> Option<usize> {
        Some(
            self.take(bytes)?
                .iter()
                .fold(0, |acc, b| (acc << 8) | usize::from(*b)),
        )
    }

    /// A vector prefixed by a `len_bytes`-long length.
    fn vec(&mut self, len_bytes: usize) -> Option<&'a [u8]> {
        let n = self.num(len_bytes)?;
        self.take(n)
    }
}

/// Lowercased host name if `raw` is a plausible DNS name (no IP literals).
fn clean_host(raw: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(raw).ok()?.trim_end_matches('.');
    let valid = !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && s.bytes().any(|c| c.is_ascii_alphabetic());
    valid.then(|| s.to_ascii_lowercase())
}

/// Server name (SNI) of a TLS ClientHello at the start of `buf`. None when
/// the record is incomplete, not a ClientHello or carries no host name.
pub fn sni(buf: &[u8]) -> Option<String> {
    let mut rec = Reader(buf);
    if rec.num(1)? != 0x16 {
        return None; // not a handshake record
    }
    rec.take(2)?; // record version
    let mut hs = Reader(rec.vec(2)?);
    if hs.num(1)? != 0x01 {
        return None; // not a ClientHello
    }
    let mut hello = Reader(hs.vec(3)?);
    hello.take(2 + 32)?; // client version + random
    hello.vec(1)?; // session id
    hello.vec(2)?; // cipher suites
    hello.vec(1)?; // compression methods
    let mut exts = Reader(hello.vec(2)?);
    while !exts.0.is_empty() {
        let kind = exts.num(2)?;
        let body = exts.vec(2)?;
        if kind == 0 {
            let mut list = Reader(Reader(body).vec(2)?);
            while !list.0.is_empty() {
                let name_type = list.num(1)?;
                let name = list.vec(2)?;
                if name_type == 0 {
                    return clean_host(name);
                }
            }
            return None;
        }
    }
    None
}

/// `Host` header of an HTTP/1.x request at the start of `buf` (port
/// stripped). Only complete lines count, so a truncated name is never used.
pub fn http_host(buf: &[u8]) -> Option<String> {
    let end = buf.iter().rposition(|b| *b == b'\n')?;
    let mut lines = buf[..end]
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let request = lines.next()?;
    if !request.windows(7).any(|w| w == b" HTTP/1") {
        return None;
    }
    for line in lines.take_while(|l| !l.is_empty()) {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        if line[..colon].eq_ignore_ascii_case(b"host") {
            let value = line[colon + 1..].trim_ascii();
            let name = value.split(|b| *b == b':').next().unwrap_or(value);
            return clean_host(name);
        }
    }
    None
}

/// Host a client asked for: SNI for TLS, else the HTTP `Host` header.
pub fn requested_host(buf: &[u8]) -> Option<String> {
    match buf.first() {
        Some(0x16) => sni(buf),
        _ => http_host(buf),
    }
}

/// Latest blocked attempt plus per-network cooldown.
#[derive(Debug, Default)]
pub struct Notices {
    last: Option<BlockedAttempt>,
    shown: HashMap<String, i64>,
}

impl Notices {
    /// Records an attempt at trusted time `now` unless the network had one
    /// less than [`COOLDOWN_SECS`] ago. Returns whether it was recorded.
    pub fn record(&mut self, network_id: &str, host: &str, now: i64) -> bool {
        if let Some(t) = self.shown.get(network_id) {
            if now - t < COOLDOWN_SECS {
                return false;
            }
        }
        let id = self.last.as_ref().map_or(1, |a| a.id + 1);
        self.shown.insert(network_id.to_string(), now);
        self.last = Some(BlockedAttempt {
            id,
            network_id: network_id.to_string(),
            host: host.to_string(),
            at: now,
        });
        true
    }

    pub fn last(&self) -> Option<&BlockedAttempt> {
        self.last.as_ref()
    }
}

/// Binds the loopback listeners; failures are logged and skipped, and
/// non-loopback addresses are refused (never expose this to the network).
pub async fn bind(addrs: &[SocketAddr]) -> Vec<TcpListener> {
    let mut out = Vec::new();
    for a in addrs {
        if !a.ip().is_loopback() {
            crate::log!("aviso de bloqueo: {a} no es local, se ignora");
            continue;
        }
        match TcpListener::bind(a).await {
            Ok(l) => out.push(l),
            Err(e) => crate::log!("aviso de bloqueo: no se pudo abrir {a}: {e}"),
        }
    }
    out
}

pub fn serve(shared: Arc<Shared>, listeners: Vec<TcpListener>) {
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    for l in listeners {
        let shared = shared.clone();
        let slots = slots.clone();
        tokio::spawn(async move {
            loop {
                let mut stream = match l.accept().await {
                    Ok((s, _)) => s,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    continue; // busy: drop the connection
                };
                let shared = shared.clone();
                tokio::spawn(async move {
                    if let Some(host) = read_host(&mut stream).await {
                        shared.on_blocked_connection(&host);
                    }
                    // Closed only after recording: a client seeing EOF knows.
                    drop(stream);
                    drop(permit);
                });
            }
        });
    }
}

/// Reads until the requested host is known, the buffer is full, the peer
/// closes or [`READ_TIMEOUT`] passes. Then the connection is dropped unanswered.
async fn read_host(stream: &mut TcpStream) -> Option<String> {
    let mut buf = vec![0u8; MAX_READ];
    let mut len = 0;
    let read = async {
        while len < buf.len() {
            let n = stream.read(&mut buf[len..]).await.ok()?;
            if n == 0 {
                return None;
            }
            len += n;
            if let Some(host) = requested_host(&buf[..len]) {
                return Some(host);
            }
        }
        None
    };
    tokio::time::timeout(READ_TIMEOUT, read)
        .await
        .ok()
        .flatten()
}

/// Test helper (also used by the e2e test through `testing`): a minimal TLS
/// 1.2-style ClientHello. `extensions` are (type, body) pairs.
#[cfg(any(test, feature = "testing"))]
pub fn client_hello(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    fn with_len(n: usize, body: &[u8]) -> Vec<u8> {
        let mut v = body.len().to_be_bytes()[8 - n..].to_vec();
        v.extend_from_slice(body);
        v
    }
    let mut exts = Vec::new();
    for (kind, body) in extensions {
        exts.extend_from_slice(&kind.to_be_bytes());
        exts.extend(with_len(2, body));
    }
    let mut hello = vec![0x03, 0x03];
    hello.extend([7u8; 32]); // random
    hello.extend(with_len(1, &[1, 2, 3])); // session id
    hello.extend(with_len(2, &[0x13, 0x01, 0x13, 0x02])); // cipher suites
    hello.extend(with_len(1, &[0])); // compression
    hello.extend(with_len(2, &exts));
    let mut hs = vec![0x01];
    hs.extend(with_len(3, &hello));
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend(with_len(2, &hs));
    rec
}

/// Test helper: the body of a server_name extension holding `names`
/// ((name_type, name) pairs).
#[cfg(any(test, feature = "testing"))]
pub fn sni_ext(names: &[(u8, &[u8])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (t, n) in names {
        list.push(*t);
        list.extend_from_slice(&(n.len() as u16).to_be_bytes());
        list.extend_from_slice(n);
    }
    let mut body = (list.len() as u16).to_be_bytes().to_vec();
    body.extend(list);
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello_for(name: &str) -> Vec<u8> {
        client_hello(&[(0, sni_ext(&[(0, name.as_bytes())]))])
    }

    #[test]
    fn sni_basic_and_among_other_extensions() {
        assert_eq!(
            sni(&hello_for("www.instagram.com")).as_deref(),
            Some("www.instagram.com")
        );
        // Long (2-byte length > 255) extensions before SNI, unknown name types first.
        let h = client_hello(&[
            (0x0a, vec![0, 2, 0, 29]),
            (0x15, vec![0; 300]),
            (
                0,
                sni_ext(&[(7, b"ignored.example"), (0, b"Facebook.COM.")]),
            ),
            (0x10, vec![0, 3, 2, b'h', b'2']),
        ]);
        assert_eq!(sni(&h).as_deref(), Some("facebook.com"));
        assert_eq!(requested_host(&h).as_deref(), Some("facebook.com"));
        // Bytes after the record (e.g. the next record) are ignored.
        let mut more = hello_for("x.com");
        more.extend([0x17, 3, 3, 0, 1, 0]);
        assert_eq!(sni(&more).as_deref(), Some("x.com"));
    }

    #[test]
    fn sni_absent_or_unusable() {
        assert_eq!(sni(&client_hello(&[])), None);
        assert_eq!(sni(&client_hello(&[(0x0a, vec![0, 2, 0, 29])])), None);
        assert_eq!(sni(&client_hello(&[(0, sni_ext(&[]))])), None);
        assert_eq!(sni(&client_hello(&[(0, sni_ext(&[(1, b"a.com")]))])), None);
        assert_eq!(sni(&hello_for("10.0.0.1")), None, "IP literal");
        assert_eq!(sni(&hello_for("bad_name.com")), None);
        // SNI extension whose list length overruns its body.
        assert_eq!(sni(&client_hello(&[(0, vec![0, 9, 0, 0, 1, b'a'])])), None);
        // Name length overruns the list.
        assert_eq!(sni(&client_hello(&[(0, vec![0, 4, 0, 0, 9, b'a'])])), None);
    }

    #[test]
    fn sni_wrong_types() {
        let mut h = hello_for("x.com");
        h[0] = 0x17; // application data record
        assert_eq!(sni(&h), None);
        assert_eq!(requested_host(&h), None);
        let mut h = hello_for("x.com");
        h[5] = 0x02; // ServerHello
        assert_eq!(sni(&h), None);
    }

    #[test]
    fn sni_truncated_at_every_length() {
        let h = hello_for("www.instagram.com");
        for k in 0..h.len() {
            assert_eq!(sni(&h[..k]), None, "prefix of {k} bytes");
        }
        assert!(sni(&h).is_some());
    }

    #[test]
    fn sni_inconsistent_inner_lengths() {
        // Handshake length larger than the record.
        let mut h = hello_for("x.com");
        h[7] = h[7].wrapping_add(1);
        assert_eq!(sni(&h), None);
        // Extensions length larger than what is left.
        let h = hello_for("x.com");
        let ext_len_at = 5 + 4 + 2 + 32 + 4 + 6 + 2;
        let mut bad = h.clone();
        bad[ext_len_at + 1] = bad[ext_len_at + 1].wrapping_add(1);
        assert_eq!(sni(&bad), None);
        assert_eq!(sni(&h).as_deref(), Some("x.com"));
    }

    #[test]
    fn garbage_never_panics() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for len in 0..600 {
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                buf.push(seed as u8);
            }
            let _ = requested_host(&buf);
            if let Some(b) = buf.first_mut() {
                *b = 0x16;
            }
            let _ = sni(&buf);
            let _ = http_host(&buf);
        }
        assert_eq!(sni(&[0x16, 3, 1, 0xff, 0xff, 1, 0xff, 0xff, 0xff]), None);
    }

    #[test]
    fn host_name_rules() {
        let label = "a".repeat(63);
        assert_eq!(
            clean_host(format!("{label}.com").as_bytes()),
            Some(format!("{label}.com"))
        );
        assert_eq!(clean_host(format!("a{label}.com").as_bytes()), None);
        let long = format!("{}.com", ["abcdefghi"; 25].join("."));
        assert_eq!(long.len(), 253);
        assert!(clean_host(long.as_bytes()).is_some());
        assert_eq!(clean_host(format!("a{long}").as_bytes()), None);
        assert_eq!(clean_host(b"a..com"), None);
        assert_eq!(clean_host(b""), None);
        assert_eq!(clean_host(b"."), None);
        assert_eq!(clean_host(b"\xff.com"), None);
        assert_eq!(clean_host(b"x-y.CO."), Some("x-y.co".into()));
        assert_eq!(clean_host(b"localhost"), Some("localhost".into()));
        assert_eq!(clean_host(b"1.2.3.4"), None);
    }

    #[test]
    fn http_host_header() {
        let req = |s: &str| http_host(s.as_bytes());
        assert_eq!(
            req("GET / HTTP/1.1\r\nUser-Agent: a:b\r\nHost: WWW.Instagram.com:80\r\n\r\n")
                .as_deref(),
            Some("www.instagram.com")
        );
        assert_eq!(
            req("GET / HTTP/1.0\nhost:x.com\n").as_deref(),
            Some("x.com")
        );
        assert_eq!(
            requested_host(b"HEAD /a HTTP/1.1\r\nHOST:  m.facebook.com \r\n").as_deref(),
            Some("m.facebook.com")
        );
        // Incomplete line, no Host, Host after the headers, not HTTP, IP literals.
        assert_eq!(req("GET / HTTP/1.1\r\nHost: www.insta"), None);
        assert_eq!(req("GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"), None);
        assert_eq!(req("GET / HTTP/1.1\r\n\r\nHost: x.com\r\n"), None);
        assert_eq!(req("GET / HTTP/1.1"), None);
        assert_eq!(req("SSH-2.0-OpenSSH\r\nHost: x.com\r\n"), None);
        assert_eq!(req("GET / HTTP/1.1\r\nHost: [::1]:80\r\n"), None);
        assert_eq!(req("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"), None);
        assert_eq!(
            req("GET / HTTP/1.1\r\nX-Host: x.com\r\nNoColon\r\nHost: y.com\r\n").as_deref(),
            Some("y.com")
        );
        assert_eq!(req(""), None);
    }

    #[test]
    fn notices_cooldown_and_ids() {
        let mut n = Notices::default();
        assert!(n.last().is_none());
        assert!(n.record("instagram", "www.instagram.com", 1000));
        assert_eq!(
            n.last(),
            Some(&BlockedAttempt {
                id: 1,
                network_id: "instagram".into(),
                host: "www.instagram.com".into(),
                at: 1000
            })
        );
        assert!(!n.record("instagram", "instagram.com", 1000 + COOLDOWN_SECS - 1));
        assert_eq!(n.last().unwrap().id, 1);
        assert!(
            n.record("x", "x.com", 1001),
            "other networks are independent"
        );
        assert_eq!(n.last().unwrap().id, 2);
        assert!(n.record("instagram", "instagram.com", 1000 + COOLDOWN_SECS));
        let last = n.last().unwrap();
        assert_eq!(
            (last.id, last.host.as_str(), last.at),
            (3, "instagram.com", 1180)
        );
        assert_eq!(COOLDOWN_SECS, 180);
    }

    #[tokio::test]
    async fn bind_refuses_non_loopback_and_survives_failures() {
        let any: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let v6: SocketAddr = "[::]:0".parse().unwrap();
        assert!(bind(&[any, v6]).await.is_empty());
        let first = bind(&["127.0.0.1:0".parse().unwrap()]).await;
        let taken = first[0].local_addr().unwrap();
        let again = bind(&[taken, "127.0.0.1:0".parse().unwrap()]).await;
        assert_eq!(again.len(), 1, "a busy port is skipped");
    }

    #[tokio::test]
    async fn read_host_reads_split_hello_and_gives_up() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = hello_for("www.x.com");
        let (a, b) = h.split_at(20);
        let (a, b) = (a.to_vec(), b.to_vec());
        let client = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&a).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            s.write_all(&b).await.unwrap();
            s
        });
        let (mut s, _) = l.accept().await.unwrap();
        assert_eq!(read_host(&mut s).await.as_deref(), Some("www.x.com"));
        drop(client.await.unwrap());
        // Peer closes without a name.
        let c = tokio::spawn(async move { drop(TcpStream::connect(addr).await.unwrap()) });
        let (mut s, _) = l.accept().await.unwrap();
        c.await.unwrap();
        assert_eq!(read_host(&mut s).await, None);
        assert_eq!(READ_TIMEOUT, Duration::from_secs(2));
        assert_eq!((MAX_READ, MAX_CONNS), (8192, 32));
    }
}
