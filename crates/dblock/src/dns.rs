//! Local DNS sinkhole / forwarder.

use crate::catalog::{is_doh_host, is_nxdomain_host};
use crate::daemon::Shared;
use crate::rules::Verdict;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
pub const BLOCK_TTL: u32 = 10;
pub const SOCIAL_TTL_CAP: u32 = 30;

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

/// Bound sockets, created before anything else touches system DNS.
pub struct Listeners {
    pub udp: Vec<Arc<UdpSocket>>,
    pub tcp: Vec<TcpListener>,
}

pub async fn bind(addrs: &[SocketAddr]) -> Listeners {
    let mut l = Listeners {
        udp: vec![],
        tcp: vec![],
    };
    for a in addrs {
        match UdpSocket::bind(a).await {
            Ok(s) => l.udp.push(Arc::new(s)),
            Err(e) => crate::log!("no se pudo abrir UDP {a}: {e}"),
        }
        match TcpListener::bind(a).await {
            Ok(s) => l.tcp.push(s),
            Err(e) => crate::log!("no se pudo abrir TCP {a}: {e}"),
        }
    }
    l
}

pub fn serve(shared: Arc<Shared>, l: Listeners) {
    for sock in l.udp {
        let shared = shared.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, peer) = match sock.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        crate::log!("error UDP: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let raw = buf[..n].to_vec();
                let sock = sock.clone();
                let shared = shared.clone();
                tokio::spawn(async move {
                    if let Some(resp) = handle(shared, raw, false).await {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        });
    }
    for lst in l.tcp {
        let shared = shared.clone();
        tokio::spawn(async move {
            loop {
                match lst.accept().await {
                    Ok((stream, _)) => {
                        let shared = shared.clone();
                        tokio::spawn(async move {
                            let _ = serve_tcp(shared, stream).await;
                        });
                    }
                    Err(e) => {
                        crate::log!("error TCP accept: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
    }
}

async fn serve_tcp(shared: Arc<Shared>, mut stream: TcpStream) -> std::io::Result<()> {
    loop {
        let len = match tokio::time::timeout(Duration::from_secs(10), stream.read_u16()).await {
            Ok(Ok(l)) => l as usize,
            _ => return Ok(()),
        };
        let mut raw = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut raw))
            .await
            .map_err(|_| std::io::Error::other("timeout"))??;
        if let Some(resp) = handle(shared.clone(), raw, true).await {
            stream.write_u16(resp.len() as u16).await?;
            stream.write_all(&resp).await?;
        }
    }
}

/// Never panics: runs processing in its own task and answers SERVFAIL on any
/// internal error or panic.
pub async fn handle(shared: Arc<Shared>, raw: Vec<u8>, tcp: bool) -> Option<Vec<u8>> {
    let raw2 = raw.clone();
    match tokio::spawn(async move { process(&shared, &raw2, tcp).await }).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => {
            crate::log!("error DNS: {e}");
            servfail(&raw)
        }
        Err(e) => {
            crate::log!("pánico en DNS: {e}");
            servfail(&raw)
        }
    }
}

pub fn servfail(raw: &[u8]) -> Option<Vec<u8>> {
    if let Ok(req) = Message::from_vec(raw) {
        let mut m = response_for(&req);
        m.set_response_code(ResponseCode::ServFail);
        if let Ok(v) = m.to_vec() {
            return Some(v);
        }
    }
    if raw.len() < 12 {
        return None;
    }
    // Minimal header-only SERVFAIL.
    let mut h = vec![0u8; 12];
    h[0] = raw[0];
    h[1] = raw[1];
    h[2] = 0x80 + (raw[2] & 0x79); // QR + opcode + RD
    h[3] = 0x82; // RA + SERVFAIL
    Some(h)
}

fn response_for(req: &Message) -> Message {
    let mut m = Message::new();
    m.set_id(req.id());
    m.set_message_type(MessageType::Response);
    m.set_op_code(req.op_code());
    m.set_recursion_desired(req.recursion_desired());
    m.set_recursion_available(true);
    m.set_response_code(ResponseCode::NoError);
    for q in req.queries() {
        m.add_query(q.clone());
    }
    m
}

pub fn sinkhole(req: &Message) -> Result<Vec<u8>, BoxErr> {
    let mut m = response_for(req);
    if let Some(q) = req.queries().first() {
        let name = q.name().clone();
        match q.query_type() {
            RecordType::A => {
                m.add_answer(Record::from_rdata(
                    name,
                    BLOCK_TTL,
                    RData::A(A::from(Ipv4Addr::UNSPECIFIED)),
                ));
            }
            RecordType::AAAA => {
                m.add_answer(Record::from_rdata(
                    name,
                    BLOCK_TTL,
                    RData::AAAA(AAAA::from(Ipv6Addr::UNSPECIFIED)),
                ));
            }
            _ => {}
        }
    }
    Ok(m.to_vec()?)
}

async fn process(shared: &Shared, raw: &[u8], tcp: bool) -> Result<Option<Vec<u8>>, BoxErr> {
    let req = match Message::from_vec(raw) {
        Ok(m) => m,
        Err(_) => return Ok(None), // garbage: drop
    };
    if req.message_type() != MessageType::Query {
        return Ok(None);
    }
    let Some(q) = req.queries().first() else {
        let mut m = response_for(&req);
        m.set_response_code(ResponseCode::FormErr);
        return Ok(Some(m.to_vec()?));
    };
    let name = q.name().to_ascii().to_ascii_lowercase();
    let name = name.trim_end_matches('.');

    if is_nxdomain_host(name) {
        let mut m = response_for(&req);
        m.set_response_code(ResponseCode::NXDomain);
        return Ok(Some(m.to_vec()?));
    }
    if is_doh_host(name) {
        return Ok(Some(sinkhole(&req)?));
    }

    let verdict = shared.on_query(name);
    match verdict {
        Verdict::Block => Ok(Some(sinkhole(&req)?)),
        Verdict::Forward => Ok(Some(forward(shared, raw, tcp).await?)),
        Verdict::ForwardSocial { domain, dedicated } => {
            let resp = forward(shared, raw, tcp).await?;
            let mut msg = match Message::from_vec(&resp) {
                Ok(m) => m,
                Err(_) => return Ok(Some(resp)),
            };
            if msg.truncated() {
                return Ok(Some(resp));
            }
            let ips = cap_ttls(&mut msg, SOCIAL_TTL_CAP);
            shared.record_ips(&domain, dedicated, &ips);
            Ok(Some(msg.to_vec().unwrap_or(resp)))
        }
    }
}

/// A truncated UDP answer is retried over TCP only for TCP clients (UDP
/// clients get the truncated answer and retry over TCP themselves).
pub fn needs_tcp_retry(resp: &[u8], client_tcp: bool) -> bool {
    client_tcp && is_truncated(resp)
}

/// Whether `resp` answers `query` (same transaction id, full header).
pub fn is_reply_to(resp: &[u8], query: &[u8]) -> bool {
    resp.len() >= 12 && query.len() >= 2 && resp[0..2] == query[0..2]
}

/// TC (truncated) bit of a raw DNS response.
pub fn is_truncated(resp: &[u8]) -> bool {
    resp.len() > 2 && resp[2] & 0x02 != 0
}

/// Caps answer TTLs and returns the A/AAAA addresses found.
pub fn cap_ttls(msg: &mut Message, cap: u32) -> Vec<IpAddr> {
    let mut answers = msg.take_answers();
    let mut ips = Vec::new();
    for r in answers.iter_mut() {
        r.set_ttl(r.ttl().min(cap));
        match r.data() {
            Some(RData::A(a)) => ips.push(IpAddr::V4(a.0)),
            Some(RData::AAAA(a)) => ips.push(IpAddr::V6(a.0)),
            _ => {}
        }
    }
    msg.insert_answers(answers);
    ips
}

/// Forwards the raw query to the upstreams in order.
async fn forward(shared: &Shared, raw: &[u8], tcp: bool) -> Result<Vec<u8>, BoxErr> {
    let upstreams = shared.upstreams();
    let mut last_err: BoxErr = "sin servidores DNS".into();
    for up in upstreams {
        match forward_udp(up, raw).await {
            Ok(resp) => {
                if needs_tcp_retry(&resp, tcp) {
                    match forward_tcp(up, raw).await {
                        Ok(r) => return Ok(r),
                        Err(e) => last_err = e,
                    }
                } else {
                    return Ok(resp);
                }
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn forward_udp(up: SocketAddr, raw: &[u8]) -> Result<Vec<u8>, BoxErr> {
    let bind: SocketAddr = if up.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(up).await?;
    sock.send(raw).await?;
    let mut buf = vec![0u8; 65_535];
    let deadline = tokio::time::Instant::now() + UPSTREAM_TIMEOUT;
    loop {
        let n = tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await??;
        if is_reply_to(&buf[..n], raw) {
            return Ok(buf[..n].to_vec());
        }
    }
}

async fn forward_tcp(up: SocketAddr, raw: &[u8]) -> Result<Vec<u8>, BoxErr> {
    let fut = async {
        let mut s = TcpStream::connect(up).await?;
        s.write_u16(raw.len() as u16).await?;
        s.write_all(raw).await?;
        let len = s.read_u16().await? as usize;
        let mut buf = vec![0u8; len];
        s.read_exact(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    };
    Ok(tokio::time::timeout(UPSTREAM_TIMEOUT, fut).await??)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    fn query(t: RecordType) -> Message {
        let mut q = Message::new();
        q.set_id(0xabcd);
        q.set_recursion_desired(true);
        q.add_query(Query::query(Name::from_str("instagram.com.").unwrap(), t));
        q
    }

    #[test]
    fn sinkhole_answers_unspecified_addresses() {
        let r = Message::from_vec(&sinkhole(&query(RecordType::A)).unwrap()).unwrap();
        assert_eq!(r.id(), 0xabcd);
        assert_eq!(r.message_type(), MessageType::Response);
        assert!(r.recursion_desired() && r.recursion_available());
        assert_eq!(r.queries().len(), 1);
        assert_eq!(
            r.answers()[0].data(),
            Some(&RData::A(A::from(Ipv4Addr::UNSPECIFIED)))
        );
        assert_eq!(r.answers()[0].ttl(), BLOCK_TTL);
        let r = Message::from_vec(&sinkhole(&query(RecordType::AAAA)).unwrap()).unwrap();
        assert_eq!(
            r.answers()[0].data(),
            Some(&RData::AAAA(AAAA::from(Ipv6Addr::UNSPECIFIED)))
        );
        let r = Message::from_vec(&sinkhole(&query(RecordType::MX)).unwrap()).unwrap();
        assert!(r.answers().is_empty());
    }

    #[test]
    fn servfail_from_parsable_query() {
        let raw = query(RecordType::A).to_vec().unwrap();
        let r = Message::from_vec(&servfail(&raw).unwrap()).unwrap();
        assert_eq!(r.id(), 0xabcd);
        assert_eq!(r.response_code(), ResponseCode::ServFail);
        assert_eq!(r.queries().len(), 1);
    }

    #[test]
    fn servfail_from_garbage_header() {
        // 12-byte header with opcode bits and RD set, then junk.
        let raw = [0x12, 0x34, 0x01, 0x00, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0xde];
        let r = servfail(&raw).unwrap();
        assert_eq!(r, vec![0x12, 0x34, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0]);
        let raw = [0xaa, 0xbb, 0x7f, 0x00, 0xff, 0xff, 0, 0, 0, 0, 0, 0];
        assert_eq!(servfail(&raw).unwrap()[2], 0x80 | 0x79);
        assert_eq!(servfail(&raw[..11]), None);
        assert_eq!(servfail(&[]), None);
    }

    #[test]
    fn retry_and_reply_matching() {
        assert!(needs_tcp_retry(&[0, 0, 0x02], true));
        assert!(!needs_tcp_retry(&[0, 0, 0x02], false));
        assert!(!needs_tcp_retry(&[0, 0, 0x00], true));
        let q = [7u8, 9];
        assert!(is_reply_to(&[7, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &q));
        assert!(!is_reply_to(&[7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &q));
        assert!(!is_reply_to(&[7, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0], &q));
        assert!(!is_reply_to(&[7, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[7]));
    }

    #[test]
    fn truncation_bit() {
        assert!(is_truncated(&[0, 0, 0x02]));
        assert!(is_truncated(&[0, 0, 0x83]));
        assert!(!is_truncated(&[0, 0, 0x81]));
        assert!(!is_truncated(&[0, 0x02]));
    }

    #[test]
    fn cap_ttls_handles_both_families() {
        let mut m = Message::new();
        let n = Name::from_str("x.com.").unwrap();
        m.add_answer(Record::from_rdata(
            n.clone(),
            31,
            RData::A(A::from(Ipv4Addr::new(1, 1, 1, 1))),
        ));
        m.add_answer(Record::from_rdata(
            n.clone(),
            30,
            RData::AAAA(AAAA::from(Ipv6Addr::LOCALHOST)),
        ));
        m.add_answer(Record::from_rdata(
            n,
            7,
            RData::A(A::from(Ipv4Addr::new(2, 2, 2, 2))),
        ));
        let ips = cap_ttls(&mut m, 30);
        assert_eq!(
            ips,
            vec![
                IpAddr::from([1, 1, 1, 1]),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::from([2, 2, 2, 2])
            ]
        );
        let ttls: Vec<u32> = m.answers().iter().map(|r| r.ttl()).collect();
        assert_eq!(ttls, vec![30, 30, 7]);
    }
}
