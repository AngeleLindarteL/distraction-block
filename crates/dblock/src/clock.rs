//! Trusted time. The wall clock is read once at start-up (and only as a lower
//! bound); afterwards time advances with the monotonic clock, re-anchored to
//! SNTP when reachable. Changing the Mac's date therefore can't complete a
//! Total deactivation, finish an unlock wait or reset the daily counters.

use crate::rules::Clock;
use chrono::{Local, LocalResult, TimeZone};
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::Duration;

/// SNTP servers, tried in order.
pub const SNTP_SERVERS: [&str; 2] = ["time.apple.com:123", "time.google.com:123"];
const NTP_UNIX_OFFSET: i64 = 2_208_988_800;

/// Unix time anchored to a monotonic reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedClock {
    anchor_unix: i64,
    anchor_mono: i64,
}

impl TrustedClock {
    /// `sntp` wins when available. Otherwise the last trusted time we
    /// persisted (the wall clock may have been moved forward while we were
    /// down). The wall clock is used only on a fresh install.
    pub fn start(sntp: Option<i64>, wall: i64, last_trusted: Option<i64>, mono: i64) -> Self {
        let anchor_unix = sntp.or(last_trusted).unwrap_or(wall);
        Self {
            anchor_unix,
            anchor_mono: mono,
        }
    }

    /// Trusted unix seconds at monotonic reading `mono`.
    pub fn at(&self, mono: i64) -> i64 {
        self.anchor_unix + (mono - self.anchor_mono)
    }

    /// Re-anchors to a fresh SNTP reading.
    pub fn resync(&mut self, sntp: i64, mono: i64) {
        self.anchor_unix = sntp;
        self.anchor_mono = mono;
    }
}

/// Seconds of a clock that keeps counting while the Mac sleeps and ignores
/// date changes (`CLOCK_MONOTONIC` is `mach_continuous_time` on macOS).
pub fn monotonic_secs() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid pointer to a timespec; CLOCK_MONOTONIC always exists.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec
}

/// Builds the engine `Clock` (local date and its midnight) for trusted `ts`.
pub fn local_clock(ts: i64) -> Clock {
    let dt = match Local.timestamp_opt(ts, 0) {
        LocalResult::Single(d) | LocalResult::Ambiguous(d, _) => d,
        LocalResult::None => Local::now(),
    };
    let date = dt.date_naive();
    let day_start = date
        .and_hms_opt(0, 0, 0)
        .and_then(|m| Local.from_local_datetime(&m).earliest())
        .map_or(ts, |m| m.timestamp());
    Clock {
        ts,
        date,
        day_start,
    }
}

/// Parses the transmit timestamp of an SNTP reply.
pub fn parse_sntp(reply: &[u8]) -> Option<i64> {
    if reply.len() < 48 || reply[0] & 0x07 != 4 {
        return None;
    }
    let secs = u32::from_be_bytes([reply[40], reply[41], reply[42], reply[43]]) as i64;
    (secs != 0).then_some(secs - NTP_UNIX_OFFSET)
}

/// Queries the SNTP servers (2 s timeout each). Blocking.
pub fn sntp_now() -> Option<i64> {
    SNTP_SERVERS.iter().find_map(|server| {
        let addr = server.to_socket_addrs().ok()?.find(|a| a.is_ipv4())?;
        let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
        sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        let mut req = [0u8; 48];
        req[0] = 0x1B; // LI 0, version 3, mode 3 (client)
        sock.send_to(&req, addr).ok()?;
        let mut buf = [0u8; 64];
        let n = sock.recv(&mut buf).ok()?;
        parse_sntp(&buf[..n])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_prefers_sntp_then_persisted_and_wall_only_on_fresh_install() {
        assert_eq!(
            TrustedClock::start(Some(500), 900, Some(1000), 0).at(0),
            500
        );
        assert_eq!(TrustedClock::start(None, 900, Some(1000), 0).at(0), 1000);
        assert_eq!(TrustedClock::start(None, 1200, Some(1000), 0).at(0), 1000);
        assert_eq!(TrustedClock::start(None, 1200, None, 0).at(0), 1200);
    }

    #[test]
    fn advances_with_monotonic_only_and_resyncs() {
        let mut c = TrustedClock::start(Some(1_000), 0, None, 50);
        assert_eq!(c.at(60), 1_010);
        c.resync(5_000, 100);
        assert_eq!(c.at(130), 5_030);
    }

    #[test]
    fn sntp_reply_parsing() {
        let mut r = [0u8; 48];
        r[0] = 0x24; // mode 4 (server)
        let ntp = (1_800_000_000i64 + NTP_UNIX_OFFSET) as u32;
        r[40..44].copy_from_slice(&ntp.to_be_bytes());
        assert_eq!(parse_sntp(&r), Some(1_800_000_000));
        assert_eq!(parse_sntp(&r[..47]), None);
        r[0] = 0x23; // mode 3: not a server reply
        assert_eq!(parse_sntp(&r), None);
        let mut z = [0u8; 48];
        z[0] = 0x24;
        assert_eq!(parse_sntp(&z), None);
    }

    #[test]
    fn local_clock_midnight_is_on_the_same_date() {
        let c = local_clock(1_800_000_000);
        assert!(c.day_start <= c.ts && c.ts - c.day_start < 25 * 3600);
        assert_eq!(local_clock(c.day_start).date, c.date);
        assert!(monotonic_secs() > 0);
    }
}
