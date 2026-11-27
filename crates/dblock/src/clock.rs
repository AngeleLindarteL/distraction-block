//! Trusted time. It starts from the last persisted trusted time (the wall
//! clock is used only on a fresh install), advances with the monotonic clock
//! and is re-anchored to the HTTPS `Date` header (TLS-authenticated) when
//! reachable. Changing the Mac's date therefore can't complete a Total
//! deactivation, finish an unlock wait or reset the daily counters.

use crate::enforce::System;
use crate::rules::Clock;
use chrono::{Local, LocalResult, TimeZone};

/// HTTPS servers whose `Date` header is used, tried in order.
pub const TIME_URLS: [&str; 3] = [
    "https://www.apple.com",
    "https://www.google.com",
    "https://www.cloudflare.com",
];

/// Unix time anchored to a monotonic reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedClock {
    anchor_unix: i64,
    anchor_mono: i64,
}

impl TrustedClock {
    /// A network time reading wins when available. Otherwise the last trusted time we
    /// persisted (the wall clock may have been moved forward while we were
    /// down). The wall clock is used only on a fresh install.
    pub fn start(net: Option<i64>, wall: i64, last_trusted: Option<i64>, mono: i64) -> Self {
        let anchor_unix = net.or(last_trusted).unwrap_or(wall);
        Self {
            anchor_unix,
            anchor_mono: mono,
        }
    }

    /// Trusted unix seconds at monotonic reading `mono`.
    pub fn at(&self, mono: i64) -> i64 {
        self.anchor_unix + (mono - self.anchor_mono)
    }

    /// Re-anchors to a fresh network time reading.
    pub fn resync(&mut self, net: i64, mono: i64) {
        self.anchor_unix = net;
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

/// Parses the `Date:` header (RFC 7231 IMF-fixdate) out of response headers.
pub fn parse_http_date(headers: &str) -> Option<i64> {
    headers.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if !k.trim().eq_ignore_ascii_case("date") {
            return None;
        }
        chrono::DateTime::parse_from_rfc2822(v.trim())
            .ok()
            .map(|d| d.timestamp())
    })
}

/// Current time from the first HTTPS server that answers, via macOS's own
/// `curl` (TLS authenticates the server, so the date can't be spoofed by the
/// local network). Blocking.
pub fn https_time(sys: &dyn System) -> Option<i64> {
    TIME_URLS.iter().find_map(|url| {
        let out = sys.query("curl", &["-sI", "--max-time", "5", url])?;
        out.ok.then(|| parse_http_date(&out.stdout)).flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::fake::Fake;

    #[test]
    fn anchor_prefers_network_then_persisted_and_wall_only_on_fresh_install() {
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
    fn http_date_parsing_and_fallbacks() {
        let h = "HTTP/2 200 \r\ncontent-type: text/html\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n";
        assert_eq!(parse_http_date(h), Some(784_111_777));
        assert_eq!(parse_http_date("Date: nope\r\n"), None);
        assert_eq!(
            parse_http_date("x-date: Sun, 06 Nov 1994 08:49:37 GMT\n"),
            None
        );
        assert_eq!(parse_http_date(""), None);
        let mut f = Fake::default();
        assert_eq!(https_time(&f), None);
        f.canned.insert(
            "curl -sI --max-time 5 https://www.google.com".into(),
            "HTTP/2 200\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n".into(),
        );
        assert_eq!(https_time(&f), Some(784_111_777));
        f.canned.insert(
            "curl -sI --max-time 5 https://www.apple.com".into(),
            "HTTP/2 200\r\n".into(),
        );
        assert_eq!(
            https_time(&f),
            Some(784_111_777),
            "header-less answer skipped"
        );
        f.fail_cmds = vec!["curl".into()];
        assert_eq!(https_time(&f), None, "a failed curl is ignored");
    }

    #[test]
    fn local_clock_midnight_is_on_the_same_date() {
        let c = local_clock(1_800_000_000);
        assert!(c.day_start <= c.ts && c.ts - c.day_start < 25 * 3600);
        assert_eq!(local_clock(c.day_start).date, c.date);
        assert!(monotonic_secs() > 0);
    }
}
