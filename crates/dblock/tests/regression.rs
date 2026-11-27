//! Named regression cases for edge cases and bugs found during development
//! (each case lives only here; unit tests cover the ordinary behaviour).

use chrono::NaiveDate;
use dblock::clock::TrustedClock;
use dblock::daemon::restore_from_disk;
use dblock::enforce::dnsconfig::{assert_override, restore, DnsBackup};
use dblock::enforce::fake::Fake;
use dblock::enforce::hosts;
use dblock::ipc::{Mode, Protection};
use dblock::rules::{Clock, Engine, EngineState, History, DEACTIVATION_SECS};
use dblock::settings::Settings;

fn date(m: u32, d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, m, d).unwrap()
}

fn at(ts: i64, date: NaiveDate, day_start: i64) -> Clock {
    Clock {
        ts,
        date,
        day_start,
    }
}

fn total_engine(f: impl FnOnce(&mut Settings)) -> Engine {
    let mut s = Settings::default();
    f(&mut s);
    let state = EngineState {
        protection: Protection {
            on: true,
            mode: Mode::Total,
            deactivation_at: None,
        },
        ..Default::default()
    };
    Engine::new(s, state, History::new())
}

#[test]
fn dst_spring_forward_day_of_23h_rolls_over_once() {
    // Europe/Madrid 2026-03-29: the local day lasts 23 h.
    let mut e = total_engine(|s| s.networks.get_mut("reddit").unwrap().daily_limit_min = 5);
    let start = 1_774_738_800; // 2026-03-29 00:00 CET
    e.tick(&at(start, date(3, 29), start));
    e.on_query("reddit.com", &at(start + 60, date(3, 29), start));
    let next_start = start + 23 * 3600;
    let next = at(next_start, date(3, 30), next_start);
    assert!(e.tick(&next));
    assert_eq!(e.history(2, &next).days[0].networks["reddit"].minutes, 1);
    assert!(!e.tick(&at(next_start + 3600, date(3, 30), next_start)));
}

#[test]
fn dst_fall_back_day_of_25h_does_not_double_rollover() {
    let mut e = total_engine(|_| {});
    let start = 1_792_879_200; // 2026-10-25 00:00 CEST
    let c = |ts| at(ts, date(10, 25), start);
    e.tick(&c(start));
    e.request_unlock("instagram", &c(start + 10)).unwrap();
    e.tick(&c(start + 400));
    assert_eq!(e.state.unlocks_today, 1);
    // Hour 24 of a 25 h day is still the same date: the counter survives.
    e.tick(&c(start + 24 * 3600 + 60));
    assert_eq!(e.state.unlocks_today, 1);
    assert_eq!(e.state.day, Some(date(10, 25)));
}

#[test]
fn date_jump_plus_reboot_without_network_time_cannot_end_total() {
    // Total requested at t0; the user moves the date 3 days ahead, turns
    // Wi-Fi off and reboots. Without network time the clock restarts from the last
    // persisted trusted time, not from the jumped wall clock.
    let t0 = 1_800_000_000;
    let mut e = total_engine(|_| {});
    let c = |ts| at(ts, date(1, 15), t0 - 3600);
    e.tick(&c(t0));
    e.request_unlock("instagram", &c(t0)).unwrap();
    e.tick(&c(t0 + 300));
    e.request_deactivation(&c(t0 + 300)).unwrap();
    let persisted = t0 + 360; // saved at least every minute
    let jumped_wall = t0 + 3 * 86_400;
    let rebooted = TrustedClock::start(None, jumped_wall, Some(persisted), 0);
    assert_eq!(rebooted.at(0), persisted);
    let after_boot = rebooted.at(600); // 10 min of uptime
    e.tick(&c(after_boot));
    assert!(e.state.protection.on, "24 h haven't really passed");
    assert_eq!(e.state.unlocks_today, 1, "ladder not reset");
    // Once network time is available, real time takes over.
    let mut synced = rebooted;
    synced.resync(t0 + DEACTIVATION_SECS + 300, 700);
    e.tick(&c(synced.at(700)));
    assert!(!e.state.protection.on);
}

#[test]
fn wall_clock_is_used_only_on_a_fresh_install() {
    let wall = 1_800_000_000;
    assert_eq!(TrustedClock::start(None, wall, None, 0).at(0), wall);
    assert_eq!(
        TrustedClock::start(None, wall - 86_400, Some(wall), 0).at(0),
        wall
    );
}

#[test]
fn uninstall_resets_orphaned_loopback_dns_to_automatic() {
    // State was lost; Wi-Fi still points at 127.0.0.1 after the daemon is gone.
    let f = Fake::default();
    f.dns
        .lock()
        .unwrap()
        .insert("Wi-Fi".into(), vec!["127.0.0.1".into()]);
    let dir = std::env::temp_dir().join(format!("dbreg-orphan-{}", std::process::id()));
    assert_eq!(restore_from_disk(&f, &dir, &dir.join("hosts")), 0);
    assert!(f.dns.lock().unwrap()["Wi-Fi"].is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn crash_restore_does_not_overwrite_original_dns() {
    // Before the crash: Wi-Fi used 8.8.8.8; the daemon set 127.0.0.1 and died.
    let f = Fake::default();
    f.dns
        .lock()
        .unwrap()
        .insert("Wi-Fi".into(), vec!["127.0.0.1".into()]);
    let mut b = DnsBackup::default();
    b.originals.insert("Wi-Fi".into(), vec!["8.8.8.8".into()]);
    b.overridden = true;
    assert_override(&f, &mut b, |_| {});
    assert_eq!(b.originals["Wi-Fi"], vec!["8.8.8.8"]);
    restore(&f, &mut b);
    assert_eq!(f.dns.lock().unwrap()["Wi-Fi"], vec!["8.8.8.8"]);
}

#[test]
fn unreadable_hosts_file_is_never_wiped() {
    // A Latin-1 comment made read_to_string fail, which used to read as ""
    // and rewrote /etc/hosts with only our section.
    let p = std::env::temp_dir().join(format!("dbreg-hosts-{}", std::process::id()));
    std::fs::write(&p, b"127.0.0.1 localhost # caf\xe9\n").unwrap();
    let f = Fake::default();
    assert!(hosts::apply(&f, &p, &["x.com".to_string()].into()).is_err());
    assert!(f.files.lock().unwrap().is_empty());
    let _ = std::fs::remove_file(&p);
}

#[test]
fn settings_rejected_while_total_deactivation_is_pending() {
    let mut e = total_engine(|_| {});
    e.request_deactivation(&at(0, date(1, 1), 0)).unwrap();
    assert!(e.update_settings(Settings::default()).is_err());
    assert!(e.set_protection(true, Mode::Suave).is_err());
}

#[test]
fn deactivation_completes_even_if_daemon_was_down_past_deadline() {
    let mut e = total_engine(|_| {});
    e.request_deactivation(&at(0, date(1, 1), 0)).unwrap();
    assert!(e.tick(&at(400_000, date(1, 5), 345_600)));
    assert!(!e.state.protection.on);
}

#[test]
fn default_install_starts_off_in_suave() {
    let e = Engine::new(Settings::default(), EngineState::default(), History::new());
    assert_eq!(e.state.protection, Protection::default());
    assert_eq!(e.state.protection.mode, Mode::Suave);
    assert!(!e.is_blocked("instagram", &at(0, date(1, 1), 0)));
}
