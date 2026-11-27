//! Named regression cases for edge cases and bugs found during development.

use chrono::{Days, NaiveDate};
use dblock::catalog::DomainIndex;
use dblock::dns::{cap_ttls, sinkhole, SOCIAL_TTL_CAP};
use dblock::enforce::dnsconfig::{assert_override, restore, DnsBackup};
use dblock::enforce::fake::Fake;
use dblock::enforce::hosts;
use dblock::ipc::{Mode, NetState, Protection};
use dblock::rules::{Clock, Engine, EngineState, History, Verdict};
use dblock::settings::Settings;
use hickory_proto::op::{Message, MessageType, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::str::FromStr;

fn date(m: u32, d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, m, d).unwrap()
}

fn engine(f: impl FnOnce(&mut Settings)) -> Engine {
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
    // Europe/Madrid 2026-03-29: local day lasts 23h.
    let mut e = engine(|s| s.networks.get_mut("reddit").unwrap().daily_limit_min = 5);
    let start = 1_774_738_800; // 2026-03-29 00:00 CET
    e.tick(&Clock {
        ts: start,
        date: date(3, 29),
    });
    e.on_query(
        "reddit.com",
        &Clock {
            ts: start + 60,
            date: date(3, 29),
        },
    );
    // 23h later is already the next local day.
    let next = Clock {
        ts: start + 23 * 3600,
        date: date(3, 30),
    };
    assert!(e.tick(&next));
    assert_eq!(e.history(2, &next).days[0].networks["reddit"].minutes, 1);
    assert!(!e.tick(&Clock {
        ts: next.ts + 3600,
        date: date(3, 30)
    }));
}

#[test]
fn dst_fall_back_day_of_25h_does_not_double_rollover() {
    let mut e = engine(|_| {});
    let start = 1_792_879_200; // 2026-10-25 00:00 CEST
    e.tick(&Clock {
        ts: start,
        date: date(10, 25),
    });
    e.request_unlock(
        "instagram",
        &Clock {
            ts: start + 10,
            date: date(10, 25),
        },
    )
    .unwrap();
    e.tick(&Clock {
        ts: start + 400,
        date: date(10, 25),
    });
    assert_eq!(e.state.unlocks_today, 1);
    // Hour 24 of a 25h day is still the same date: counter must survive.
    e.tick(&Clock {
        ts: start + 24 * 3600 + 60,
        date: date(10, 25),
    });
    assert_eq!(e.state.unlocks_today, 1);
    assert_eq!(e.state.day, Some(date(10, 25)));
}

#[test]
fn shared_fbcdn_blocked_only_when_facebook_instagram_threads_all_blocked() {
    let c = Clock {
        ts: 0,
        date: date(1, 1),
    };
    let mut e = engine(|s| s.networks.get_mut("threads").unwrap().daily_limit_min = 10);
    assert!(matches!(
        e.on_query("static.xx.fbcdn.net", &c).0,
        Verdict::ForwardSocial { .. }
    ));
    assert_eq!(
        e.state.last_minute.len(),
        0,
        "shared domain must not count usage"
    );
    let mut e = engine(|_| {});
    assert_eq!(e.on_query("static.xx.fbcdn.net", &c).0, Verdict::Block);
    let idx = DomainIndex::new(&dblock::catalog::builtin_networks());
    assert_eq!(idx.lookup("fbcdn.net").unwrap().owners.len(), 3);
}

#[test]
fn waiting_turns_unlocked_exactly_at_boundary_second() {
    let mut e = engine(|_| {});
    let d = date(1, 1);
    e.request_unlock("x", &Clock { ts: 1000, date: d }).unwrap();
    assert!(!e.tick(&Clock { ts: 1299, date: d }));
    assert!(matches!(
        e.net_state("x", &Clock { ts: 1299, date: d }),
        NetState::Waiting { .. }
    ));
    assert!(e.tick(&Clock { ts: 1300, date: d }));
    assert_eq!(
        e.net_state("x", &Clock { ts: 1300, date: d }),
        NetState::Unlocked { until: 1600 }
    );
    assert!(e.tick(&Clock { ts: 1600, date: d }));
    assert_eq!(
        e.net_state("x", &Clock { ts: 1600, date: d }),
        NetState::Blocked
    );
}

#[test]
fn ttl_capping_social_answers_and_ip_extraction() {
    let mut m = Message::new();
    m.set_message_type(MessageType::Response);
    let name = Name::from_str("instagram.com.").unwrap();
    m.add_answer(Record::from_rdata(
        name.clone(),
        3600,
        RData::A(A::from(Ipv4Addr::new(1, 2, 3, 4))),
    ));
    m.add_answer(Record::from_rdata(
        name,
        5,
        RData::A(A::from(Ipv4Addr::new(5, 6, 7, 8))),
    ));
    let ips = cap_ttls(&mut m, SOCIAL_TTL_CAP);
    assert_eq!(ips.len(), 2);
    assert_eq!(m.answers()[0].ttl(), 30);
    assert_eq!(m.answers()[1].ttl(), 5);
}

#[test]
fn sinkhole_https_query_is_empty_noerror() {
    let mut q = Message::new();
    q.set_id(7);
    q.add_query(Query::query(
        Name::from_str("instagram.com.").unwrap(),
        RecordType::HTTPS,
    ));
    let r = Message::from_vec(&sinkhole(&q).unwrap()).unwrap();
    assert_eq!(r.id(), 7);
    assert!(r.answers().is_empty());
    assert_eq!(r.response_code(), hickory_proto::op::ResponseCode::NoError);
}

#[test]
fn crash_restore_does_not_overwrite_original_dns() {
    // Before crash: Wi-Fi used 8.8.8.8, daemon set it to 127.0.0.1 and died.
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
fn lost_state_with_dns_at_loopback_restores_to_automatic() {
    let f = Fake::default();
    f.dns
        .lock()
        .unwrap()
        .insert("Wi-Fi".into(), vec!["127.0.0.1".into()]);
    let mut b = DnsBackup::default();
    assert_override(&f, &mut b, |_| {});
    assert!(b.originals["Wi-Fi"].is_empty());
    restore(&f, &mut b);
    assert!(f.dns.lock().unwrap()["Wi-Fi"].is_empty());
}

#[test]
fn hosts_section_removal_restores_file_byte_for_byte() {
    let base =
        "##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n";
    let d: BTreeSet<String> = ["x.com".into(), "t.co".into()].into();
    assert_eq!(
        hosts::render(&hosts::render(base, &d), &BTreeSet::new()),
        base
    );
}

#[test]
fn history_keeps_exactly_90_days() {
    let mut e = engine(|s| s.networks.get_mut("reddit").unwrap().daily_limit_min = 60);
    let d0 = date(1, 1);
    e.on_query("reddit.com", &Clock { ts: 0, date: d0 });
    let d89 = d0.checked_add_days(Days::new(89)).unwrap();
    e.tick(&Clock { ts: 1, date: d89 });
    assert!(e.history.contains_key(&d0));
    let d90 = d0.checked_add_days(Days::new(90)).unwrap();
    e.tick(&Clock { ts: 2, date: d90 });
    assert!(!e.history.contains_key(&d0));
}

#[test]
fn settings_rejected_while_total_deactivation_is_pending() {
    let mut e = engine(|_| {});
    let c = Clock {
        ts: 0,
        date: date(1, 1),
    };
    e.request_deactivation(&c).unwrap();
    assert!(e.update_settings(Settings::default()).is_err());
    assert!(e.set_protection(true, Mode::Suave).is_err());
}

#[test]
fn deactivation_completes_even_if_daemon_was_down_past_deadline() {
    let mut e = engine(|_| {});
    e.request_deactivation(&Clock {
        ts: 0,
        date: date(1, 1),
    })
    .unwrap();
    // Next tick happens days later (machine asleep / daemon stopped).
    assert!(e.tick(&Clock {
        ts: 400_000,
        date: date(1, 5)
    }));
    assert!(!e.state.protection.on);
}

#[test]
fn default_install_starts_off_in_suave() {
    let e = Engine::new(Settings::default(), EngineState::default(), History::new());
    assert_eq!(e.state.protection, Protection::default());
    assert_eq!(e.state.protection.mode, Mode::Suave);
    assert!(!e.is_blocked(
        "instagram",
        &Clock {
            ts: 0,
            date: date(1, 1)
        }
    ));
}
