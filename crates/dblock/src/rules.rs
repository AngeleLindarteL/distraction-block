//! Pure rule engine (state machine): protection modes, limits, usage tracking,
//! escalating unlocks and day rollover. No I/O; time is always injected through [`Clock`].

use crate::catalog::{builtin_networks, custom_network, DomainIndex, Network};
use crate::ipc::{
    DaemonMode, DayNetUsage, HistoryDay, HistoryResponse, Mode, NetState, NetworkStatus,
    Protection, Status,
};
use crate::settings::{ladder_step, Settings};
use chrono::{Days, NaiveDate};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const HISTORY_DAYS: u64 = 90;
/// Total mode: delay between asking to turn protection off and it happening.
pub const DEACTIVATION_SECS: i64 = 24 * 3600;
/// Repeated blocked queries for the same network within this window count once.
pub const ATTEMPT_DEBOUNCE_SECS: i64 = 30;

/// Injected time: unix seconds plus the local calendar date at that instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    pub ts: i64,
    pub date: NaiveDate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum Override {
    Waiting { until: i64, grant_min: u32 },
    Unlocked { until: i64 },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineState {
    pub day: Option<NaiveDate>,
    pub unlocks_today: u32,
    pub overrides: BTreeMap<String, Override>,
    pub last_minute: BTreeMap<String, i64>,
    pub last_attempt: BTreeMap<String, i64>,
    pub protection: Protection,
}

/// date -> network -> usage.
pub type History = BTreeMap<NaiveDate, BTreeMap<String, DayNetUsage>>;

/// What the DNS layer should do with a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Not a social domain: forward unchanged.
    Forward,
    /// Social domain currently allowed: forward, cap TTLs. `record_ips_for` is
    /// the catalog domain whose answer IPs may later go into the pf table.
    ForwardSocial { record_ips_for: Option<String> },
    /// Sinkhole.
    Block,
}

#[derive(Debug, Clone)]
pub struct Engine {
    pub settings: Settings,
    pub state: EngineState,
    pub history: History,
    networks: Vec<Network>,
    index: DomainIndex,
    /// Length of a "minute" in seconds (60; tests shrink it).
    minute_secs: i64,
}

impl Engine {
    pub fn new(settings: Settings, state: EngineState, history: History) -> Self {
        let mut e = Self {
            settings: settings.normalized(),
            state,
            history,
            networks: Vec::new(),
            index: DomainIndex::default(),
            minute_secs: 60,
        };
        e.rebuild();
        e
    }

    /// Shrinks the length of a minute (dev/testing only).
    pub fn with_minute_secs(mut self, secs: i64) -> Self {
        self.minute_secs = secs.max(1);
        self
    }

    fn rebuild(&mut self) {
        let mut nets = builtin_networks();
        nets.push(custom_network(&self.settings.custom_domains));
        self.index = DomainIndex::new(&nets);
        self.networks = nets;
    }

    fn usage(&self, date: NaiveDate, id: &str) -> DayNetUsage {
        self.history
            .get(&date)
            .and_then(|m| m.get(id))
            .copied()
            .unwrap_or_default()
    }

    fn usage_mut(&mut self, date: NaiveDate, id: &str) -> &mut DayNetUsage {
        self.history
            .entry(date)
            .or_default()
            .entry(id.to_string())
            .or_default()
    }

    /// Handles a change of local day. Returns true if a rollover happened.
    pub fn ensure_day(&mut self, clock: &Clock) -> bool {
        match self.state.day {
            Some(d) if d == clock.date => false,
            prev => {
                self.state.day = Some(clock.date);
                if prev.is_some() {
                    self.state.unlocks_today = 0;
                    self.state.last_minute.clear();
                    self.state.last_attempt.clear();
                }
                if let Some(cutoff) = clock.date.checked_sub_days(Days::new(HISTORY_DAYS)) {
                    self.history.retain(|d, _| *d > cutoff);
                }
                true
            }
        }
    }

    /// Effective state of one network at `clock`.
    pub fn net_state(&self, id: &str, clock: &Clock) -> NetState {
        let ns = self.settings.network(id);
        let usage = self.usage(clock.date, id).minutes;
        let remaining = ns.daily_limit_min.saturating_sub(usage);
        if !ns.managed || !self.state.protection.on {
            return NetState::Allowed {
                remaining_free_min: remaining,
            };
        }
        match self.state.overrides.get(id) {
            Some(Override::Unlocked { until }) if *until > clock.ts => {
                return NetState::Unlocked { until: *until }
            }
            Some(Override::Waiting { until, grant_min }) => {
                return NetState::Waiting {
                    until: *until,
                    grant_min: *grant_min,
                }
            }
            _ => {}
        }
        if usage < ns.daily_limit_min {
            NetState::Allowed {
                remaining_free_min: remaining,
            }
        } else {
            NetState::Blocked
        }
    }

    pub fn is_blocked(&self, id: &str, clock: &Clock) -> bool {
        matches!(
            self.net_state(id, clock),
            NetState::Blocked | NetState::Waiting { .. }
        )
    }

    /// Shared-domain rule: blocked only if every owning network is blocked.
    fn owners_blocked(&self, owners: &BTreeSet<String>, clock: &Clock) -> bool {
        !owners.is_empty() && owners.iter().all(|o| self.is_blocked(o, clock))
    }

    /// Catalog domains currently blocked (for hosts / pf).
    pub fn blocked_domains(&self, clock: &Clock) -> BTreeSet<String> {
        self.index
            .domains()
            .filter(|(_, owners, _)| self.owners_blocked(owners, clock))
            .map(|(d, _, _)| d.clone())
            .collect()
    }

    /// Whether IPs recorded for catalog domain `domain` should be in the pf table.
    pub fn domain_ip_blocked(&self, domain: &str, clock: &Clock) -> bool {
        match self.index.lookup(domain) {
            Some(m) if m.dedicated_ips && m.domain == domain => {
                self.owners_blocked(&m.owners, clock)
            }
            _ => false,
        }
    }

    /// Classifies a DNS query and records usage / blocked attempts.
    /// Returns the verdict and whether persisted data changed.
    pub fn on_query(&mut self, name: &str, clock: &Clock) -> (Verdict, bool) {
        let rolled = self.ensure_day(clock);
        let Some(m) = self.index.lookup(name) else {
            return (Verdict::Forward, rolled);
        };
        let unique = (m.owners.len() == 1)
            .then(|| m.owners.iter().next().cloned())
            .flatten();
        if self.owners_blocked(&m.owners, clock) {
            let mut dirty = rolled;
            if let Some(id) = unique {
                let last = self.state.last_attempt.get(&id).copied();
                if last.is_none_or(|t| clock.ts - t >= ATTEMPT_DEBOUNCE_SECS) {
                    self.state.last_attempt.insert(id.clone(), clock.ts);
                    self.usage_mut(clock.date, &id).blocked_attempts += 1;
                    dirty = true;
                }
            }
            return (Verdict::Block, dirty);
        }
        let mut dirty = rolled;
        if let Some(id) = unique {
            let managed = self.settings.network(&id).managed;
            if managed && !self.is_blocked(&id, clock) {
                let minute = clock.ts.div_euclid(self.minute_secs);
                if self.state.last_minute.get(&id) != Some(&minute) {
                    self.state.last_minute.insert(id.clone(), minute);
                    self.usage_mut(clock.date, &id).minutes += 1;
                    dirty = true;
                }
            }
        }
        let record = m.dedicated_ips.then_some(m.domain);
        (
            Verdict::ForwardSocial {
                record_ips_for: record,
            },
            dirty,
        )
    }

    /// Advances time-based transitions. Returns true when anything changed.
    pub fn tick(&mut self, clock: &Clock) -> bool {
        let mut changed = self.ensure_day(clock);
        if self
            .state
            .protection
            .deactivation_at
            .is_some_and(|at| at <= clock.ts)
        {
            self.turn_off();
            changed = true;
        }
        let mut granted = 0;
        for ov in self.state.overrides.values_mut() {
            if let Override::Waiting { until, grant_min } = *ov {
                if until <= clock.ts {
                    *ov = Override::Unlocked {
                        until: clock.ts + grant_min as i64 * self.minute_secs,
                    };
                    granted += 1;
                    changed = true;
                }
            }
        }
        self.state.unlocks_today += granted;
        let before = self.state.overrides.len();
        self.state
            .overrides
            .retain(|_, ov| !matches!(ov, Override::Unlocked { until } if *until <= clock.ts));
        changed |= before != self.state.overrides.len();
        changed
    }

    pub fn next_step_min(&self) -> u32 {
        ladder_step(&self.settings.ladder, self.state.unlocks_today)
    }

    pub fn request_unlock(&mut self, id: &str, clock: &Clock) -> Result<(), String> {
        self.ensure_day(clock);
        if !self.networks.iter().any(|n| n.id == id) {
            return Err("Red desconocida".into());
        }
        if self.state.protection.mode != Mode::Total {
            return Err("El desbloqueo con espera solo existe en el modo Total".into());
        }
        match self.net_state(id, clock) {
            NetState::Blocked => {}
            NetState::Waiting { .. } => return Err("Ya hay una espera en curso".into()),
            NetState::Unlocked { .. } => return Err("Esta red ya está desbloqueada".into()),
            NetState::Allowed { .. } => return Err("Esta red no está bloqueada".into()),
        }
        if self
            .state
            .overrides
            .values()
            .any(|o| matches!(o, Override::Waiting { .. }))
        {
            return Err("Solo puede haber una espera a la vez".into());
        }
        let wait = self.next_step_min();
        self.state.overrides.insert(
            id.to_string(),
            Override::Waiting {
                until: clock.ts + wait as i64 * self.minute_secs,
                grant_min: wait,
            },
        );
        Ok(())
    }

    /// Cancels the current wait, if any. Does not consume a ladder step.
    pub fn cancel_unlock(&mut self) -> bool {
        let before = self.state.overrides.len();
        self.state
            .overrides
            .retain(|_, o| !matches!(o, Override::Waiting { .. }));
        before != self.state.overrides.len()
    }

    /// Replaces settings. Only allowed while protection is off.
    pub fn update_settings(&mut self, requested: Settings) -> Result<(), String> {
        if self.state.protection.on {
            return Err(self.locked_reason().into());
        }
        self.settings = requested.normalized();
        self.rebuild();
        Ok(())
    }

    fn locked_reason(&self) -> &'static str {
        match self.state.protection.mode {
            Mode::Suave => "Desactiva el bloqueo para editar",
            Mode::Total => "Solicita la desactivación (24 h) para editar",
        }
    }

    fn turn_off(&mut self) {
        self.state.protection.on = false;
        self.state.protection.deactivation_at = None;
        self.state.overrides.clear();
    }

    /// Turns protection on in `mode`, or off (Suave only). The mode can only
    /// change while protection is off.
    pub fn set_protection(&mut self, on: bool, mode: Mode) -> Result<(), String> {
        let p = self.state.protection;
        match (p.on, on) {
            (false, true) => {
                self.state.protection = Protection {
                    on: true,
                    mode,
                    deactivation_at: None,
                };
                Ok(())
            }
            (true, true) if p.mode == mode => Ok(()),
            (true, true) => Err("El modo solo se cambia con el bloqueo desactivado".into()),
            (true, false) if p.mode == Mode::Total => {
                Err("En modo Total hay que solicitar la desactivación (24 h)".into())
            }
            (true, false) => {
                self.turn_off();
                Ok(())
            }
            (false, false) => Ok(()),
        }
    }

    /// Total mode: protection turns off `DEACTIVATION_SECS` from now.
    pub fn request_deactivation(&mut self, clock: &Clock) -> Result<(), String> {
        let p = self.state.protection;
        if !p.on || p.mode != Mode::Total {
            return Err("Solo hace falta solicitar la desactivación en modo Total".into());
        }
        if p.deactivation_at.is_some() {
            return Err("La desactivación ya está solicitada".into());
        }
        self.state.protection.deactivation_at = Some(clock.ts + DEACTIVATION_SECS);
        Ok(())
    }

    pub fn cancel_deactivation(&mut self) -> bool {
        self.state.protection.deactivation_at.take().is_some()
    }

    pub fn status(
        &self,
        clock: &Clock,
        mode: DaemonMode,
        dns: bool,
        pf: bool,
        hosts: bool,
    ) -> Status {
        let networks = self
            .networks
            .iter()
            .map(|n| {
                let ns = self.settings.network(&n.id);
                let u = self.usage(clock.date, &n.id);
                NetworkStatus {
                    id: n.id.clone(),
                    name: n.name.clone(),
                    color: n.color.clone(),
                    managed: ns.managed,
                    state: self.net_state(&n.id, clock),
                    usage_today_min: u.minutes,
                    limit_min: ns.daily_limit_min,
                    blocked_attempts_today: u.blocked_attempts,
                    domains: n.domains.clone(),
                }
            })
            .collect();
        Status {
            now: clock.ts,
            networks,
            next_ladder_step_min: self.next_step_min(),
            ladder_preview: (0..(self.state.unlocks_today + 3).max(5))
                .map(|i| ladder_step(&self.settings.ladder, i))
                .collect(),
            unlocks_today: self.state.unlocks_today,
            protection: self.state.protection,
            settings: self.settings.clone(),
            mode,
            dns_layer_active: dns,
            pf_layer_active: pf,
            hosts_layer_active: hosts,
        }
    }

    pub fn history(&self, days: u32, clock: &Clock) -> HistoryResponse {
        let days = days.clamp(1, HISTORY_DAYS as u32);
        let out = (0..days)
            .rev()
            .filter_map(|i| clock.date.checked_sub_days(Days::new(i as u64)))
            .map(|d| HistoryDay {
                date: d.format("%Y-%m-%d").to_string(),
                networks: self.history.get(&d).cloned().unwrap_or_default(),
            })
            .collect();
        HistoryResponse { days: out }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 3, d).unwrap()
    }
    fn clk(ts: i64, d: u32) -> Clock {
        Clock { ts, date: day(d) }
    }
    fn engine_with(f: impl FnOnce(&mut Settings)) -> Engine {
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
        let mut e = Engine::new(s, state, History::new());
        e.ensure_day(&clk(0, 1));
        e
    }

    #[test]
    fn default_limit_zero_blocks() {
        let mut e = engine_with(|_| {});
        let c = clk(100, 1);
        assert_eq!(e.on_query("instagram.com", &c).0, Verdict::Block);
        assert_eq!(e.on_query("sub.cdninstagram.com.", &c).0, Verdict::Block);
        assert_eq!(e.on_query("example.com", &c).0, Verdict::Forward);
        assert_eq!(e.usage(day(1), "instagram").blocked_attempts, 1);
        // debounced
        e.on_query("instagram.com", &clk(110, 1));
        assert_eq!(e.usage(day(1), "instagram").blocked_attempts, 1);
        e.on_query("instagram.com", &clk(200, 1));
        assert_eq!(e.usage(day(1), "instagram").blocked_attempts, 2);
    }

    #[test]
    fn shared_domain_blocked_only_if_all_owners_blocked() {
        let mut e = engine_with(|s| {
            s.networks.get_mut("facebook").unwrap().daily_limit_min = 30;
        });
        let c = clk(100, 1);
        // Instagram & Threads blocked, Facebook allowed => fbcdn allowed.
        assert!(matches!(
            e.on_query("scontent.fbcdn.net", &c).0,
            Verdict::ForwardSocial { .. }
        ));
        // Shared domain does not count usage for anyone.
        assert_eq!(e.usage(day(1), "facebook").minutes, 0);
        assert!(!e.blocked_domains(&c).contains("fbcdn.net"));
        assert!(e.blocked_domains(&c).contains("instagram.com"));
        // Unmanaged owner => never blocked.
        let mut e2 = engine_with(|s| {
            s.networks.get_mut("threads").unwrap().managed = false;
        });
        assert!(!e2.blocked_domains(&c).contains("fbcdn.net"));
        assert!(matches!(
            e2.on_query("threads.net", &c).0,
            Verdict::ForwardSocial { .. }
        ));
        // All blocked => blocked.
        let e3 = engine_with(|_| {});
        assert!(e3.blocked_domains(&c).contains("fbcdn.net"));
        assert!(e3.domain_ip_blocked("fbcdn.net", &c));
        assert!(!e3.domain_ip_blocked("youtube.com", &c));
    }

    #[test]
    fn usage_counts_minutes_until_limit() {
        let mut e = engine_with(|s| {
            s.networks.get_mut("reddit").unwrap().daily_limit_min = 2;
        });
        let base = 60 * 1000;
        let (v, _) = e.on_query("www.reddit.com", &clk(base, 1));
        assert_eq!(
            v,
            Verdict::ForwardSocial {
                record_ips_for: None
            }
        );
        e.on_query("www.reddit.com", &clk(base + 30, 1)); // same minute
        assert_eq!(e.usage(day(1), "reddit").minutes, 1);
        assert_eq!(
            e.net_state("reddit", &clk(base + 61, 1)),
            NetState::Allowed {
                remaining_free_min: 1
            }
        );
        e.on_query("reddit.com", &clk(base + 61, 1));
        assert_eq!(e.usage(day(1), "reddit").minutes, 2);
        assert_eq!(e.net_state("reddit", &clk(base + 62, 1)), NetState::Blocked);
        assert_eq!(
            e.on_query("reddit.com", &clk(base + 130, 1)).0,
            Verdict::Block
        );
        assert_eq!(e.usage(day(1), "reddit").minutes, 2);
    }

    #[test]
    fn unmanaged_network_is_not_tracked() {
        let mut e = engine_with(|s| s.networks.get_mut("reddit").unwrap().managed = false);
        assert!(matches!(
            e.on_query("reddit.com", &clk(0, 1)).0,
            Verdict::ForwardSocial { .. }
        ));
        assert_eq!(e.usage(day(1), "reddit").minutes, 0);
    }

    #[test]
    fn ladder_preview_grows_with_unlocks() {
        let mut e = engine_with(|_| {});
        let st = |e: &Engine| e.status(&clk(0, 1), DaemonMode::Dev, false, false, false);
        assert_eq!(st(&e).ladder_preview, vec![5, 15, 30, 60, 120]);
        e.state.unlocks_today = 3;
        assert_eq!(st(&e).ladder_preview.len(), 6);
    }

    #[test]
    fn dedicated_ip_recording_only_for_flagged_domains() {
        let mut e = engine_with(|s| {
            s.networks.get_mut("youtube").unwrap().daily_limit_min = 60;
        });
        let c = clk(10, 1);
        assert_eq!(
            e.on_query("r1.googlevideo.com", &c).0,
            Verdict::ForwardSocial {
                record_ips_for: Some("googlevideo.com".into())
            }
        );
        assert_eq!(
            e.on_query("www.youtube.com", &c).0,
            Verdict::ForwardSocial {
                record_ips_for: None
            }
        );
    }

    #[test]
    fn waiting_unlocked_blocked_cycle_and_ladder() {
        let mut e = engine_with(|_| {});
        let t0 = 1_000;
        assert_eq!(e.next_step_min(), 5);
        e.request_unlock("instagram", &clk(t0, 1)).unwrap();
        assert_eq!(
            e.net_state("instagram", &clk(t0 + 1, 1)),
            NetState::Waiting {
                until: t0 + 300,
                grant_min: 5
            }
        );
        assert!(e.is_blocked("instagram", &clk(t0 + 1, 1)));
        // single waiting rule
        assert!(e.request_unlock("tiktok", &clk(t0 + 2, 1)).is_err());
        assert!(!e.tick(&clk(t0 + 299, 1)));
        assert!(e.tick(&clk(t0 + 300, 1)));
        assert_eq!(
            e.net_state("instagram", &clk(t0 + 301, 1)),
            NetState::Unlocked { until: t0 + 600 }
        );
        assert_eq!(e.state.unlocks_today, 1);
        assert_eq!(e.next_step_min(), 15);
        assert!(matches!(
            e.on_query("instagram.com", &clk(t0 + 302, 1)).0,
            Verdict::ForwardSocial { .. }
        ));
        // another network can wait while one is unlocked
        e.request_unlock("tiktok", &clk(t0 + 303, 1)).unwrap();
        assert!(e.tick(&clk(t0 + 600, 1)));
        assert_eq!(
            e.net_state("instagram", &clk(t0 + 600, 1)),
            NetState::Blocked
        );
        e.tick(&clk(t0 + 303 + 900, 1));
        assert_eq!(e.state.unlocks_today, 2);
        assert_eq!(e.next_step_min(), 30);
    }

    #[test]
    fn ladder_doubles_past_end() {
        let mut e = engine_with(|s| s.ladder = vec![1, 2]);
        let mut t = 0;
        let mut waits = vec![];
        for _ in 0..4 {
            waits.push(e.next_step_min());
            e.request_unlock("x", &clk(t, 1)).unwrap();
            t += e.next_step_min() as i64 * 60;
            e.tick(&clk(t, 1));
            t += 10_000;
            e.tick(&clk(t, 1));
        }
        assert_eq!(waits, vec![1, 2, 4, 8]);
    }

    #[test]
    fn cancel_does_not_consume_step() {
        let mut e = engine_with(|_| {});
        e.request_unlock("instagram", &clk(0, 1)).unwrap();
        assert!(e.cancel_unlock());
        assert_eq!(e.net_state("instagram", &clk(1, 1)), NetState::Blocked);
        assert_eq!(e.state.unlocks_today, 0);
        assert_eq!(e.next_step_min(), 5);
        assert!(!e.cancel_unlock());
    }

    #[test]
    fn unlock_rejected_when_not_blocked() {
        let mut e = engine_with(|s| {
            s.networks.get_mut("reddit").unwrap().daily_limit_min = 10;
            s.networks.get_mut("tumblr").unwrap().managed = false;
        });
        assert!(e.request_unlock("reddit", &clk(0, 1)).is_err());
        assert!(e.request_unlock("tumblr", &clk(0, 1)).is_err());
        assert!(e.request_unlock("nope", &clk(0, 1)).is_err());
    }

    #[test]
    fn midnight_rollover_resets_counters_and_keeps_overrides() {
        let mut e = engine_with(|s| {
            s.networks.get_mut("reddit").unwrap().daily_limit_min = 1;
        });
        e.on_query("reddit.com", &clk(60, 1));
        assert_eq!(e.net_state("reddit", &clk(120, 1)), NetState::Blocked);
        e.request_unlock("instagram", &clk(100, 1)).unwrap();
        e.tick(&clk(400, 1));
        assert_eq!(e.state.unlocks_today, 1);
        // Request a wait that spans midnight.
        e.request_unlock("tiktok", &clk(600, 1)).unwrap();

        // Next day
        let c2 = clk(1_000, 2);
        assert!(e.tick(&c2));
        assert_eq!(e.state.unlocks_today, 0);
        assert_eq!(
            e.net_state("reddit", &c2),
            NetState::Allowed {
                remaining_free_min: 1
            }
        );
        // Waiting kept across midnight
        assert!(e.state.overrides.contains_key("tiktok"));
        // History kept
        assert_eq!(e.history(2, &c2).days[0].networks["reddit"].minutes, 1);
        assert_eq!(e.history(2, &c2).days.len(), 2);
    }

    #[test]
    fn expired_unlock_reads_as_blocked_even_before_tick() {
        let mut e = engine_with(|_| {});
        e.request_unlock("instagram", &clk(0, 1)).unwrap();
        e.tick(&clk(300, 1));
        assert!(matches!(
            e.net_state("instagram", &clk(599, 1)),
            NetState::Unlocked { .. }
        ));
        assert_eq!(e.net_state("instagram", &clk(600, 1)), NetState::Blocked);
        assert_eq!(e.net_state("instagram", &clk(601, 1)), NetState::Blocked);
    }

    #[test]
    fn unlocked_survives_midnight_until_expiry() {
        let mut e = engine_with(|_| {});
        e.request_unlock("instagram", &clk(0, 1)).unwrap();
        e.tick(&clk(300, 1));
        e.tick(&clk(310, 2));
        assert_eq!(
            e.net_state("instagram", &clk(310, 2)),
            NetState::Unlocked { until: 600 }
        );
        e.tick(&clk(600, 2));
        assert_eq!(e.net_state("instagram", &clk(600, 2)), NetState::Blocked);
    }

    #[test]
    fn settings_locked_while_on_and_editable_when_off() {
        let mut e = engine_with(|_| {});
        let mut req = e.settings.clone();
        req.custom_domains = vec!["news.example.org".into()];
        assert_eq!(
            e.update_settings(req.clone()),
            Err("Solicita la desactivación (24 h) para editar".into())
        );
        e.state.protection.mode = Mode::Suave;
        assert_eq!(
            e.update_settings(req.clone()),
            Err("Desactiva el bloqueo para editar".into())
        );
        e.set_protection(false, Mode::Suave).unwrap();
        e.update_settings(req).unwrap();
        e.set_protection(true, Mode::Suave).unwrap();
        assert_eq!(
            e.on_query("a.news.example.org", &clk(0, 1)).0,
            Verdict::Block
        );
    }

    #[test]
    fn off_blocks_nothing_but_still_tracks_usage() {
        let mut e = engine_with(|_| {});
        e.state.protection = Protection::default();
        let c = clk(60, 1);
        assert!(matches!(
            e.on_query("instagram.com", &c).0,
            Verdict::ForwardSocial { .. }
        ));
        assert_eq!(e.usage(day(1), "instagram").minutes, 1);
        assert!(e.blocked_domains(&c).is_empty());
        assert!(e.request_unlock("instagram", &c).is_err());
    }

    #[test]
    fn suave_switch_is_instant_and_has_no_ladder() {
        let mut e = engine_with(|_| {});
        e.state.protection = Protection::default();
        e.set_protection(true, Mode::Suave).unwrap();
        assert!(e.is_blocked("instagram", &clk(0, 1)));
        assert_eq!(
            e.request_unlock("instagram", &clk(0, 1)),
            Err("El desbloqueo con espera solo existe en el modo Total".into())
        );
        assert!(
            e.set_protection(true, Mode::Total).is_err(),
            "mode change while on"
        );
        assert!(e.request_deactivation(&clk(0, 1)).is_err());
        e.set_protection(false, Mode::Suave).unwrap();
        assert!(!e.is_blocked("instagram", &clk(0, 1)));
        assert!(e.set_protection(false, Mode::Total).is_ok());
        assert!(!e.state.protection.on);
    }

    #[test]
    fn total_requires_24h_deactivation() {
        assert_eq!(DEACTIVATION_SECS, 86_400);
        let mut e = engine_with(|_| {});
        assert_eq!(
            e.set_protection(false, Mode::Total),
            Err("En modo Total hay que solicitar la desactivación (24 h)".into())
        );
        assert!(e.set_protection(true, Mode::Total).is_ok());
        e.request_unlock("instagram", &clk(0, 1)).unwrap();
        e.request_deactivation(&clk(100, 1)).unwrap();
        assert!(e.request_deactivation(&clk(101, 1)).is_err());
        assert_eq!(
            e.state.protection.deactivation_at,
            Some(100 + DEACTIVATION_SECS)
        );
        // Still on (and locked) during the wait.
        assert!(e.update_settings(e.settings.clone()).is_err());
        e.tick(&clk(100 + DEACTIVATION_SECS - 1, 2));
        assert!(e.state.protection.on);
        assert!(e.tick(&clk(100 + DEACTIVATION_SECS, 2)));
        assert!(!e.state.protection.on);
        assert_eq!(e.state.protection.deactivation_at, None);
        assert!(e.state.overrides.is_empty());
    }

    #[test]
    fn cancel_deactivation_keeps_protection() {
        let mut e = engine_with(|_| {});
        assert!(!e.cancel_deactivation());
        e.request_deactivation(&clk(0, 1)).unwrap();
        assert!(e.cancel_deactivation());
        e.tick(&clk(DEACTIVATION_SECS + 1, 2));
        assert!(e.state.protection.on);
    }

    #[test]
    fn history_prunes_after_90_days() {
        let mut e = engine_with(|s| {
            s.networks.get_mut("reddit").unwrap().daily_limit_min = 30;
        });
        e.on_query("reddit.com", &clk(0, 1));
        let later = Clock {
            ts: 100 * 86_400,
            date: day(1).checked_add_days(Days::new(100)).unwrap(),
        };
        e.tick(&later);
        assert!(e.history.is_empty());
    }
}
