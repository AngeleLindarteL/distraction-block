//! User settings (what is blocked and how unlocking escalates).

use crate::catalog::{builtin_networks, normalize_domain, CUSTOM_NETWORK_ID};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_LADDER: [u32; 4] = [5, 15, 30, 60];
/// Daily free allowance range: 0..=LIMIT_MAX_MIN in LIMIT_STEP_MIN steps.
pub const LIMIT_MAX_MIN: u32 = 240;
pub const LIMIT_STEP_MIN: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSettings {
    pub managed: bool,
    /// Free minutes per day. 0 = always blocked.
    pub daily_limit_min: u32,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            managed: true,
            daily_limit_min: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub networks: BTreeMap<String, NetworkSettings>,
    /// Unlock wait ladder in minutes; continues doubling after the last step.
    pub ladder: Vec<u32>,
    pub custom_domains: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        let mut networks: BTreeMap<String, NetworkSettings> = builtin_networks()
            .into_iter()
            .map(|n| (n.id, NetworkSettings::default()))
            .collect();
        networks.insert(CUSTOM_NETWORK_ID.into(), NetworkSettings::default());
        Self {
            networks,
            ladder: DEFAULT_LADDER.to_vec(),
            custom_domains: Vec::new(),
        }
    }
}

impl Settings {
    /// Fills missing networks with defaults, normalizes domains and the ladder.
    pub fn normalized(mut self) -> Self {
        for n in builtin_networks() {
            self.networks.entry(n.id).or_default();
        }
        self.networks.entry(CUSTOM_NETWORK_ID.into()).or_default();
        let known: Vec<String> = builtin_networks().into_iter().map(|n| n.id).collect();
        self.networks
            .retain(|k, _| k == CUSTOM_NETWORK_ID || known.contains(k));
        for ns in self.networks.values_mut() {
            ns.daily_limit_min = ns.daily_limit_min.min(LIMIT_MAX_MIN);
        }
        let mut domains: Vec<String> = self
            .custom_domains
            .iter()
            .filter_map(|d| normalize_domain(d))
            .collect();
        domains.sort();
        domains.dedup();
        self.custom_domains = domains;
        self.ladder.retain(|m| *m > 0);
        for m in self.ladder.iter_mut() {
            *m = (*m).min(24 * 60);
        }
        if self.ladder.is_empty() {
            self.ladder = DEFAULT_LADDER.to_vec();
        }
        self
    }

    pub fn network(&self, id: &str) -> NetworkSettings {
        self.networks.get(id).copied().unwrap_or_default()
    }
}

/// Wait (and grant) minutes for the unlock at global step `index` (0-based).
pub fn ladder_step(ladder: &[u32], index: u32) -> u32 {
    if ladder.is_empty() {
        return ladder_step(&DEFAULT_LADDER, index);
    }
    let i = index as usize;
    if i < ladder.len() {
        return ladder[i];
    }
    let last = *ladder.last().unwrap_or(&60);
    let extra = (i - ladder.len() + 1).min(31) as u32;
    last.saturating_mul(1u32 << extra)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ladder_progression_doubles_after_last() {
        let l = DEFAULT_LADDER;
        let steps: Vec<u32> = (0..7).map(|i| ladder_step(&l, i)).collect();
        assert_eq!(steps, vec![5, 15, 30, 60, 120, 240, 480]);
        assert_eq!(ladder_step(&[2], 0), 2);
        assert_eq!(ladder_step(&[2], 2), 8);
        assert_eq!(ladder_step(&[], 0), 5);
        // Never overflows: saturates.
        assert_eq!(ladder_step(&l, 1000), u32::MAX);
        assert_eq!(ladder_step(&[3], 31), u32::MAX);
    }

    #[test]
    fn normalize_clamps_and_cleans() {
        let mut s = Settings {
            ladder: vec![0, 5, 1000, 2000],
            custom_domains: vec!["B.com".into(), "b.com".into(), "bad".into()],
            ..Default::default()
        };
        s.networks.get_mut("x").unwrap().daily_limit_min = 240;
        s.networks.get_mut("reddit").unwrap().daily_limit_min = 2000;
        s.networks
            .insert("unknown".into(), NetworkSettings::default());
        let n = s.normalized();
        assert_eq!(n.ladder, vec![5, 1000, 1440]);
        assert_eq!(n.custom_domains, vec!["b.com"]);
        assert_eq!(n.network("x").daily_limit_min, 240);
        assert_eq!(n.network("reddit").daily_limit_min, 240);
        assert!(!n.networks.contains_key("unknown"));
        assert_eq!(
            Settings {
                ladder: vec![0],
                ..Default::default()
            }
            .normalized()
            .ladder,
            DEFAULT_LADDER.to_vec()
        );
    }
}
