//! Built-in catalog of social networks and their domains, plus domain matching.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

/// Id of the user-defined network that holds custom domains.
pub const CUSTOM_NETWORK_ID: &str = "custom";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainEntry {
    pub domain: String,
    /// The domain resolves to IPs used only by this company, so those IPs may be
    /// put into the pf block table without collateral damage.
    pub dedicated_ips: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub id: String,
    pub name: String,
    pub color: String,
    pub domains: Vec<DomainEntry>,
}

fn net(id: &str, name: &str, color: &str, domains: &[(&str, bool)]) -> Network {
    Network {
        id: id.into(),
        name: name.into(),
        color: color.into(),
        domains: domains
            .iter()
            .map(|(d, dedicated)| DomainEntry {
                domain: (*d).into(),
                dedicated_ips: *dedicated,
            })
            .collect(),
    }
}

/// The built-in networks (without the custom one).
pub fn builtin_networks() -> Vec<Network> {
    vec![
        net(
            "instagram",
            "Instagram",
            "#E4405F",
            &[
                ("instagram.com", true),
                ("cdninstagram.com", true),
                ("ig.me", false),
                ("fbcdn.net", true),
            ],
        ),
        net(
            "facebook",
            "Facebook",
            "#0866FF",
            &[
                ("facebook.com", true),
                ("fb.com", false),
                ("facebook.net", false),
                ("fbsbx.com", false),
                ("messenger.com", false),
                ("fb.me", false),
                ("fbcdn.net", true),
            ],
        ),
        net(
            "threads",
            "Threads",
            "#6E6E73",
            &[
                ("threads.net", true),
                ("threads.com", true),
                ("fbcdn.net", true),
            ],
        ),
        net(
            "tiktok",
            "TikTok",
            "#25F4EE",
            &[
                ("tiktok.com", false),
                ("tiktokcdn.com", true),
                ("tiktokcdn-us.com", false),
                ("tiktokv.com", true),
                ("ttwstatic.com", false),
                ("musical.ly", false),
                ("byteoversea.com", false),
                ("ibytedtos.com", false),
            ],
        ),
        net(
            "x",
            "X",
            "#5B5B60",
            &[
                ("twitter.com", true),
                ("x.com", true),
                ("twimg.com", false),
                ("t.co", false),
            ],
        ),
        net(
            "reddit",
            "Reddit",
            "#FF4500",
            &[
                ("reddit.com", false),
                ("redd.it", false),
                ("redditmedia.com", false),
                ("redditstatic.com", false),
                ("reddituploads.com", false),
            ],
        ),
        net(
            "youtube",
            "YouTube",
            "#FF0000",
            &[
                ("youtube.com", false),
                ("youtu.be", false),
                ("ytimg.com", false),
                ("googlevideo.com", true),
                ("youtube-nocookie.com", false),
                ("youtubei.googleapis.com", false),
                ("yt3.ggpht.com", false),
            ],
        ),
        net(
            "snapchat",
            "Snapchat",
            "#E6D800",
            &[
                ("snapchat.com", false),
                ("sc-cdn.net", false),
                ("snapkit.com", false),
                ("snap-dev.net", false),
            ],
        ),
        net(
            "linkedin",
            "LinkedIn",
            "#0A66C2",
            &[("linkedin.com", false), ("licdn.com", false)],
        ),
        net(
            "pinterest",
            "Pinterest",
            "#BD081C",
            &[
                ("pinterest.com", false),
                ("pinimg.com", false),
                ("pin.it", false),
            ],
        ),
        net(
            "twitch",
            "Twitch",
            "#9146FF",
            &[
                ("twitch.tv", false),
                ("ttvnw.net", false),
                ("jtvnw.net", false),
            ],
        ),
        net(
            "bluesky",
            "Bluesky",
            "#1185FE",
            &[
                ("bsky.app", false),
                ("bsky.social", false),
                ("bsky.network", false),
            ],
        ),
        net("tumblr", "Tumblr", "#36465D", &[("tumblr.com", false)]),
    ]
}

/// Background of the app tile: brands with a black/white glyph get a dark tile.
pub fn tile_color(n: &Network) -> String {
    match n.id.as_str() {
        "x" | "threads" | "tiktok" => "#2a2a2e".into(),
        _ => n.color.clone(),
    }
}

/// Colour for chart bars and progress lines (readable on light and dark).
pub fn ink_color(n: &Network) -> String {
    match n.id.as_str() {
        "tiktok" => "#25c4d6".into(),
        "x" => "#8e8e93".into(),
        "threads" => "#636366".into(),
        _ => n.color.clone(),
    }
}

/// Builds the custom "Personalizado" network from user domains.
pub fn custom_network(domains: &[String]) -> Network {
    Network {
        id: CUSTOM_NETWORK_ID.into(),
        name: "Personalizado".into(),
        color: "#8E7A5A".into(),
        domains: domains
            .iter()
            .filter_map(|d| normalize_domain(d))
            .map(|domain| DomainEntry {
                domain,
                dedicated_ips: false,
            })
            .collect(),
    }
}

/// Lowercases, trims whitespace, scheme, path and trailing dots. Returns None if
/// the result does not look like a domain.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    for p in ["https://", "http://"] {
        if let Some(rest) = s.strip_prefix(p) {
            s = rest.to_string();
        }
    }
    if let Some(i) = s.find('/') {
        s.truncate(i);
    }
    let s = s.trim_matches('.').trim_start_matches("*.").to_string();
    let valid = !s.is_empty()
        && s.contains('.')
        && s.len() <= 253
        && s.split('.')
            .all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    valid.then_some(s)
}

/// True when `name` equals `domain` or is a subdomain of it.
pub fn domain_matches(name: &str, domain: &str) -> bool {
    let name = name.trim_end_matches('.');
    match name.len().checked_sub(domain.len()) {
        Some(0) => name.eq_ignore_ascii_case(domain),
        Some(k) => {
            name.as_bytes()[k - 1] == b'.'
                && name.is_char_boundary(k)
                && name[k..].eq_ignore_ascii_case(domain)
        }
        None => false,
    }
}

/// Common web host prefixes ("" = the apex): the "front doors" people type or
/// click. The hosts layer lists them (DNS covers every subdomain anyway) and
/// only these trigger the blocked-site notice (not API/CDN hosts).
pub const WEB_PREFIXES: [&str; 10] = [
    "", "www.", "m.", "mobile.", "old.", "new.", "mbasic.", "music.", "np.", "touch.",
];

/// True when `host` (any case, optional trailing dot) is `domain` or `domain`
/// behind one of the [`WEB_PREFIXES`].
pub fn is_front_door(host: &str, domain: &str) -> bool {
    let host = host.trim_end_matches('.').as_bytes();
    let domain = domain.as_bytes();
    WEB_PREFIXES.iter().any(|p| {
        let p = p.as_bytes();
        host.len() == p.len() + domain.len()
            && host[..p.len()].eq_ignore_ascii_case(p)
            && host[p.len()..].eq_ignore_ascii_case(domain)
    })
}

/// Result of matching a query name against the catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainMatch {
    /// The most specific catalog domain that matched.
    pub domain: String,
    /// Every network that lists any matching catalog domain.
    pub owners: BTreeSet<String>,
    /// Whether the most specific matched entry has dedicated IPs.
    pub dedicated_ips: bool,
}

/// Fast suffix index over a set of networks.
#[derive(Debug, Clone, Default)]
pub struct DomainIndex {
    map: HashMap<String, (BTreeSet<String>, bool)>,
}

impl DomainIndex {
    pub fn new(networks: &[Network]) -> Self {
        let mut map: HashMap<String, (BTreeSet<String>, bool)> = HashMap::new();
        for n in networks {
            for d in &n.domains {
                let e = map.entry(d.domain.clone()).or_default();
                e.0.insert(n.id.clone());
                e.1 |= d.dedicated_ips;
            }
        }
        Self { map }
    }

    /// Matches `name` (any case, optional trailing dot) against the index.
    pub fn lookup(&self, name: &str) -> Option<DomainMatch> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut result: Option<DomainMatch> = None;
        let mut suffix: &str = &name;
        loop {
            if let Some((owners, dedicated)) = self.map.get(suffix) {
                match &mut result {
                    None => {
                        result = Some(DomainMatch {
                            domain: suffix.to_string(),
                            owners: owners.clone(),
                            dedicated_ips: *dedicated,
                        })
                    }
                    Some(m) => m.owners.extend(owners.iter().cloned()),
                }
            }
            match suffix.find('.') {
                Some(i) => suffix = &suffix[i + 1..],
                None => break,
            }
        }
        result
    }

    pub fn domains(&self) -> impl Iterator<Item = (&String, &BTreeSet<String>, bool)> {
        self.map.iter().map(|(d, (o, ded))| (d, o, *ded))
    }
}

/// Hostnames that always get NXDOMAIN (bypass canaries).
pub const NXDOMAIN_HOSTS: &[&str] = &[
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
];

/// Well-known DNS-over-HTTPS hostnames that are sinkholed (with subdomains).
pub const DOH_HOSTS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.adguard-dns.com",
    "dns.adguard.com",
    "dns-unfiltered.adguard.com",
    "doh.mullvad.net",
    "dns.mullvad.net",
    "doh.dns.sb",
    "dns.controld.com",
    "freedns.controld.com",
    "doh.libredns.gr",
    "dns.switch.ch",
    "doh.applied-privacy.net",
];

pub fn is_nxdomain_host(name: &str) -> bool {
    let n = name.trim_end_matches('.');
    NXDOMAIN_HOSTS.iter().any(|h| n.eq_ignore_ascii_case(h))
}

pub fn is_doh_host(name: &str) -> bool {
    DOH_HOSTS.iter().any(|h| domain_matches(name, h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_apex_and_subdomains() {
        assert!(domain_matches("instagram.com", "instagram.com"));
        assert!(domain_matches("www.instagram.com.", "instagram.com"));
        assert!(domain_matches("A.B.Instagram.COM", "instagram.com"));
        assert!(!domain_matches("notinstagram.com", "instagram.com"));
        assert!(!domain_matches("instagram.com.evil.org", "instagram.com"));
        assert!(!domain_matches("com", "instagram.com"));
        assert!(domain_matches("a.b.c.d.e.f.x.co", "x.co"));
        assert!(!domain_matches("ax.co", "x.co"));
        assert!(!domain_matches("ñx.co", "x.co"));
    }

    #[test]
    fn index_lookup_most_specific_and_owner_union() {
        let idx = DomainIndex::new(&builtin_networks());
        let m = idx.lookup("sub.cdninstagram.com").unwrap();
        assert_eq!(m.domain, "cdninstagram.com");
        assert_eq!(m.owners.iter().collect::<Vec<_>>(), vec!["instagram"]);
        let m = idx.lookup("scontent.xx.fbcdn.net").unwrap();
        assert_eq!(m.owners.len(), 3);
        assert!(m.dedicated_ips);
        let m = idx.lookup("youtubei.googleapis.com").unwrap();
        assert_eq!(m.domain, "youtubei.googleapis.com");
        assert!(idx.lookup("googleapis.com").is_none());
        assert!(idx.lookup("example.com").is_none());
        assert!(!idx.lookup("www.youtube.com").unwrap().dedicated_ips);
    }

    #[test]
    fn front_doors() {
        assert!(is_front_door("instagram.com", "instagram.com"));
        assert!(is_front_door("WWW.Instagram.com.", "instagram.com"));
        assert!(is_front_door("m.facebook.com", "facebook.com"));
        assert!(is_front_door("touch.facebook.com", "facebook.com"));
        assert!(!is_front_door("i.instagram.com", "instagram.com"));
        assert!(!is_front_door("graph.facebook.com", "facebook.com"));
        assert!(!is_front_door("www.m.facebook.com", "facebook.com"));
        assert!(!is_front_door("wwwxinstagram.com", "instagram.com"));
        assert!(!is_front_door("notinstagram.com", "instagram.com"));
        assert!(!is_front_door("instagram.com.evil.org", "instagram.com"));
        assert!(!is_front_door("ñinstagram.com", "instagram.com"));
        assert!(!is_front_door("", "instagram.com"));
        assert_eq!(WEB_PREFIXES[0], "");
    }

    #[test]
    fn display_colours() {
        let nets = builtin_networks();
        let x = nets.iter().find(|n| n.id == "x").unwrap();
        let ig = nets.iter().find(|n| n.id == "instagram").unwrap();
        assert_eq!(tile_color(x), "#2a2a2e");
        assert_eq!(ink_color(x), "#8e8e93");
        assert_eq!(tile_color(ig), ig.color);
        assert_eq!(ink_color(ig), ig.color);
        let tt = nets.iter().find(|n| n.id == "tiktok").unwrap();
        assert_eq!(ink_color(tt), "#25c4d6");
        let th = nets.iter().find(|n| n.id == "threads").unwrap();
        assert_eq!(ink_color(th), "#636366");
        assert_eq!(tile_color(th), "#2a2a2e");
        assert_eq!(tile_color(tt), "#2a2a2e");
    }

    #[test]
    fn normalize() {
        assert_eq!(
            normalize_domain(" https://WWW.Foo.com/path ").as_deref(),
            Some("www.foo.com")
        );
        assert_eq!(normalize_domain("*.bar.org.").as_deref(), Some("bar.org"));
        assert_eq!(normalize_domain("nodot"), None);
        assert_eq!(normalize_domain("bad_char.com"), None);
    }

    #[test]
    fn bypass_lists() {
        assert!(is_nxdomain_host("use-application-dns.net."));
        assert!(is_nxdomain_host("MASK.icloud.com"));
        assert!(!is_nxdomain_host("example.com"));
        assert!(!is_nxdomain_host("sub.use-application-dns.net"));
        assert!(is_doh_host("dns.google"));
        assert!(is_doh_host("abc.dns.nextdns.io"));
        assert!(!is_doh_host("google.com"));
    }
}
