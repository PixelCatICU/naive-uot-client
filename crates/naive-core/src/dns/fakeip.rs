//! FakeIP pool (198.18.0.0/15 & fc00::/18) + Real-IP reverse domain cache.
//! Ensures FakeIPs are ALWAYS reverse-mapped back to real domains before dialing `naive` or UoT,
//! preventing `198.18.0.0/15` from ever hitting PixelCatICU/forwardproxy's UDP SSRF ACL.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Hard cap on active FakeIP entries per IP family (v4 / v6) so long-running sessions
/// stay strictly bounded in RAM even on large `/15` or `/18` subnets.
pub const MAX_POOL_ENTRIES: usize = 8192;

/// Exclusive offset upper bound for IPv4 (`2..8258`) yielding exactly 8192 usable addresses
/// after skipping `.0` and `.255` host octets: 253 (block 0) + 31*254 (blocks 1..31) + 65 (block 32).
const MAX_V4_RING_LIMIT: u32 = 8258;
/// Exclusive offset upper bound for IPv6 (`2..8194`) yielding exactly 8192 usable addresses.
const MAX_V6_RING_LIMIT: u32 = MAX_POOL_ENTRIES as u32 + 2;

pub struct FakeIpPool {
    v4_net: u32,
    v4_mask: u32,
    v4_size: u32,
    v6_net: u128,
    v6_mask: u128,
    v6_size: u32,
    state: RwLock<FakeIpState>,
}

struct FakeIpState {
    next_v4: u32,
    next_v6: u32,
    domain_to_v4: HashMap<Arc<str>, Ipv4Addr>,
    v4_to_domain: HashMap<Ipv4Addr, Arc<str>>,
    domain_to_v6: HashMap<Arc<str>, Ipv6Addr>,
    v6_to_domain: HashMap<Ipv6Addr, Arc<str>>,
}

#[inline]
fn normalize_domain_cow(domain: &str) -> Cow<'_, str> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(trimmed.to_ascii_lowercase())
    }
}

impl FakeIpPool {
    pub fn new(v4_cidr: &str, v6_cidr: &str) -> Self {
        let (v4_net, v4_pfx) = parse_v4_cidr(v4_cidr)
            .filter(|&(_, pfx)| (1..=29).contains(&pfx))
            .unwrap_or((u32::from(Ipv4Addr::new(198, 18, 0, 0)), 15));
        let v4_mask = !0u32 << (32 - v4_pfx);
        let v4_capacity = 1u32 << (32 - v4_pfx).min(20);
        // Reserve .0 (network), .1 (gateway), final broadcast address, and cap ring at <= 8192 entries
        let v4_size = v4_capacity.saturating_sub(1).clamp(3, MAX_V4_RING_LIMIT);

        let (v6_net, v6_pfx) = parse_v6_cidr(v6_cidr)
            .filter(|&(_, pfx)| (1..=124).contains(&pfx))
            .unwrap_or((
                u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
                18,
            ));
        let v6_mask = !0u128 << (128 - v6_pfx);
        let v6_capacity = (1u64 << (128 - v6_pfx).min(16)).min(65535) as u32;
        let v6_size = v6_capacity.saturating_sub(1).clamp(3, MAX_V6_RING_LIMIT);

        Self {
            v4_net: v4_net & v4_mask,
            v4_mask,
            v4_size,
            v6_net: v6_net & v6_mask,
            v6_mask,
            v6_size,
            state: RwLock::new(FakeIpState {
                next_v4: 2,
                next_v6: 2,
                domain_to_v4: HashMap::new(),
                v4_to_domain: HashMap::new(),
                domain_to_v6: HashMap::new(),
                v6_to_domain: HashMap::new(),
            }),
        }
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => (u32::from(v4) & self.v4_mask) == self.v4_net,
            IpAddr::V6(v6) => {
                if let Some(m) = v6.to_ipv4_mapped() {
                    return (u32::from(m) & self.v4_mask) == self.v4_net;
                }
                (u128::from(v6) & self.v6_mask) == self.v6_net
            }
        }
    }

    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        let key = normalize_domain_cow(domain);
        let mut st = self.state.write().unwrap();
        if let Some(&ip) = st.domain_to_v4.get(key.as_ref()) {
            return ip;
        }
        let mut offset = st.next_v4;
        if self.v4_size > 256 {
            while (offset & 0xff) == 0 || (offset & 0xff) == 255 {
                offset = if offset + 1 >= self.v4_size { 2 } else { offset + 1 };
            }
        }
        st.next_v4 = if offset + 1 >= self.v4_size { 2 } else { offset + 1 };
        let ip = Ipv4Addr::from(self.v4_net | offset);
        let shared: Arc<str> = Arc::from(key.as_ref());
        if let Some(old_dom) = st.v4_to_domain.insert(ip, Arc::clone(&shared)) {
            st.domain_to_v4.remove(&old_dom);
        }
        st.domain_to_v4.insert(shared, ip);
        ip
    }

    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let key = normalize_domain_cow(domain);
        let mut st = self.state.write().unwrap();
        if let Some(&ip) = st.domain_to_v6.get(key.as_ref()) {
            return ip;
        }
        let offset = st.next_v6;
        st.next_v6 = if offset + 1 >= self.v6_size { 2 } else { offset + 1 };
        let ip = Ipv6Addr::from(self.v6_net | (offset as u128));
        let shared: Arc<str> = Arc::from(key.as_ref());
        if let Some(old_dom) = st.v6_to_domain.insert(ip, Arc::clone(&shared)) {
            st.domain_to_v6.remove(&old_dom);
        }
        st.domain_to_v6.insert(shared, ip);
        ip
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let st = self.state.read().unwrap();
        match ip {
            IpAddr::V4(v4) => st.v4_to_domain.get(&v4).map(|s| s.to_string()),
            IpAddr::V6(v6) => {
                if let Some(m) = v6.to_ipv4_mapped() {
                    return st.v4_to_domain.get(&m).map(|s| s.to_string());
                }
                st.v6_to_domain.get(&v6).map(|s| s.to_string())
            }
        }
    }

    pub fn len_v4(&self) -> usize {
        self.state.read().unwrap().v4_to_domain.len()
    }

    pub fn len_v6(&self) -> usize {
        self.state.read().unwrap().v6_to_domain.len()
    }
}

/// Returns true for RFC 2544 benchmark range `198.18.0.0/15` (standard FakeIP v4 range).
/// Used as an unconditional anti-SSRF guard so FakeIPs are never leaked to upstream `naive`/UoT.
pub fn is_rfc2544_benchmark(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] & 0xfe) == 18
        }
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|m| is_rfc2544_benchmark(IpAddr::V4(m)))
            .unwrap_or(false),
    }
}

/// Maps resolved real IPs back to their queried domain names (used in Real-IP mode for accurate routing).
pub struct RealIpCache {
    max_entries: usize,
    ttl: Duration,
    map: RwLock<HashMap<IpAddr, (String, Instant)>>,
}

impl RealIpCache {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(256),
            ttl,
            map: RwLock::new(HashMap::new()),
        }
    }

    pub fn insert(&self, ip: IpAddr, domain: &str) {
        let now = Instant::now();
        let mut map = self.map.write().unwrap();
        if map.len() >= self.max_entries {
            map.retain(|_, (_, exp)| *exp > now);
            if map.len() >= self.max_entries {
                // Evict oldest half instead of flushing all active reverse mappings
                let mut entries: Vec<(IpAddr, Instant)> =
                    map.iter().map(|(&k, (_, exp))| (k, *exp)).collect();
                entries.sort_unstable_by_key(|&(_, exp)| exp);
                let evict_n = entries.len() / 2;
                for (k, _) in entries.into_iter().take(evict_n) {
                    map.remove(&k);
                }
            }
        }
        map.insert(ip, (domain.to_ascii_lowercase(), now + self.ttl));
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let now = Instant::now();
        let map = self.map.read().unwrap();
        map.get(&ip).and_then(|(dom, exp)| {
            if *exp > now {
                Some(dom.clone())
            } else {
                None
            }
        })
    }
}

fn parse_v4_cidr(cidr: &str) -> Option<(u32, u8)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip_s.trim().parse().ok()?;
    let pfx: u8 = pfx_s.trim().parse().ok()?;
    if pfx > 32 {
        return None;
    }
    Some((u32::from(ip), pfx))
}

fn parse_v6_cidr(cidr: &str) -> Option<(u128, u8)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    let ip: Ipv6Addr = ip_s.trim().parse().ok()?;
    let pfx: u8 = pfx_s.trim().parse().ok()?;
    if pfx > 128 {
        return None;
    }
    Some((u128::from(ip), pfx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakeip_pool_caps_at_8192_per_family_shares_arc_and_checks_full_cidr() {
        let pool = FakeIpPool::new("198.18.0.0/15", "fc00::/18");

        let first_v4 = pool.allocate_v4("d0.example.com");
        let first_v6 = pool.allocate_v6("d0.example.com");

        for i in 0..10_500usize {
            let dom = format!("d{i}.example.com");
            let ip4 = pool.allocate_v4(&dom);
            let ip6 = pool.allocate_v6(&dom);
            assert!(pool.is_fake_ip(IpAddr::V4(ip4)));
            assert!(pool.is_fake_ip(IpAddr::V6(ip6)));
        }

        // Strict <= 8192 cap per IP family on both maps
        assert_eq!(pool.len_v4(), MAX_POOL_ENTRIES);
        assert_eq!(pool.len_v6(), MAX_POOL_ENTRIES);
        {
            let st = pool.state.read().unwrap();
            assert_eq!(st.domain_to_v4.len(), MAX_POOL_ENTRIES);
            assert_eq!(st.v4_to_domain.len(), MAX_POOL_ENTRIES);
            assert_eq!(st.domain_to_v6.len(), MAX_POOL_ENTRIES);
            assert_eq!(st.v6_to_domain.len(), MAX_POOL_ENTRIES);

            // Verify forward & reverse maps share the exact same Arc<str> allocation
            let last_v4 = st.domain_to_v4["d10499.example.com"];
            let rev_arc = &st.v4_to_domain[&last_v4];
            assert_eq!(Arc::strong_count(rev_arc), 2);
            let last_v6 = st.domain_to_v6["d10499.example.com"];
            let rev_arc6 = &st.v6_to_domain[&last_v6];
            assert_eq!(Arc::strong_count(rev_arc6), 2);
        }

        // Earliest entries evicted; latest entries resolve cleanly (case-insensitive cache hit)
        assert_ne!(
            pool.lookup(IpAddr::V4(first_v4)).as_deref(),
            Some("d0.example.com")
        );
        assert_ne!(
            pool.lookup(IpAddr::V6(first_v6)).as_deref(),
            Some("d0.example.com")
        );
        let latest_v4 = pool.allocate_v4("D10499.EXAMPLE.COM.");
        let latest_v6 = pool.allocate_v6("D10499.EXAMPLE.COM.");
        assert_eq!(
            pool.lookup(IpAddr::V4(latest_v4)).as_deref(),
            Some("d10499.example.com")
        );
        assert_eq!(
            pool.lookup(IpAddr::V6(latest_v6)).as_deref(),
            Some("d10499.example.com")
        );

        // Full /15 and /18 CIDRs are still recognized by is_fake_ip() well beyond slot 8192
        assert!(pool.is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 1))));
        assert!(pool.is_fake_ip(IpAddr::V6("fc00:3fff::1234".parse().unwrap())));
        assert!(!pool.is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 0, 1))));
    }
}
