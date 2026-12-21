//! FakeIP pool (198.18.0.0/15 & fc00::/18) + Real-IP reverse domain cache.
//! Ensures FakeIPs are ALWAYS reverse-mapped back to real domains before dialing `naive` or UoT,
//! preventing `198.18.0.0/15` from ever hitting PixelCatICU/forwardproxy's UDP SSRF ACL.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;
use std::time::{Duration, Instant};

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
    domain_to_v4: HashMap<String, Ipv4Addr>,
    v4_to_domain: HashMap<Ipv4Addr, String>,
    domain_to_v6: HashMap<String, Ipv6Addr>,
    v6_to_domain: HashMap<Ipv6Addr, String>,
}

impl FakeIpPool {
    pub fn new(v4_cidr: &str, v6_cidr: &str) -> Self {
        let (v4_net, v4_pfx) = parse_v4_cidr(v4_cidr).unwrap_or((u32::from(Ipv4Addr::new(198, 18, 0, 0)), 15));
        let v4_mask = if v4_pfx == 0 { 0 } else { !0u32 << (32 - v4_pfx) };
        let v4_size = (1u32 << (32 - v4_pfx).min(20)).saturating_sub(4).max(16);

        let (v6_net, v6_pfx) = parse_v6_cidr(v6_cidr).unwrap_or((
            u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
            18,
        ));
        let v6_mask = if v6_pfx == 0 { 0 } else { !0u128 << (128 - v6_pfx) };
        let v6_size = 65530u32;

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
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut st = self.state.write().unwrap();
        if let Some(&ip) = st.domain_to_v4.get(&key) {
            return ip;
        }
        let offset = st.next_v4;
        st.next_v4 = if offset + 1 >= self.v4_size { 2 } else { offset + 1 };
        let ip = Ipv4Addr::from(self.v4_net | offset);
        if let Some(old_dom) = st.v4_to_domain.insert(ip, key.clone()) {
            st.domain_to_v4.remove(&old_dom);
        }
        st.domain_to_v4.insert(key, ip);
        ip
    }

    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut st = self.state.write().unwrap();
        if let Some(&ip) = st.domain_to_v6.get(&key) {
            return ip;
        }
        let offset = st.next_v6;
        st.next_v6 = if offset + 1 >= self.v6_size { 2 } else { offset + 1 };
        let ip = Ipv6Addr::from(self.v6_net | (offset as u128));
        if let Some(old_dom) = st.v6_to_domain.insert(ip, key.clone()) {
            st.domain_to_v6.remove(&old_dom);
        }
        st.domain_to_v6.insert(key, ip);
        ip
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let st = self.state.read().unwrap();
        match ip {
            IpAddr::V4(v4) => st.v4_to_domain.get(&v4).cloned(),
            IpAddr::V6(v6) => {
                if let Some(m) = v6.to_ipv4_mapped() {
                    return st.v4_to_domain.get(&m).cloned();
                }
                st.v6_to_domain.get(&v6).cloned()
            }
        }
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
                map.clear();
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
