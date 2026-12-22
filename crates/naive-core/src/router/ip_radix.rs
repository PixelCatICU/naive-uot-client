//! Compact sorted merged inclusive interval sets for IPv4 (`(u32, u32)`) and IPv6 (`(u128, u128)`)
//! CIDR lookups with O(log N) binary search and minimal memory footprint.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, Default)]
pub struct IpRadixSet {
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
    v4_compacted: bool,
    v6_compacted: bool,
}

impl IpRadixSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.v4_ranges.len() + self.v6_ranges.len()
    }

    pub fn v4_len(&self) -> usize {
        self.v4_ranges.len()
    }

    pub fn v6_len(&self) -> usize {
        self.v6_ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.v4_ranges.is_empty() && self.v6_ranges.is_empty()
    }

    /// Approximate total heap bytes owned by the underlying interval vectors.
    pub fn estimated_heap_bytes(&self) -> usize {
        self.v4_ranges.capacity() * std::mem::size_of::<(u32, u32)>()
            + self.v6_ranges.capacity() * std::mem::size_of::<(u128, u128)>()
    }

    pub fn insert_v4(&mut self, ip: Ipv4Addr, prefix: u8) {
        self.v4_ranges.push(cidr_v4_to_range(ip, prefix));
        self.v4_compacted = false;
    }

    pub fn insert_v6(&mut self, ip: Ipv6Addr, prefix: u8) {
        self.v6_ranges.push(cidr_v6_to_range(ip, prefix));
        self.v6_compacted = false;
    }

    /// Sort intervals, merge overlapping and adjacent (`next.start <= cur.end.saturating_add(1)`)
    /// ranges in-place, and release excess vector capacity.
    pub fn compact(&mut self) {
        if !self.v4_compacted {
            compact_ranges_u32(&mut self.v4_ranges);
            self.v4_compacted = true;
        } else {
            self.v4_ranges.shrink_to_fit();
        }
        if !self.v6_compacted {
            compact_ranges_u128(&mut self.v6_ranges);
            self.v6_compacted = true;
        } else {
            self.v6_ranges.shrink_to_fit();
        }
    }

    pub fn insert_cidr_str(&mut self, raw: &str) -> bool {
        let line = raw
            .trim()
            .split('#')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            return false;
        }
        let cleaned = strip_prefix_ascii_ci(line, "ip-cidr:")
            .or_else(|| strip_prefix_ascii_ci(line, "ip6-cidr:"))
            .unwrap_or(line)
            .trim();

        if let Some((ip_part, pfx_part)) = cleaned.split_once('/') {
            let Ok(prefix) = pfx_part.trim().parse::<u8>() else {
                return false;
            };
            match ip_part.trim().parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) if prefix <= 32 => {
                    self.insert_v4(v4, prefix);
                    true
                }
                Ok(IpAddr::V6(v6)) if prefix <= 128 => {
                    self.insert_v6(v6, prefix);
                    true
                }
                _ => false,
            }
        } else {
            match cleaned.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => {
                    self.insert_v4(v4, 32);
                    true
                }
                Ok(IpAddr::V6(v6)) => {
                    self.insert_v6(v6, 128);
                    true
                }
                Err(_) => false,
            }
        }
    }

    pub fn load_file<P: AsRef<Path>>(&mut self, path: P) -> usize {
        let Ok(raw) = fs::read_to_string(path.as_ref()) else {
            return 0;
        };
        self.load_text(&raw)
    }

    pub fn load_text(&mut self, raw: &str) -> usize {
        let before = self.len();
        for line in raw.lines() {
            self.insert_cidr_str(line);
        }
        self.compact();
        self.len().saturating_sub(before)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.contains_v4(mapped);
                }
                self.contains_v6(v6)
            }
        }
    }

    pub fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        if self.v4_ranges.is_empty() {
            return false;
        }
        let val = u32::from(ip);
        if self.v4_compacted {
            let idx = self.v4_ranges.partition_point(|&(s, _)| s <= val);
            idx > 0 && val <= self.v4_ranges[idx - 1].1
        } else {
            self.v4_ranges.iter().any(|&(s, e)| val >= s && val <= e)
        }
    }

    pub fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        if self.v6_ranges.is_empty() {
            return false;
        }
        let val = u128::from(ip);
        if self.v6_compacted {
            let idx = self.v6_ranges.partition_point(|&(s, _)| s <= val);
            idx > 0 && val <= self.v6_ranges[idx - 1].1
        } else {
            self.v6_ranges.iter().any(|&(s, e)| val >= s && val <= e)
        }
    }
}

#[inline]
fn cidr_v4_to_range(ip: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let p = prefix.min(32);
    if p == 0 {
        return (0, u32::MAX);
    }
    let mask = !0u32 << (32 - p);
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    (start, end)
}

#[inline]
fn cidr_v6_to_range(ip: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let p = prefix.min(128);
    if p == 0 {
        return (0, u128::MAX);
    }
    let mask = !0u128 << (128 - p);
    let start = u128::from(ip) & mask;
    let end = start | !mask;
    (start, end)
}

fn compact_ranges_u32(ranges: &mut Vec<(u32, u32)>) {
    if ranges.is_empty() {
        ranges.shrink_to_fit();
        return;
    }
    ranges.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut w = 0usize;
    for i in 1..ranges.len() {
        let (ns, ne) = ranges[i];
        let (_, ref mut ce) = ranges[w];
        if ns <= ce.saturating_add(1) {
            if ne > *ce {
                *ce = ne;
            }
        } else {
            w += 1;
            ranges[w] = (ns, ne);
        }
    }
    ranges.truncate(w + 1);
    ranges.shrink_to_fit();
}

fn compact_ranges_u128(ranges: &mut Vec<(u128, u128)>) {
    if ranges.is_empty() {
        ranges.shrink_to_fit();
        return;
    }
    ranges.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut w = 0usize;
    for i in 1..ranges.len() {
        let (ns, ne) = ranges[i];
        let (_, ref mut ce) = ranges[w];
        if ns <= ce.saturating_add(1) {
            if ne > *ce {
                *ce = ne;
            }
        } else {
            w += 1;
            ranges[w] = (ns, ne);
        }
    }
    ranges.truncate(w + 1);
    ranges.shrink_to_fit();
}

#[inline]
fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .and_then(|_| s.get(prefix.len()..))
}

/// Returns true if `ip` is a LAN, loopback, link-local, CGNAT, multicast, or broadcast address.
/// NOTE: Does NOT include 198.18.0.0/15 or fc00::/18 so FakeIP ranges are resolved first!
pub fn is_private_or_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] >= 240) // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_reserved(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA (caller checks FakeIP first!)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_overlapping_adjacent_and_preserves_uncompacted_lookup() {
        let mut set = IpRadixSet::new();
        assert!(set.insert_cidr_str("IP-CIDR: 1.0.1.0/24"));
        assert!(set.insert_cidr_str("ip-cidr: 1.0.2.0/24"));
        assert!(set.insert_cidr_str("1.0.2.128/25")); // overlapped by 1.0.2.0/24
        assert!(set.insert_cidr_str("1.0.3.0/24")); // adjacent to 1.0.2.255
        assert!(set.insert_cidr_str("8.8.8.8")); // /32 single host
        assert!(set.insert_cidr_str("IP6-CIDR: 240e:100::/32"));
        assert!(set.insert_cidr_str("240e:101::/32")); // adjacent IPv6
        // Non-ASCII UTF-8 lines where byte index 8/9 lands mid-codepoint must never panic
        assert!(!set.insert_cidr_str("中文域名测试.com"));
        assert!(!set.insert_cidr_str("测试规则行1234567890"));

        // Transparent uncompacted lookups must work before compact()
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 1, 42))));
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 3, 255))));
        assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 4, 0))));
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9))));
        // IPv4-mapped IPv6 `::ffff:1.0.2.5`
        assert!(set.contains(IpAddr::V6(Ipv4Addr::new(1, 0, 2, 5).to_ipv6_mapped())));
        assert!(set.contains(IpAddr::V6("240e:101::dead:beef".parse().unwrap())));

        // Compact merges 1.0.1.0/24 + 1.0.2.0/24 + 1.0.2.128/25 + 1.0.3.0/24 -> 1 interval!
        set.compact();
        assert_eq!(set.v4_len(), 2); // [1.0.1.0..=1.0.3.255] + [8.8.8.8..=8.8.8.8]
        assert_eq!(set.v6_len(), 1); // [240e:100::..=240e:101:ffff:...]
        assert_eq!(set.len(), 3);

        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 1, 0))));
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 2, 128))));
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 3, 255))));
        assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 255))));
        assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 4, 0))));
        assert!(set.contains(IpAddr::V6(Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped())));
        assert!(set.contains(IpAddr::V6("240e:100::1".parse().unwrap())));
        assert!(set.contains(IpAddr::V6("240e:101:ffff::1".parse().unwrap())));
        assert!(!set.contains(IpAddr::V6("240e:102::1".parse().unwrap())));
    }

    #[test]
    fn handles_zero_prefix_and_max_prefix_without_overflow() {
        let mut set = IpRadixSet::new();
        assert!(set.insert_cidr_str("0.0.0.0/0"));
        assert!(set.insert_cidr_str("255.255.255.255/32"));
        assert!(set.insert_cidr_str("::/0"));
        assert!(set.insert_cidr_str("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"));
        set.compact();

        assert_eq!(set.v4_len(), 1);
        assert_eq!(set.v6_len(), 1);
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))));
        assert!(set.contains(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(set.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX))));
    }

    #[test]
    fn realistic_chnroute_v4_and_v6_stay_under_512kb() {
        let mut text = String::new();
        // Simulate 8000 IPv4 CIDRs and 8000 IPv6 CIDRs (with some adjacent blocks)
        for i in 0..8000u32 {
            let a = 1 + ((i >> 10) & 0x7f);
            let b = (i >> 2) & 0xff;
            let c = (i & 3) * 64;
            text.push_str(&format!("{a}.{b}.{c}.0/26\n"));
            text.push_str(&format!("240e:{:x}:{:x}::/48\n", i >> 8, (i & 0xff) * 2));
        }
        let mut set = IpRadixSet::new();
        set.load_text(&text);

        let heap = set.estimated_heap_bytes();
        assert!(
            heap < 512 * 1024,
            "16k IPv4+IPv6 CIDRs used {heap} bytes (>= 512 KiB)"
        );
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))));
        assert!(set.contains(IpAddr::V6("240e:0:0::1".parse().unwrap())));
        assert!(!set.contains(IpAddr::V6("240e:0:1::1".parse().unwrap())));
    }
}
