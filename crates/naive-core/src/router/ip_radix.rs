//! Compact bit-level IPv4 (32-bit) and IPv6 (128-bit) CIDR radix trie for fast O(bits) lookups.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Default, Debug)]
struct BitNode {
    children: [u32; 2], // 0 = absent
    terminal: bool,
}

#[derive(Debug)]
pub struct IpRadixSet {
    v4_nodes: Vec<BitNode>,
    v6_nodes: Vec<BitNode>,
    v4_count: usize,
    v6_count: usize,
}

impl Default for IpRadixSet {
    fn default() -> Self {
        Self::new()
    }
}

impl IpRadixSet {
    pub fn new() -> Self {
        Self {
            v4_nodes: vec![BitNode::default()],
            v6_nodes: vec![BitNode::default()],
            v4_count: 0,
            v6_count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.v4_count + self.v6_count
    }

    pub fn v4_len(&self) -> usize {
        self.v4_count
    }

    pub fn v6_len(&self) -> usize {
        self.v6_count
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn insert_v4(&mut self, ip: Ipv4Addr, prefix: u8) {
        let prefix = prefix.min(32);
        let bits = u32::from(ip);
        let mut idx = 0usize;
        for i in 0..prefix {
            if self.v4_nodes[idx].terminal {
                return;
            }
            let bit = ((bits >> (31 - i)) & 1) as usize;
            let next = self.v4_nodes[idx].children[bit];
            if next == 0 {
                let new_idx = self.v4_nodes.len() as u32;
                self.v4_nodes.push(BitNode::default());
                self.v4_nodes[idx].children[bit] = new_idx;
                idx = new_idx as usize;
            } else {
                idx = next as usize;
            }
        }
        if !self.v4_nodes[idx].terminal {
            self.v4_nodes[idx].terminal = true;
            self.v4_count += 1;
        }
    }

    pub fn insert_v6(&mut self, ip: Ipv6Addr, prefix: u8) {
        let prefix = prefix.min(128);
        let bits = u128::from(ip);
        let mut idx = 0usize;
        for i in 0..prefix {
            if self.v6_nodes[idx].terminal {
                return;
            }
            let bit = ((bits >> (127 - i)) & 1) as usize;
            let next = self.v6_nodes[idx].children[bit];
            if next == 0 {
                let new_idx = self.v6_nodes.len() as u32;
                self.v6_nodes.push(BitNode::default());
                self.v6_nodes[idx].children[bit] = new_idx;
                idx = new_idx as usize;
            } else {
                idx = next as usize;
            }
        }
        if !self.v6_nodes[idx].terminal {
            self.v6_nodes[idx].terminal = true;
            self.v6_count += 1;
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
        let cleaned = line
            .strip_prefix("ip-cidr:")
            .or_else(|| line.strip_prefix("ip6-cidr:"))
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
        self.len() - before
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
        if self.v4_count == 0 {
            return false;
        }
        let bits = u32::from(ip);
        let mut idx = 0usize;
        if self.v4_nodes[idx].terminal {
            return true;
        }
        for i in 0..32 {
            let bit = ((bits >> (31 - i)) & 1) as usize;
            let next = self.v4_nodes[idx].children[bit];
            if next == 0 {
                return false;
            }
            idx = next as usize;
            if self.v4_nodes[idx].terminal {
                return true;
            }
        }
        false
    }

    pub fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        if self.v6_count == 0 {
            return false;
        }
        let bits = u128::from(ip);
        let mut idx = 0usize;
        if self.v6_nodes[idx].terminal {
            return true;
        }
        for i in 0..128 {
            let bit = ((bits >> (127 - i)) & 1) as usize;
            let next = self.v6_nodes[idx].children[bit];
            if next == 0 {
                return false;
            }
            idx = next as usize;
            if self.v6_nodes[idx].terminal {
                return true;
            }
        }
        false
    }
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
