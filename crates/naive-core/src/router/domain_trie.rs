//! Compact reversed-label domain suffix trie + exact domain set + keyword matcher.
//! Supports plain domains, `full:`, `domain:`, `keyword:`, dnsmasq `server=/domain/...`,
//! hosts lines (`0.0.0.0 domain`), AdBlock `||domain^`, and Base64-encoded GFWList.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Default, Debug)]
struct TrieNode {
    children: HashMap<String, TrieNode>,
    terminal: bool,
}

#[derive(Default, Debug)]
pub struct DomainMatcher {
    root: TrieNode,
    exact: HashSet<String>,
    keywords: Vec<String>,
    count: usize,
}

impl DomainMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn add_suffix(&mut self, raw: &str) {
        let domain = normalize_domain(raw);
        if domain.is_empty() {
            return;
        }
        let mut node = &mut self.root;
        for label in domain.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            node = node.children.entry(label.to_string()).or_default();
        }
        if !node.terminal {
            node.terminal = true;
            self.count += 1;
        }
    }

    pub fn add_exact(&mut self, raw: &str) {
        let domain = normalize_domain(raw);
        if !domain.is_empty() && self.exact.insert(domain) {
            self.count += 1;
        }
    }

    pub fn add_keyword(&mut self, raw: &str) {
        let kw = raw.trim().to_ascii_lowercase();
        if !kw.is_empty() {
            self.keywords.push(kw);
            self.count += 1;
        }
    }

    /// Parse a single rule line (returns true if it was parsed as a domain rule).
    pub fn add_rule_line(&mut self, raw_line: &str) -> bool {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
            return false;
        }
        // Ignore AdBlock cosmetic/element-hiding rules (`example.com##.ad`, `#@#`, `#?#`)
        // BEFORE stripping `#` comments so we never accidentally block the whole host domain!
        if line.contains("##") || line.contains("#@#") || line.contains("#?#") {
            return false;
        }
        // Strip inline comments
        let line = line.split('#').next().unwrap_or(line).trim();
        if line.is_empty() {
            return false;
        }

        // Ignore GFWList exception rules (@@...) and regex (/.../)
        if line.starts_with("@@") || (line.starts_with('/') && line.ends_with('/')) {
            return false;
        }

        if let Some(d) = line.strip_prefix("full:") {
            self.add_exact(d);
            return true;
        }
        if let Some(d) = line.strip_prefix("domain:") {
            self.add_suffix(d);
            return true;
        }
        if let Some(kw) = line.strip_prefix("keyword:") {
            self.add_keyword(kw);
            return true;
        }
        if line.starts_with("regexp:") || line.starts_with("ip-cidr:") || line.starts_with("ip6-cidr:") {
            return false;
        }

        // dnsmasq-china-list format: server=/baidu.com/114.114.114.114 or address=/ads.com/0.0.0.0
        if let Some(rest) = line.strip_prefix("server=/").or_else(|| line.strip_prefix("address=/")) {
            if let Some(dom) = rest.split('/').next() {
                if is_domain_like(dom) {
                    self.add_suffix(dom);
                    return true;
                }
            }
            return false;
        }

        // AdBlock / GFWList format: ||example.com^ or ||example.com
        if let Some(rest) = line.strip_prefix("||") {
            let dom = rest
                .split(['^', '/', '$', ':'])
                .next()
                .unwrap_or("");
            if is_domain_like(dom) {
                self.add_suffix(dom);
                return true;
            }
            return false;
        }

        // GFWList |https://example.com/... or |http://example.com/...
        if let Some(rest) = line.strip_prefix('|') {
            let after_scheme = rest
                .strip_prefix("https://")
                .or_else(|| rest.strip_prefix("http://"))
                .unwrap_or(rest);
            let dom = after_scheme.split('/').next().unwrap_or("");
            let dom = dom.split(':').next().unwrap_or(dom);
            if is_domain_like(dom) {
                self.add_suffix(dom);
                return true;
            }
            return false;
        }

        // Hosts file format: 0.0.0.0 ads.example.com or 127.0.0.1 ads.example.com
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::") {
            if is_domain_like(parts[1]) {
                self.add_suffix(parts[1]);
                return true;
            }
            return false;
        }

        // Plain domain or `.example.com` (skip pure IP / CIDR lines)
        let candidate = line.trim_start_matches('.').split('/').next().unwrap_or("");
        if candidate.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        if is_domain_like(candidate) {
            self.add_suffix(candidate);
            return true;
        }
        false
    }

    /// Load rules from a text file (also automatically decodes Base64 GFWList if detected).
    pub fn load_file<P: AsRef<Path>>(&mut self, path: P) -> usize {
        let Ok(raw) = fs::read_to_string(path.as_ref()) else {
            return 0;
        };
        self.load_text(&raw)
    }

    pub fn load_text(&mut self, raw: &str) -> usize {
        let before = self.count;
        let decoded = maybe_decode_base64_gfwlist(raw);
        let text = decoded.as_deref().unwrap_or(raw);
        for line in text.lines() {
            self.add_rule_line(line);
        }
        self.count - before
    }

    pub fn matches(&self, domain: &str) -> bool {
        if self.count == 0 {
            return false;
        }
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return false;
        }
        if self.exact.contains(&norm) {
            return true;
        }
        // Reversed-label suffix walk
        let mut node = &self.root;
        for label in norm.rsplit('.') {
            match node.children.get(label) {
                Some(next) => {
                    if next.terminal {
                        return true;
                    }
                    node = next;
                }
                None => break,
            }
        }
        if !self.keywords.is_empty() {
            for kw in &self.keywords {
                if norm.contains(kw.as_str()) {
                    return true;
                }
            }
        }
        false
    }
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_domain_like(s: &str) -> bool {
    let s = s.trim().trim_start_matches('.').trim_end_matches('.');
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// Detect and decode pure Base64 GFWList payloads (`[AutoProxy ...]` when decoded).
fn maybe_decode_base64_gfwlist(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('.') || trimmed.contains(':') || trimmed.contains(' ') {
        return None;
    }
    let compact: Vec<u8> = trimmed
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if compact.len() < 16 || !compact.len().is_multiple_of(4) {
        return None;
    }
    let decoded = base64_decode(&compact)?;
    let text = String::from_utf8(decoded).ok()?;
    if text.contains("[AutoProxy") || text.contains("||") {
        Some(text)
    } else {
        None
    }
}

fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut i = 0;
    while i < input.len() {
        let a = b64_val(input[i])?;
        let b = b64_val(input[i + 1])?;
        let c = if input[i + 2] == b'=' { 0 } else { b64_val(input[i + 2])? };
        let d = if input[i + 3] == b'=' { 0 } else { b64_val(input[i + 3])? };
        let triple = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((triple >> 16) & 0xff) as u8);
        if input[i + 2] != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if input[i + 3] != b'=' {
            out.push((triple & 0xff) as u8);
        }
        i += 4;
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
