//! Compact flat reversed-label domain suffix table + exact domain table + keyword matcher.
//! Uses contiguous byte arenas (`Vec<u8>`) + sorted `u32` offset indices instead of pointer-heavy
//! `HashMap<String, TrieNode>` trees, cutting 350k-domain RAM usage by ~10x while keeping
//! zero-allocation stack-buffer lookups in `matches()`.
//!
//! Supports plain domains, `full:`, `domain:`, `keyword:`, dnsmasq `server=/domain/...`,
//! hosts lines (`0.0.0.0 domain`), AdBlock `||domain^`, and Base64-encoded GFWList.

use std::fs;
use std::path::Path;

const STACK_DOMAIN_CAP: usize = 256;

#[derive(Default, Debug)]
pub struct DomainMatcher {
    /// Compacted sorted reversed-label ASCII suffix arena (e.g. `com.google.api`).
    suffix_bytes: Vec<u8>,
    /// `N + 1` byte offsets into `suffix_bytes` (empty when `N == 0`).
    suffix_offsets: Vec<u32>,

    /// Compacted sorted forward lowercase ASCII exact-domain arena (e.g. `api.google.com`).
    exact_bytes: Vec<u8>,
    /// `N + 1` byte offsets into `exact_bytes` (empty when `N == 0`).
    exact_offsets: Vec<u32>,

    /// Uncompacted staging buffers (drained & freed by `compact()`).
    staging_suffix_bytes: Vec<u8>,
    staging_suffix_offsets: Vec<u32>,
    staging_exact_bytes: Vec<u8>,
    staging_exact_offsets: Vec<u32>,

    keywords: Vec<String>,
}

impl DomainMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn span_count(offsets: &[u32]) -> usize {
        offsets.len().saturating_sub(1)
    }

    #[inline]
    fn span<'a>(bytes: &'a [u8], offsets: &[u32], idx: usize) -> &'a [u8] {
        let start = offsets[idx] as usize;
        let end = offsets[idx + 1] as usize;
        &bytes[start..end]
    }

    #[inline]
    fn push_span(bytes: &mut Vec<u8>, offsets: &mut Vec<u32>, entry: &[u8]) {
        if entry.is_empty() {
            return;
        }
        let Some(new_end) = bytes.len().checked_add(entry.len()) else {
            return;
        };
        if new_end > u32::MAX as usize {
            return;
        }
        if offsets.is_empty() {
            offsets.push(0);
        }
        bytes.extend_from_slice(entry);
        offsets.push(new_end as u32);
    }

    #[inline]
    fn suffix_count(&self) -> usize {
        Self::span_count(&self.suffix_offsets)
    }

    #[inline]
    fn exact_count(&self) -> usize {
        Self::span_count(&self.exact_offsets)
    }

    pub fn len(&self) -> usize {
        if self.staging_suffix_offsets.is_empty() && self.staging_exact_offsets.is_empty() {
            return self.suffix_count() + self.exact_count() + self.keywords.len();
        }
        let suffix_total = Self::dedup_span_count(
            &self.suffix_bytes,
            &self.suffix_offsets,
            &self.staging_suffix_bytes,
            &self.staging_suffix_offsets,
        );
        let exact_total = Self::dedup_span_count(
            &self.exact_bytes,
            &self.exact_offsets,
            &self.staging_exact_bytes,
            &self.staging_exact_offsets,
        );
        suffix_total + exact_total + self.keywords.len()
    }

    fn dedup_span_count(
        base_bytes: &[u8],
        base_offsets: &[u32],
        stage_bytes: &[u8],
        stage_offsets: &[u32],
    ) -> usize {
        let n_base = Self::span_count(base_offsets);
        let n_stage = Self::span_count(stage_offsets);
        if n_stage == 0 {
            return n_base;
        }
        let mut all: Vec<&[u8]> = Vec::with_capacity(n_base + n_stage);
        for i in 0..n_base {
            all.push(Self::span(base_bytes, base_offsets, i));
        }
        for i in 0..n_stage {
            all.push(Self::span(stage_bytes, stage_offsets, i));
        }
        all.sort_unstable();
        all.dedup();
        all.len()
    }

    pub fn is_empty(&self) -> bool {
        self.suffix_count() == 0
            && self.exact_count() == 0
            && self.staging_suffix_offsets.is_empty()
            && self.staging_exact_offsets.is_empty()
            && self.keywords.is_empty()
    }

    /// Approximate total heap memory owned by this matcher (based on exact Vec/String capacities).
    pub fn estimated_heap_bytes(&self) -> usize {
        self.suffix_bytes.capacity()
            + self.suffix_offsets.capacity() * std::mem::size_of::<u32>()
            + self.exact_bytes.capacity()
            + self.exact_offsets.capacity() * std::mem::size_of::<u32>()
            + self.staging_suffix_bytes.capacity()
            + self.staging_suffix_offsets.capacity() * std::mem::size_of::<u32>()
            + self.staging_exact_bytes.capacity()
            + self.staging_exact_offsets.capacity() * std::mem::size_of::<u32>()
            + self.keywords.capacity() * std::mem::size_of::<String>()
            + self.keywords.iter().map(|s| s.capacity()).sum::<usize>()
    }

    /// Sort, deduplicate, prune redundant subdomains (for suffix rules), and repack suffix/exact
    /// tables into minimal contiguous arenas, releasing all staging allocations and excess capacity.
    pub fn compact(&mut self) {
        let had_staging =
            !self.staging_suffix_offsets.is_empty() || !self.staging_exact_offsets.is_empty();
        Self::compact_table(
            &mut self.suffix_bytes,
            &mut self.suffix_offsets,
            &mut self.staging_suffix_bytes,
            &mut self.staging_suffix_offsets,
            true,
        );
        Self::compact_table(
            &mut self.exact_bytes,
            &mut self.exact_offsets,
            &mut self.staging_exact_bytes,
            &mut self.staging_exact_offsets,
            false,
        );
        if !self.keywords.is_empty() {
            self.keywords.sort_unstable();
            self.keywords.dedup();
            for kw in &mut self.keywords {
                kw.shrink_to_fit();
            }
            self.keywords.shrink_to_fit();
        }
        if had_staging {
            crate::mem::release_unused_memory_to_os();
        }
    }

    fn compact_table(
        base_bytes: &mut Vec<u8>,
        base_offsets: &mut Vec<u32>,
        stage_bytes: &mut Vec<u8>,
        stage_offsets: &mut Vec<u32>,
        prune_subdomains: bool,
    ) {
        if stage_offsets.is_empty() {
            base_bytes.shrink_to_fit();
            base_offsets.shrink_to_fit();
            *stage_bytes = Vec::new();
            *stage_offsets = Vec::new();
            return;
        }

        let n_base = Self::span_count(base_offsets);
        let n_stage = Self::span_count(stage_offsets);

        // Combine bytes into a single contiguous scratch buffer and free the other immediately.
        let mut raw_bytes: Vec<u8>;
        let mut spans: Vec<(u32, u32)> = Vec::with_capacity(n_base + n_stage);

        if n_base == 0 {
            raw_bytes = std::mem::take(stage_bytes);
            let st_off = std::mem::take(stage_offsets);
            for i in 0..n_stage {
                spans.push((st_off[i], st_off[i + 1]));
            }
            drop(st_off);
            *base_bytes = Vec::new();
            *base_offsets = Vec::new();
        } else {
            raw_bytes = std::mem::take(base_bytes);
            let old_off = std::mem::take(base_offsets);
            for i in 0..n_base {
                spans.push((old_off[i], old_off[i + 1]));
            }
            drop(old_off);

            let shift = raw_bytes.len() as u32;
            let st_bytes = std::mem::take(stage_bytes);
            let st_off = std::mem::take(stage_offsets);
            if raw_bytes.len().checked_add(st_bytes.len()).is_some_and(|n| n <= u32::MAX as usize) {
                raw_bytes.extend_from_slice(&st_bytes);
                for i in 0..n_stage {
                    spans.push((shift + st_off[i], shift + st_off[i + 1]));
                }
            }
            drop(st_bytes);
            drop(st_off);
        }

        spans.sort_unstable_by(|&(s1, e1), &(s2, e2)| {
            raw_bytes[s1 as usize..e1 as usize].cmp(&raw_bytes[s2 as usize..e2 as usize])
        });
        spans.dedup_by(|&mut (s1, e1), &mut (s2, e2)| {
            raw_bytes[s1 as usize..e1 as usize] == raw_bytes[s2 as usize..e2 as usize]
        });

        // O(N) redundant subdomain pruning on sorted reversed-label suffix table.
        // Uses an active ancestor prefix stack so hyphenated siblings (ASCII '-' < '.')
        // such as `com.example-cdn` between `com.example` and `com.example.a` never block pruning.
        if prune_subdomains && spans.len() > 1 {
            let mut ancestors: Vec<(u32, u32)> = Vec::with_capacity(8);
            let mut write_idx = 0usize;
            for read_idx in 0..spans.len() {
                let (cs, ce) = spans[read_idx];
                let child = &raw_bytes[cs as usize..ce as usize];
                while let Some(&(ps, pe)) = ancestors.last() {
                    let parent = &raw_bytes[ps as usize..pe as usize];
                    if child.starts_with(parent) {
                        break;
                    }
                    ancestors.pop();
                }
                let redundant = ancestors.iter().any(|&(ps, pe)| {
                    let parent = &raw_bytes[ps as usize..pe as usize];
                    child.len() > parent.len()
                        && child.starts_with(parent)
                        && child[parent.len()] == b'.'
                });
                if redundant {
                    continue;
                }
                spans[write_idx] = (cs, ce);
                write_idx += 1;
                ancestors.push((cs, ce));
            }
            spans.truncate(write_idx);
        }

        let total_bytes: usize = spans.iter().map(|&(s, e)| (e - s) as usize).sum();
        let mut packed_bytes = Vec::with_capacity(total_bytes);
        let mut packed_offsets = if spans.is_empty() {
            Vec::new()
        } else {
            let mut offs = Vec::with_capacity(spans.len() + 1);
            offs.push(0u32);
            offs
        };

        for (s, e) in spans {
            packed_bytes.extend_from_slice(&raw_bytes[s as usize..e as usize]);
            packed_offsets.push(packed_bytes.len() as u32);
        }
        drop(raw_bytes);

        packed_bytes.shrink_to_fit();
        packed_offsets.shrink_to_fit();
        *base_bytes = packed_bytes;
        *base_offsets = packed_offsets;
    }

    pub fn add_suffix(&mut self, raw: &str) {
        let trimmed = trim_domain_str(raw);
        if trimmed.is_empty() {
            return;
        }
        let mut stack_buf = [0u8; STACK_DOMAIN_CAP];
        if trimmed.len() <= STACK_DOMAIN_CAP {
            let len = write_reversed_labels(trimmed.as_bytes(), &mut stack_buf);
            Self::push_span(
                &mut self.staging_suffix_bytes,
                &mut self.staging_suffix_offsets,
                &stack_buf[..len],
            );
        } else {
            let mut heap_buf = vec![0u8; trimmed.len()];
            let len = write_reversed_labels(trimmed.as_bytes(), &mut heap_buf);
            Self::push_span(
                &mut self.staging_suffix_bytes,
                &mut self.staging_suffix_offsets,
                &heap_buf[..len],
            );
        }
    }

    pub fn add_exact(&mut self, raw: &str) {
        let trimmed = trim_domain_str(raw);
        if trimmed.is_empty() {
            return;
        }
        let mut stack_buf = [0u8; STACK_DOMAIN_CAP];
        if trimmed.len() <= STACK_DOMAIN_CAP {
            let len = write_lower_ascii(trimmed.as_bytes(), &mut stack_buf);
            Self::push_span(
                &mut self.staging_exact_bytes,
                &mut self.staging_exact_offsets,
                &stack_buf[..len],
            );
        } else {
            let mut heap_buf = vec![0u8; trimmed.len()];
            let len = write_lower_ascii(trimmed.as_bytes(), &mut heap_buf);
            Self::push_span(
                &mut self.staging_exact_bytes,
                &mut self.staging_exact_offsets,
                &heap_buf[..len],
            );
        }
    }

    pub fn add_keyword(&mut self, raw: &str) {
        let kw = raw.trim().to_ascii_lowercase();
        if !kw.is_empty() && !self.keywords.iter().any(|existing| existing == &kw) {
            self.keywords.push(kw);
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
        let mut parts = line.split_whitespace();
        if let (Some(first), Some(second)) = (parts.next(), parts.next()) {
            if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" {
                if is_domain_like(second) {
                    self.add_suffix(second);
                    return true;
                }
                return false;
            }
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
        let before = self.len();
        let decoded = maybe_decode_base64_gfwlist(raw);
        let text = decoded.as_deref().unwrap_or(raw);
        for line in text.lines() {
            self.add_rule_line(line);
        }
        self.compact();
        self.len().saturating_sub(before)
    }

    pub fn matches(&self, domain: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        let trimmed = trim_domain_str(domain);
        if trimmed.is_empty() {
            return false;
        }

        if trimmed.len() <= STACK_DOMAIN_CAP {
            let mut fwd_buf = [0u8; STACK_DOMAIN_CAP];
            let mut rev_buf = [0u8; STACK_DOMAIN_CAP];
            let fwd_len = write_lower_ascii(trimmed.as_bytes(), &mut fwd_buf);
            let rev_len = write_reversed_labels(&fwd_buf[..fwd_len], &mut rev_buf);
            self.matches_normalized(&fwd_buf[..fwd_len], &rev_buf[..rev_len])
        } else {
            let mut fwd_buf = vec![0u8; trimmed.len()];
            let mut rev_buf = vec![0u8; trimmed.len()];
            let fwd_len = write_lower_ascii(trimmed.as_bytes(), &mut fwd_buf);
            let rev_len = write_reversed_labels(&fwd_buf[..fwd_len], &mut rev_buf);
            self.matches_normalized(&fwd_buf[..fwd_len], &rev_buf[..rev_len])
        }
    }

    fn matches_normalized(&self, fwd: &[u8], rev: &[u8]) -> bool {
        // 1. Exact domain check (sorted binary search + uncompacted staging fallback)
        if !self.exact_offsets.is_empty()
            && binary_search_span(&self.exact_bytes, &self.exact_offsets, 0, fwd).is_ok()
        {
            return true;
        }
        let n_stage_exact = Self::span_count(&self.staging_exact_offsets);
        for i in 0..n_stage_exact {
            if Self::span(&self.staging_exact_bytes, &self.staging_exact_offsets, i) == fwd {
                return true;
            }
        }

        // 2. Reversed-label suffix check on compacted sorted table (monotonically advancing lower bound)
        let n_suffix = self.suffix_count();
        if n_suffix > 0 && !rev.is_empty() {
            let mut lo = 0usize;
            let mut pos = 0usize;
            while pos < rev.len() {
                let end = match rev[pos..].iter().position(|&b| b == b'.') {
                    Some(rel) => pos + rel,
                    None => rev.len(),
                };
                let prefix = &rev[..end];
                match binary_search_span(&self.suffix_bytes, &self.suffix_offsets, lo, prefix) {
                    Ok(_) => return true,
                    Err(next_lo) => {
                        lo = next_lo;
                        if lo >= n_suffix {
                            break;
                        }
                    }
                }
                pos = end + 1;
            }
        }

        // 3. Uncompacted suffix staging fallback (for ad-hoc `add_suffix` without `compact()`)
        let n_stage_suffix = Self::span_count(&self.staging_suffix_offsets);
        if n_stage_suffix > 0 && !rev.is_empty() {
            for i in 0..n_stage_suffix {
                let entry = Self::span(&self.staging_suffix_bytes, &self.staging_suffix_offsets, i);
                if rev == entry
                    || (rev.len() > entry.len()
                        && rev.starts_with(entry)
                        && rev[entry.len()] == b'.')
                {
                    return true;
                }
            }
        }

        // 4. Keyword substring check
        if !self.keywords.is_empty() {
            if let Ok(fwd_str) = std::str::from_utf8(fwd) {
                for kw in &self.keywords {
                    if fwd_str.contains(kw.as_str()) {
                        return true;
                    }
                }
            }
        }

        false
    }
}

/// Binary search `needle` inside sorted `[lo..n)` spans of `(bytes, offsets)`.
#[inline]
fn binary_search_span(bytes: &[u8], offsets: &[u32], lo_init: usize, needle: &[u8]) -> Result<usize, usize> {
    let mut lo = lo_init;
    let mut hi = offsets.len().saturating_sub(1);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let s = offsets[mid] as usize;
        let e = offsets[mid + 1] as usize;
        match bytes[s..e].cmp(needle) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return Ok(mid),
        }
    }
    Err(lo)
}

#[inline]
fn trim_domain_str(raw: &str) -> &str {
    raw.trim().trim_start_matches('.').trim_end_matches('.')
}

#[inline]
fn write_lower_ascii(src: &[u8], dst: &mut [u8]) -> usize {
    let len = src.len();
    for (d, &s) in dst[..len].iter_mut().zip(src.iter()) {
        *d = s.to_ascii_lowercase();
    }
    len
}

/// Write canonical reversed-label lowercase ASCII bytes (e.g. `b"api.Google.COM"` -> `b"com.google.api"`),
/// skipping empty labels.
#[inline]
fn write_reversed_labels(src: &[u8], dst: &mut [u8]) -> usize {
    let mut out = 0usize;
    let mut end = src.len();
    while end > 0 {
        let start = match src[..end].iter().rposition(|&b| b == b'.') {
            Some(dot) => dot + 1,
            None => 0,
        };
        let label = &src[start..end];
        if !label.is_empty() {
            if out > 0 {
                dst[out] = b'.';
                out += 1;
            }
            for &b in label {
                dst[out] = b.to_ascii_lowercase();
                out += 1;
            }
        }
        if start == 0 {
            break;
        }
        end = start - 1;
    }
    out
}

pub fn normalize_domain(raw: &str) -> String {
    trim_domain_str(raw).to_ascii_lowercase()
}

fn is_domain_like(s: &str) -> bool {
    let s = trim_domain_str(s);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncompacted_and_compacted_matching_are_identical() {
        let mut m = DomainMatcher::new();
        m.add_suffix("google.com");
        m.add_suffix(".GOOGLE.COM.");
        m.add_suffix("cn");
        m.add_exact("only.exact.org");
        m.add_keyword("tracker");

        // Before compact(): ad-hoc matching and deduplicated len() must work seamlessly
        assert_eq!(m.len(), 4);
        assert!(m.matches("google.com"));
        assert!(m.matches("sub.api.google.com"));
        assert!(!m.matches("notgoogle.com"));
        assert!(!m.matches("evil-google.com"));
        assert!(m.matches("baidu.cn"));
        assert!(m.matches("only.exact.org"));
        assert!(!m.matches("sub.only.exact.org"));
        assert!(m.matches("my-tracker-host.net"));

        // After compact(): identical results + staging buffers freed
        m.compact();
        assert!(m.staging_suffix_bytes.is_empty());
        assert!(m.staging_exact_bytes.is_empty());
        assert_eq!(m.len(), 4);
        assert!(m.matches("google.com"));
        assert!(m.matches("sub.api.google.com"));
        assert!(!m.matches("notgoogle.com"));
        assert!(!m.matches("evil-google.com"));
        assert!(m.matches("baidu.cn"));
        assert!(m.matches("only.exact.org"));
        assert!(!m.matches("sub.only.exact.org"));
        assert!(m.matches("my-tracker-host.net"));

        // Incremental additions after compact() merge cleanly
        m.add_suffix("github.io");
        assert!(m.matches("docs.github.io"));
        assert_eq!(m.len(), 5);
        m.compact();
        assert_eq!(m.len(), 5);
        assert!(m.matches("docs.github.io"));
        assert!(m.matches("www.google.com"));
    }

    #[test]
    fn compact_arena_350k_domains_stays_under_12mb_and_matches_accurately() {
        let mut m = DomainMatcher::new();
        let tlds = ["com", "cn", "net", "org", "io", "dev", "co.uk"];
        for i in 0..350_000usize {
            let tld = tlds[i % tlds.len()];
            let dom = format!("d{i}.site{}.{tld}", i % 997);
            m.add_suffix(&dom);
        }
        m.compact();

        assert_eq!(m.len(), 350_000);
        let heap_bytes = m.estimated_heap_bytes();
        eprintln!(
            "350k DomainMatcher compacted heap: {heap_bytes} bytes ({:.2} MiB)",
            heap_bytes as f64 / (1024.0 * 1024.0)
        );
        assert!(
            heap_bytes <= 12 * 1024 * 1024,
            "350k compacted domains used {heap_bytes} bytes (> 12 MiB limit)"
        );

        // Exact & subdomain suffix matches across the range
        let mid_idx = 175_000usize;
        let last_idx = 349_999usize;
        let mid_dom = format!("d{mid_idx}.site{}.{}", mid_idx % 997, tlds[mid_idx % tlds.len()]);
        let last_dom = format!("d{last_idx}.site{}.{}", last_idx % 997, tlds[last_idx % tlds.len()]);

        assert!(m.matches("d0.site0.com"));
        assert!(m.matches("a.b.d0.site0.com"));
        assert!(m.matches(&format!("WWW.{}.", mid_dom.to_ascii_uppercase())));
        assert!(m.matches(&format!("edge.{last_dom}")));

        // Strict non-matches (prefix collision, wrong parent, nonexistent)
        assert!(!m.matches("xd0.site0.com"));
        assert!(!m.matches("site0.com"));
        assert!(!m.matches("d350000.site0.com"));
        assert!(!m.matches("d0.site0.com.evil.net"));
    }

    #[test]
    fn compact_prunes_redundant_subdomains_only_in_suffix_table() {
        let mut m = DomainMatcher::new();
        m.add_suffix("example.com");
        m.add_suffix("a.example.com");
        m.add_suffix("b.a.example.com");
        m.add_suffix("example2.com");
        m.compact();

        // Only `example.com` and `example2.com` remain after pruning redundant children
        assert_eq!(m.len(), 2);
        assert!(m.matches("example.com"));
        assert!(m.matches("a.example.com"));
        assert!(m.matches("b.a.example.com"));
        assert!(m.matches("deep.sub.example.com"));
        assert!(m.matches("example2.com"));
        assert!(m.matches("sub.example2.com"));
        assert!(!m.matches("notexample.com"));
        assert!(!m.matches("example-other.com"));

        // Verify hyphenated sibling (`example-cdn.com` sorts before `a.example.com` because '-' < '.')
        let mut m2 = DomainMatcher::new();
        m2.add_suffix("example.com");
        m2.add_suffix("example-cdn.com");
        m2.add_suffix("edge.example-cdn.com");
        m2.add_suffix("a.example.com");
        m2.compact();
        assert_eq!(m2.len(), 2);
        assert!(m2.matches("a.example.com"));
        assert!(m2.matches("edge.example-cdn.com"));
        assert!(!m2.matches("other-example.com"));

        // Exact table MUST NOT prune subdomains (exact matching is strict equality)
        let mut exact_only = DomainMatcher::new();
        exact_only.add_exact("example.com");
        exact_only.add_exact("a.example.com");
        exact_only.compact();
        assert_eq!(exact_only.len(), 2);
        assert!(exact_only.matches("example.com"));
        assert!(exact_only.matches("a.example.com"));
        assert!(!exact_only.matches("b.example.com"));
    }
}
