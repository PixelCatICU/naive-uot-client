pub mod fakeip;
pub mod wire;

use crate::config::{DnsConfig, DnsMode};
use crate::router::{Action, RuleEngine};
use crate::socks5::{bind_direct_udp, socks5_connect, TargetAddr};
use fakeip::{is_rfc2544_benchmark, FakeIpPool, RealIpCache};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wire::{
    build_empty_noerror, build_ip_response, build_nxdomain, build_query, extract_answer_ips,
    parse_question, QTYPE_A, QTYPE_AAAA,
};

struct CachedReply {
    payload: Vec<u8>,
    expires_at: Instant,
}

pub struct SplitDnsService {
    cfg: DnsConfig,
    so_mark: u32,
    pub outbound_ifindex: u32,
    rules: Arc<RwLock<RuleEngine>>,
    upstream_socks: Arc<dyn Fn() -> String + Send + Sync>,
    pub fakeip: Arc<FakeIpPool>,
    pub realip_cache: Arc<RealIpCache>,
    /// Keyed by `(qname, qtype, is_proxy)` so Direct (CN) and Proxy (remote) answers never collide.
    resp_cache: RwLock<HashMap<(String, u16, bool), CachedReply>>,
    next_txid: AtomicU16,
    ipv6_enabled: AtomicBool,
}

impl SplitDnsService {
    pub fn new(
        cfg: DnsConfig,
        so_mark: u32,
        rules: Arc<RwLock<RuleEngine>>,
        upstream_socks: Arc<dyn Fn() -> String + Send + Sync>,
    ) -> Arc<Self> {
        Self::new_with_outbound(cfg, so_mark, 0, rules, upstream_socks)
    }

    pub fn new_with_outbound(
        cfg: DnsConfig,
        so_mark: u32,
        outbound_ifindex: u32,
        rules: Arc<RwLock<RuleEngine>>,
        upstream_socks: Arc<dyn Fn() -> String + Send + Sync>,
    ) -> Arc<Self> {
        let fakeip = Arc::new(FakeIpPool::new(&cfg.fakeip_v4, &cfg.fakeip_v6));
        let realip_cache = Arc::new(RealIpCache::new(cfg.cache_size, Duration::from_secs(600)));
        Arc::new(Self {
            cfg,
            so_mark,
            outbound_ifindex,
            rules,
            upstream_socks,
            fakeip,
            realip_cache,
            resp_cache: RwLock::new(HashMap::new()),
            next_txid: AtomicU16::new(0x1001),
            ipv6_enabled: AtomicBool::new(true),
        })
    }

    pub fn set_ipv6_enabled(&self, enabled: bool) {
        self.ipv6_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.cfg.mode == DnsMode::Fakeip && self.fakeip.is_fake_ip(ip)
    }

    /// Returns true if `ip` falls inside the configured FakeIP subnet or RFC 2544 `198.18.0.0/15`,
    /// regardless of current DNS mode (prevents stale FakeIPs from ever reaching upstream proxies).
    pub fn is_fakeip_range(&self, ip: IpAddr) -> bool {
        self.fakeip.is_fake_ip(ip) || is_rfc2544_benchmark(ip)
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        if self.fakeip.is_fake_ip(ip) {
            if let Some(d) = self.fakeip.lookup(ip) {
                return Some(d);
            }
        }
        self.realip_cache.lookup(ip)
    }

    fn alloc_txid(&self) -> u16 {
        let id = self.next_txid.fetch_add(1, Ordering::Relaxed);
        if id == 0 { 1 } else { id }
    }

    pub async fn resolve_remote_ip(&self, domain: &str, prefer_v6: bool) -> Option<IpAddr> {
        let qtype = if prefer_v6 { QTYPE_AAAA } else { QTYPE_A };
        let req = build_query(self.alloc_txid(), domain, qtype);
        let resp = self.query_remote_tcp(&req).await.ok()?;
        let ips = extract_answer_ips(&resp);
        if let Some(ip) = ips.into_iter().find(|&ip| !self.is_fakeip_range(ip)) {
            self.realip_cache.insert(ip, domain);
            return Some(ip);
        }
        if prefer_v6 {
            let req4 = build_query(self.alloc_txid(), domain, QTYPE_A);
            let resp4 = self.query_remote_tcp(&req4).await.ok()?;
            let ips4 = extract_answer_ips(&resp4);
            if let Some(ip) = ips4.into_iter().find(|&ip| !self.is_fakeip_range(ip)) {
                self.realip_cache.insert(ip, domain);
                return Some(ip);
            }
        }
        None
    }

    pub async fn resolve_direct_ip(&self, domain: &str, prefer_v6: bool) -> Option<IpAddr> {
        let qtype = if prefer_v6 { QTYPE_AAAA } else { QTYPE_A };
        let req = build_query(self.alloc_txid(), domain, qtype);
        if let Ok(resp) = self.query_cn_udp(&req).await {
            if let Some(ip) = extract_answer_ips(&resp)
                .into_iter()
                .find(|&ip| !self.is_fakeip_range(ip))
            {
                self.realip_cache.insert(ip, domain);
                return Some(ip);
            }
        }
        if prefer_v6 {
            let req4 = build_query(self.alloc_txid(), domain, QTYPE_A);
            if let Ok(resp4) = self.query_cn_udp(&req4).await {
                if let Some(ip) = extract_answer_ips(&resp4)
                    .into_iter()
                    .find(|&ip| !self.is_fakeip_range(ip))
                {
                    self.realip_cache.insert(ip, domain);
                    return Some(ip);
                }
            }
        }
        None
    }

    pub fn clear_cache(&self) {
        self.resp_cache.write().unwrap().clear();
    }

    pub async fn handle_query(&self, req: &[u8]) -> io::Result<Vec<u8>> {
        let Some(q) = parse_question(req) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed DNS query"));
        };

        let action = self.rules.read().unwrap().decide_dns(&q.name);

        if action == Action::Block && self.cfg.adblock_enabled {
            return Ok(build_nxdomain(req, &q));
        }

        if !self.ipv6_enabled.load(Ordering::Relaxed) && q.qtype == QTYPE_AAAA {
            return Ok(build_empty_noerror(req, &q));
        }

        if action == Action::Proxy && self.cfg.filter_proxy_aaaa && q.qtype == QTYPE_AAAA {
            return Ok(build_empty_noerror(req, &q));
        }

        if action == Action::Proxy && self.cfg.mode == DnsMode::Fakeip {
            if q.qtype == QTYPE_A {
                let ip = self.fakeip.allocate_v4(&q.name);
                return Ok(build_ip_response(req, &q, IpAddr::V4(ip), 1));
            }
            if q.qtype == QTYPE_AAAA {
                let ip = self.fakeip.allocate_v6(&q.name);
                return Ok(build_ip_response(req, &q, IpAddr::V6(ip), 1));
            }
        }

        let cache_key = (q.name.clone(), q.qtype, action == Action::Proxy);
        if let Some(mut cached) = self.get_cached(&cache_key) {
            if cached.len() >= 2 {
                cached[0] = req[0];
                cached[1] = req[1];
                return Ok(cached);
            }
        }

        let resp = match action {
            Action::Direct => self.query_cn_udp(req).await?,
            Action::Proxy => self.query_remote_tcp(req).await?,
            Action::Block => return Ok(build_nxdomain(req, &q)),
        };

        for ip in extract_answer_ips(&resp) {
            if !self.is_fakeip_range(ip) {
                self.realip_cache.insert(ip, &q.name);
            }
        }
        // Only cache non-truncated NOERROR (0) or NXDOMAIN (3) responses
        if resp.len() >= 12 && (resp[2] & 0x02) == 0 {
            let rcode = resp[3] & 0x0f;
            if rcode == 0 {
                self.put_cached(cache_key, resp.clone(), Duration::from_secs(120));
            } else if rcode == 3 {
                self.put_cached(cache_key, resp.clone(), Duration::from_secs(30));
            }
        }
        Ok(resp)
    }

    fn get_cached(&self, key: &(String, u16, bool)) -> Option<Vec<u8>> {
        let now = Instant::now();
        let cache = self.resp_cache.read().unwrap();
        cache.get(key).and_then(|e| {
            if e.expires_at > now {
                Some(e.payload.clone())
            } else {
                None
            }
        })
    }

    fn put_cached(&self, key: (String, u16, bool), payload: Vec<u8>, ttl: Duration) {
        if self.cfg.cache_size == 0 {
            return;
        }
        let now = Instant::now();
        let mut cache = self.resp_cache.write().unwrap();
        if cache.len() >= self.cfg.cache_size {
            cache.retain(|_, v| v.expires_at > now);
            if cache.len() >= self.cfg.cache_size {
                let mut entries: Vec<((String, u16, bool), Instant)> = cache
                    .iter()
                    .map(|(k, v)| (k.clone(), v.expires_at))
                    .collect();
                entries.sort_unstable_by_key(|(_, exp)| *exp);
                let evict_n = entries.len() / 2;
                for (k, _) in entries.into_iter().take(evict_n) {
                    cache.remove(&k);
                }
            }
        }
        cache.insert(
            key,
            CachedReply {
                payload,
                expires_at: now + ttl,
            },
        );
    }

    async fn query_cn_udp(&self, req: &[u8]) -> io::Result<Vec<u8>> {
        if req.len() < 12 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "DNS query too short"));
        }
        let mut last_err = io::Error::other("no CN DNS configured");
        for srv in &self.cfg.cn_servers {
            let Ok(addr) = normalize_dns_addr(srv) else {
                continue;
            };
            // Do not bind loopback DNS servers to a physical NIC (en0) on macOS.
            let eff_ifindex = if addr.ip().is_loopback() {
                0
            } else {
                self.outbound_ifindex
            };
            let sock = match bind_direct_udp(addr.is_ipv6(), self.so_mark, eff_ifindex) {
                Ok(s) => s,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            if let Err(e) = sock.send_to(req, addr).await {
                last_err = e;
                continue;
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut buf = vec![0u8; 4096];
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    last_err = io::Error::new(io::ErrorKind::TimedOut, "CN DNS timeout");
                    break;
                }
                match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, peer))) => {
                        if !peer_matches(peer, addr) {
                            continue;
                        }
                        if n < 12 || buf[0] != req[0] || buf[1] != req[1] || (buf[2] & 0x80) == 0 {
                            // Ignore stray/spoofed packet with mismatched TXID or non-response QR bit
                            continue;
                        }
                        buf.truncate(n);
                        return Ok(buf);
                    }
                    Ok(Err(e)) => {
                        last_err = e;
                        break;
                    }
                    Err(_) => {
                        last_err = io::Error::new(io::ErrorKind::TimedOut, "CN DNS timeout");
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    async fn query_remote_tcp(&self, req: &[u8]) -> io::Result<Vec<u8>> {
        let proxy_addr = (self.upstream_socks)();
        let mut last_err = io::Error::other("no remote DNS configured");
        for srv in &self.cfg.remote_servers {
            let Ok(addr) = normalize_dns_addr(srv) else {
                continue;
            };
            match query_dns_over_socks5_tcp(&proxy_addr, &TargetAddr::Ip(addr), req).await {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

fn peer_matches(peer: SocketAddr, expected: SocketAddr) -> bool {
    if peer.port() != expected.port() {
        return false;
    }
    match (peer.ip(), expected.ip()) {
        (a, b) if a == b => true,
        (IpAddr::V6(v6), IpAddr::V4(v4)) => v6.to_ipv4_mapped() == Some(v4),
        (IpAddr::V4(v4), IpAddr::V6(v6)) => v6.to_ipv4_mapped() == Some(v4),
        _ => false,
    }
}

async fn query_dns_over_socks5_tcp(
    proxy_addr: &str,
    dns_target: &TargetAddr,
    req: &[u8],
) -> io::Result<Vec<u8>> {
    if req.len() < 12 || req.len() > u16::MAX as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS query length"));
    }
    let mut stream = socks5_connect(proxy_addr, dns_target, Duration::from_secs(4)).await?;
    let mut framed = Vec::with_capacity(2 + req.len());
    framed.extend_from_slice(&(req.len() as u16).to_be_bytes());
    framed.extend_from_slice(req);
    tokio::time::timeout(Duration::from_secs(4), stream.write_all(&framed))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "remote DNS write timeout"))??;

    let mut len_b = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut len_b))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "remote DNS TCP timeout"))??;
    let resp_len = u16::from_be_bytes(len_b) as usize;
    if resp_len < 12 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "remote DNS reply too short"));
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "remote DNS read timeout"))??;
    if resp[0] != req[0] || resp[1] != req[1] || (resp[2] & 0x80) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "remote DNS reply TXID/QR mismatch",
        ));
    }
    Ok(resp)
}

fn normalize_dns_addr(raw: &str) -> Result<SocketAddr, String> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(format!("invalid DNS addr: {raw}"))
}
