pub mod fakeip;
pub mod wire;

use crate::config::{DnsConfig, DnsMode};
use crate::router::{Action, RuleEngine};
use crate::socks5::{bind_direct_udp, socks5_connect, TargetAddr};
use fakeip::{FakeIpPool, RealIpCache};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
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
    rules: Arc<RwLock<RuleEngine>>,
    upstream_socks: Arc<dyn Fn() -> String + Send + Sync>,
    pub fakeip: Arc<FakeIpPool>,
    pub realip_cache: Arc<RealIpCache>,
    resp_cache: RwLock<HashMap<(String, u16), CachedReply>>,
}

impl SplitDnsService {
    pub fn new(
        cfg: DnsConfig,
        so_mark: u32,
        rules: Arc<RwLock<RuleEngine>>,
        upstream_socks: Arc<dyn Fn() -> String + Send + Sync>,
    ) -> Arc<Self> {
        let fakeip = Arc::new(FakeIpPool::new(&cfg.fakeip_v4, &cfg.fakeip_v6));
        let realip_cache = Arc::new(RealIpCache::new(cfg.cache_size, Duration::from_secs(600)));
        Arc::new(Self {
            cfg,
            so_mark,
            rules,
            upstream_socks,
            fakeip,
            realip_cache,
            resp_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.cfg.mode == DnsMode::Fakeip && self.fakeip.is_fake_ip(ip)
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        if self.cfg.mode == DnsMode::Fakeip && self.fakeip.is_fake_ip(ip) {
            return self.fakeip.lookup(ip);
        }
        self.realip_cache.lookup(ip)
    }

    pub async fn resolve_remote_ip(&self, domain: &str, prefer_v6: bool) -> Option<IpAddr> {
        let qtype = if prefer_v6 { QTYPE_AAAA } else { QTYPE_A };
        let req = build_query(0x4242, domain, qtype);
        let resp = self.query_remote_tcp(&req).await.ok()?;
        let ips = extract_answer_ips(&resp);
        if let Some(ip) = ips.first().copied() {
            self.realip_cache.insert(ip, domain);
            return Some(ip);
        }
        if prefer_v6 {
            let req4 = build_query(0x4243, domain, QTYPE_A);
            let resp4 = self.query_remote_tcp(&req4).await.ok()?;
            let ips4 = extract_answer_ips(&resp4);
            if let Some(ip) = ips4.first().copied() {
                self.realip_cache.insert(ip, domain);
                return Some(ip);
            }
        }
        None
    }

    pub async fn handle_query(&self, req: &[u8]) -> io::Result<Vec<u8>> {
        let Some(q) = parse_question(req) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed DNS query"));
        };

        let action = self.rules.read().unwrap().decide_dns(&q.name);

        if action == Action::Block && self.cfg.adblock_enabled {
            return Ok(build_nxdomain(req, &q));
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

        let cache_key = (q.name.clone(), q.qtype);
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
            self.realip_cache.insert(ip, &q.name);
        }
        self.put_cached(cache_key, resp.clone());
        Ok(resp)
    }

    fn get_cached(&self, key: &(String, u16)) -> Option<Vec<u8>> {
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

    fn put_cached(&self, key: (String, u16), payload: Vec<u8>) {
        if self.cfg.cache_size == 0 {
            return;
        }
        let now = Instant::now();
        let mut cache = self.resp_cache.write().unwrap();
        if cache.len() >= self.cfg.cache_size {
            cache.retain(|_, v| v.expires_at > now);
            if cache.len() >= self.cfg.cache_size {
                cache.clear();
            }
        }
        cache.insert(
            key,
            CachedReply {
                payload,
                expires_at: now + Duration::from_secs(120),
            },
        );
    }

    async fn query_cn_udp(&self, req: &[u8]) -> io::Result<Vec<u8>> {
        let mut last_err = io::Error::new(io::ErrorKind::Other, "no CN DNS configured");
        for srv in &self.cfg.cn_servers {
            let Ok(addr) = normalize_dns_addr(srv) else {
                continue;
            };
            let sock = match bind_direct_udp(addr.is_ipv6(), self.so_mark) {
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
            let mut buf = vec![0u8; 4096];
            match tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Ok(Err(e)) => last_err = e,
                Err(_) => last_err = io::Error::new(io::ErrorKind::TimedOut, "CN DNS timeout"),
            }
        }
        Err(last_err)
    }

    async fn query_remote_tcp(&self, req: &[u8]) -> io::Result<Vec<u8>> {
        let proxy_addr = (self.upstream_socks)();
        let mut last_err = io::Error::new(io::ErrorKind::Other, "no remote DNS configured");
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

async fn query_dns_over_socks5_tcp(
    proxy_addr: &str,
    dns_target: &TargetAddr,
    req: &[u8],
) -> io::Result<Vec<u8>> {
    let mut stream = socks5_connect(proxy_addr, dns_target, Duration::from_secs(4)).await?;
    let mut framed = Vec::with_capacity(2 + req.len());
    framed.extend_from_slice(&(req.len() as u16).to_be_bytes());
    framed.extend_from_slice(req);
    stream.write_all(&framed).await?;

    let mut len_b = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut len_b))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "remote DNS TCP timeout"))??;
    let resp_len = u16::from_be_bytes(len_b) as usize;
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "remote DNS read timeout"))??;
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
