pub mod mixed;
pub mod tun_stack;

use crate::config::AppConfig;
use crate::dns::SplitDnsService;
use crate::log_buf::{LogCategory, LogStore};
use crate::router::{Action, RuleEngine};
use crate::sniff::{sniff_tcp, SniffResult};
use crate::socks5::{
    bind_direct_udp, dial_direct_happy_eyeballs, socks5_connect_addr, TargetAddr,
};
use crate::uot::UotConn;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub struct TrafficStats {
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub active_tcp: AtomicU64,
    pub active_udp: AtomicU64,
    pub start_time: Instant,
}

impl Default for TrafficStats {
    fn default() -> Self {
        Self {
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            active_tcp: AtomicU64::new(0),
            active_udp: AtomicU64::new(0),
            start_time: Instant::now(),
        }
    }
}

const DIRECT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DIRECT_DNS_CACHE_MAX_ENTRIES: usize = 1024;
const RELAY_BUF_SIZE: usize = 65536;

struct DirectDnsEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Lightweight bounded TTL cache for direct-outbound domain resolutions (60s TTL, max 1024 entries).
#[derive(Default)]
pub struct DirectDnsCache {
    entries: RwLock<HashMap<String, DirectDnsEntry>>,
}

impl DirectDnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, domain: &str) -> Option<Vec<IpAddr>> {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let now = Instant::now();
        let map = self.entries.read().unwrap();
        map.get(&key)
            .filter(|e| e.expires_at > now && !e.ips.is_empty())
            .map(|e| e.ips.clone())
    }

    pub fn insert(&self, domain: &str, ips: Vec<IpAddr>) {
        if ips.is_empty() {
            return;
        }
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut map = self.entries.write().unwrap();
        if map.len() >= DIRECT_DNS_CACHE_MAX_ENTRIES && !map.contains_key(&key) {
            map.retain(|_, v| v.expires_at > now);
            if map.len() >= DIRECT_DNS_CACHE_MAX_ENTRIES {
                let mut oldest: Vec<(String, Instant)> = map
                    .iter()
                    .map(|(k, v)| (k.clone(), v.expires_at))
                    .collect();
                oldest.sort_unstable_by_key(|(_, exp)| *exp);
                let evict_n = (oldest.len() / 2).max(1);
                for (k, _) in oldest.into_iter().take(evict_n) {
                    map.remove(&k);
                }
            }
        }
        map.insert(
            key,
            DirectDnsEntry {
                ips,
                expires_at: now + DIRECT_DNS_CACHE_TTL,
            },
        );
    }

    pub fn clear(&self) {
        self.entries.write().unwrap().clear();
    }

    pub fn len(&self) -> usize {
        self.entries.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone)]
struct BackupUpstream {
    socks: Option<String>,
    addr: Option<SocketAddr>,
    uot_version: u8,
    failover_enabled: bool,
}

pub struct UpstreamManager {
    pub primary_socks: String,
    pub primary_addr: SocketAddr,
    primary_uot_version: AtomicU8,
    backup: RwLock<BackupUpstream>,
    using_backup: AtomicBool,
    logs: LogStore,
}

impl UpstreamManager {
    pub fn new(
        primary_socks: String,
        backup_socks: Option<String>,
        failover_enabled: bool,
        logs: LogStore,
    ) -> Arc<Self> {
        Self::new_with_uot(primary_socks, 2, backup_socks, 2, failover_enabled, logs)
    }

    pub fn new_with_uot(
        primary_socks: String,
        primary_uot_version: u8,
        backup_socks: Option<String>,
        backup_uot_version: u8,
        failover_enabled: bool,
        logs: LogStore,
    ) -> Arc<Self> {
        let primary_addr = primary_socks
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 10808)));
        let backup_addr = backup_socks
            .as_deref()
            .and_then(|s| s.parse::<SocketAddr>().ok());
        Arc::new(Self {
            primary_socks,
            primary_addr,
            primary_uot_version: AtomicU8::new(primary_uot_version),
            backup: RwLock::new(BackupUpstream {
                socks: backup_socks,
                addr: backup_addr,
                uot_version: backup_uot_version,
                failover_enabled,
            }),
            using_backup: AtomicBool::new(false),
            logs,
        })
    }

    pub fn set_primary_uot_version(&self, uot_version: u8) {
        self.primary_uot_version.store(uot_version, Ordering::Release);
    }

    pub fn reconfigure_backup(&self, backup_socks: Option<String>, failover_enabled: bool) {
        self.reconfigure_backup_with_uot(backup_socks, 2, failover_enabled);
    }

    pub fn reconfigure_backup_with_uot(
        &self,
        backup_socks: Option<String>,
        backup_uot_version: u8,
        failover_enabled: bool,
    ) {
        let addr = backup_socks
            .as_deref()
            .and_then(|s| s.parse::<SocketAddr>().ok());
        let mut bak = self.backup.write().unwrap();
        bak.socks = backup_socks;
        bak.addr = addr;
        bak.uot_version = backup_uot_version;
        bak.failover_enabled = failover_enabled;
        self.using_backup.store(false, Ordering::Release);
    }

    pub fn active_uot_version(&self) -> u8 {
        if self.using_backup.load(Ordering::Acquire) {
            let bak = self.backup.read().unwrap();
            if bak.failover_enabled && bak.socks.is_some() {
                return bak.uot_version;
            }
        }
        self.primary_uot_version.load(Ordering::Acquire)
    }

    pub fn backup_port(&self) -> Option<u16> {
        self.backup.read().unwrap().addr.map(|a| a.port())
    }

    pub fn active_socks(&self) -> String {
        if self.using_backup.load(Ordering::Acquire) {
            let bak = self.backup.read().unwrap();
            if bak.failover_enabled {
                if let Some(ref b) = bak.socks {
                    return b.clone();
                }
            }
        }
        self.primary_socks.clone()
    }

    pub fn active_socks_addr(&self) -> SocketAddr {
        if self.using_backup.load(Ordering::Acquire) {
            let bak = self.backup.read().unwrap();
            if bak.failover_enabled {
                if let Some(b) = bak.addr {
                    return b;
                }
            }
        }
        self.primary_addr
    }

    pub fn is_using_backup(&self) -> bool {
        if !self.using_backup.load(Ordering::Acquire) {
            return false;
        }
        let bak = self.backup.read().unwrap();
        bak.failover_enabled && bak.socks.is_some()
    }

    pub fn spawn_failover_loop(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        {
            let bak = self.backup.read().unwrap();
            if !bak.failover_enabled || bak.socks.is_none() {
                return None;
            }
        }
        let mgr = self.clone();
        Some(tokio::spawn(async move {
            let probe = TargetAddr::Domain("www.gstatic.com".to_string(), 80);
            let mut fails = 0u32;
            let mut recovers = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let ok = socks5_connect_addr(mgr.primary_addr, &probe, Duration::from_secs(5))
                    .await
                    .is_ok();
                if ok {
                    fails = 0;
                    if mgr.using_backup.load(Ordering::Acquire) {
                        recovers += 1;
                        if recovers >= 2 {
                            mgr.using_backup.store(false, Ordering::Release);
                            recovers = 0;
                            mgr.logs.push(
                                LogCategory::Router,
                                "Primary node recovered; switched back from backup",
                            );
                        }
                    }
                } else {
                    recovers = 0;
                    if !mgr.using_backup.load(Ordering::Acquire) {
                        fails += 1;
                        if fails >= 3 {
                            mgr.using_backup.store(true, Ordering::Release);
                            fails = 0;
                            mgr.logs.push(
                                LogCategory::Router,
                                "Primary node failed 3 probes; switched to backup node",
                            );
                        }
                    }
                }
            }
        }))
    }
}

pub struct RouterContext {
    pub cfg: AppConfig,
    pub rules: Arc<RwLock<RuleEngine>>,
    pub dns: Arc<SplitDnsService>,
    pub direct_dns_cache: DirectDnsCache,
    pub upstream: Arc<UpstreamManager>,
    pub stats: Arc<TrafficStats>,
    pub logs: LogStore,
    pub so_mark: u32,
    pub outbound_ifindex: u32,
    pub mixed_listen_port: u16,
}

impl RouterContext {
    /// Guard against infinite self-connect fork-bombs when a client or TUN probe targets
    /// our own TUN `/30` or `/126` subnet or our own local mixed/SOCKS listener ports.
    #[inline]
    pub fn is_self_or_tun_loop_target(&self, sa: SocketAddr) -> bool {
        if tun_stack::is_tun_interface_subnet(sa.ip()) {
            return true;
        }
        let is_local = match sa.ip() {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|m| m.is_loopback() || m.is_unspecified())
            }
        };
        if !is_local || sa.port() == 0 {
            return false;
        }
        let p = sa.port();
        (self.mixed_listen_port != 0 && p == self.mixed_listen_port)
            || p == self.upstream.primary_addr.port()
            || self.upstream.backup_port() == Some(p)
    }
}

/// Serve RFC 1035 2-byte length-prefixed DNS-over-TCP queries directed to the virtual TUN DNS
/// (`172.19.0.2:53` / `[fdfe:dcba:9876::2]:53`), preventing TCP port 53 fallback from dialing
/// `172.19.0.2:53` directly back into the TUN interface.
async fn serve_virtual_dns_tcp<S>(
    ctx: &RouterContext,
    mut client: S,
    initial_payload: Vec<u8>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut pending = initial_payload;
    let mut read_pos = 0usize;
    let mut tmp = [0u8; 2048];

    loop {
        while pending.len().saturating_sub(read_pos) < 2 {
            match tokio::time::timeout(Duration::from_secs(5), client.read(&mut tmp)).await {
                Ok(Ok(0)) => return Ok(()),
                Ok(Ok(n)) => pending.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            }
        }
        let qlen = u16::from_be_bytes([pending[read_pos], pending[read_pos + 1]]) as usize;
        read_pos += 2;
        if !(12..=4096).contains(&qlen) {
            return Ok(());
        }
        while pending.len().saturating_sub(read_pos) < qlen {
            match tokio::time::timeout(Duration::from_secs(5), client.read(&mut tmp)).await {
                Ok(Ok(0)) => return Ok(()),
                Ok(Ok(n)) => pending.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            }
        }
        let req = &pending[read_pos..read_pos + qlen];
        ctx.stats
            .tx_bytes
            .fetch_add((2 + qlen) as u64, Ordering::Relaxed);
        let Ok(resp) = ctx.dns.handle_query(req).await else {
            return Ok(());
        };
        read_pos += qlen;
        if read_pos == pending.len() {
            pending.clear();
            read_pos = 0;
        }
        if resp.len() > u16::MAX as usize {
            return Ok(());
        }
        let mut framed = Vec::with_capacity(2 + resp.len());
        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        framed.extend_from_slice(&resp);
        tokio::time::timeout(Duration::from_secs(5), client.write_all(&framed))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP write timeout"))??;
        let _ = client.flush().await;
        ctx.stats
            .rx_bytes
            .fetch_add(framed.len() as u64, Ordering::Relaxed);
    }
}

pub async fn relay_tcp<S>(
    ctx: Arc<RouterContext>,
    initial_target: TargetAddr,
    mut client: S,
    initial_payload: Vec<u8>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ctx.stats.active_tcp.fetch_add(1, Ordering::Relaxed);
    let _guard = ActiveCounter(&ctx.stats.active_tcp);

    if ctx.cfg.dns.enabled {
        if let TargetAddr::Ip(sa) = initial_target {
            if tun_stack::is_tun_virtual_dns(sa.ip(), sa.port()) {
                return serve_virtual_dns_tcp(&ctx, client, initial_payload).await;
            }
        }
    }

    let mut first_buf = initial_payload;
    let mut dst_domain: Option<String>;
    let mut dst_ip: Option<IpAddr> = None;
    let dst_port = initial_target.port();
    let mut is_fake_ip = false;

    match &initial_target {
        TargetAddr::Domain(d, _) => {
            if let Ok(ip) = d.parse::<IpAddr>() {
                if ctx.dns.is_fake_ip(ip) || ctx.dns.is_fakeip_range(ip) {
                    is_fake_ip = true;
                    dst_domain = ctx.dns.lookup_domain(ip);
                } else {
                    dst_ip = Some(ip);
                    dst_domain = ctx.dns.lookup_domain(ip);
                }
            } else {
                dst_domain = Some(d.clone());
            }
        }
        TargetAddr::Ip(sa) => {
            if ctx.dns.is_fake_ip(sa.ip()) || ctx.dns.is_fakeip_range(sa.ip()) {
                is_fake_ip = true;
                dst_domain = ctx.dns.lookup_domain(sa.ip());
            } else {
                dst_ip = Some(sa.ip());
                dst_domain = ctx.dns.lookup_domain(sa.ip());
            }
        }
    }

    if dst_domain.is_none() && first_buf.is_empty() {
        let mut peek = vec![0u8; 2048];
        let peek_timeout = if is_fake_ip {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(120)
        };
        match tokio::time::timeout(peek_timeout, client.read(&mut peek)).await {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(n)) => {
                peek.truncate(n);
                first_buf = peek;
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {} // Server-speaks-first protocol (e.g. SSH/SMTP)
        }
    }
    if dst_domain.is_none() && !first_buf.is_empty() {
        if let Some(SniffResult::TlsSni(s) | SniffResult::HttpHost(s)) = sniff_tcp(&first_buf) {
            dst_domain = Some(s);
        }
    }

    // Strict FakeIP anti-SSRF guard: never leak 198.18.0.0/15 or FakeIP range upstream without domain
    if is_fake_ip && dst_domain.is_none() {
        return Ok(());
    }

    let action = ctx
        .rules
        .read()
        .unwrap()
        .decide(dst_domain.as_deref(), dst_ip, false, dst_port);

    match action {
        Action::Block => return Ok(()),
        Action::Direct => {
            let mut connect_addrs: Vec<SocketAddr> = match dst_ip {
                Some(ip) => vec![SocketAddr::new(ip, dst_port)],
                None => {
                    let Some(ref dom) = dst_domain else {
                        return Ok(());
                    };
                    let ips = if let Some(cached) = ctx.direct_dns_cache.get(dom) {
                        cached
                    } else {
                        let mut resolved = Vec::new();
                        if ctx.outbound_ifindex != 0 || ctx.so_mark != 0 {
                            // Anti-loop in macOS/Linux TUN mode: system DNS may point to 172.19.0.2
                            // or lack SO_MARK, so resolve via SplitDnsService::resolve_direct_ip
                            // (bound to outbound_ifindex / so_mark) instead of OS lookup_host!
                            if let Some(ip) = ctx.dns.resolve_direct_ip(dom, false).await {
                                if !ctx.dns.is_fakeip_range(ip) {
                                    resolved.push(ip);
                                }
                            }
                        } else {
                            if let Ok(addrs) = tokio::net::lookup_host((dom.as_str(), dst_port)).await {
                                for sa in addrs {
                                    let ip = sa.ip();
                                    if !ctx.dns.is_fakeip_range(ip) && !resolved.contains(&ip) {
                                        resolved.push(ip);
                                    }
                                }
                            }
                            if resolved.is_empty() {
                                if let Some(ip) = ctx.dns.resolve_direct_ip(dom, false).await {
                                    if !ctx.dns.is_fakeip_range(ip) {
                                        resolved.push(ip);
                                    }
                                }
                            }
                        }
                        if !resolved.is_empty() {
                            ctx.direct_dns_cache.insert(dom, resolved.clone());
                        }
                        resolved
                    };
                    if ips.is_empty() {
                        return Ok(());
                    }
                    ips.into_iter()
                        .map(|ip| SocketAddr::new(ip, dst_port))
                        .collect()
                }
            };
            connect_addrs.retain(|&sa| !ctx.is_self_or_tun_loop_target(sa));
            if connect_addrs.is_empty() {
                return Ok(());
            }
            let mut remote = dial_direct_happy_eyeballs(
                &connect_addrs,
                ctx.so_mark,
                ctx.outbound_ifindex,
                Duration::from_secs(8),
            )
            .await?;
            if !first_buf.is_empty() {
                remote.write_all(&first_buf).await?;
                ctx.stats.tx_bytes.fetch_add(first_buf.len() as u64, Ordering::Relaxed);
            }
            let mut counted_client = CountingStream {
                inner: &mut client,
                tx_bytes: &ctx.stats.tx_bytes,
                rx_bytes: &ctx.stats.rx_bytes,
            };
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut counted_client,
                &mut remote,
                RELAY_BUF_SIZE,
                RELAY_BUF_SIZE,
            )
            .await;
        }
        Action::Proxy => {
            let target = if let Some(dom) = dst_domain {
                TargetAddr::Domain(dom, dst_port)
            } else {
                if let TargetAddr::Ip(sa) = initial_target {
                    if ctx.dns.is_fakeip_range(sa.ip()) {
                        return Ok(());
                    }
                }
                initial_target
            };
            let socks_addr = ctx.upstream.active_socks_addr();
            let mut remote =
                socks5_connect_addr(socks_addr, &target, Duration::from_secs(10)).await?;
            if !first_buf.is_empty() {
                remote.write_all(&first_buf).await?;
                ctx.stats.tx_bytes.fetch_add(first_buf.len() as u64, Ordering::Relaxed);
            }
            let mut counted_client = CountingStream {
                inner: &mut client,
                tx_bytes: &ctx.stats.tx_bytes,
                rx_bytes: &ctx.stats.rx_bytes,
            };
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut counted_client,
                &mut remote,
                RELAY_BUF_SIZE,
                RELAY_BUF_SIZE,
            )
            .await;
        }
    }
    Ok(())
}

struct ActiveCounter<'a>(&'a AtomicU64);
impl Drop for ActiveCounter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Zero-copy stream wrapper around the client side of a TCP relay that updates
/// `tx_bytes` (read from client) and `rx_bytes` (written to client) in real time
/// on every I/O chunk, rather than waiting for `copy_bidirectional` to return.
struct CountingStream<'a, S> {
    inner: &'a mut S,
    tx_bytes: &'a AtomicU64,
    rx_bytes: &'a AtomicU64,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let added = buf.filled().len().saturating_sub(before);
            if added > 0 {
                self.tx_bytes.fetch_add(added as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.rx_bytes.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.rx_bytes.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

#[derive(Debug, Clone)]
pub struct UdpReply {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Vec<u8>,
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct UdpSessionKey {
    client: SocketAddr,
    is_proxy: bool,
    is_v6: bool,
}

struct UdpSessionHandle {
    id: u64,
    tx: mpsc::Sender<(SocketAddr, TargetAddr, Vec<u8>)>,
    last_active_ms: Arc<AtomicU64>,
}

pub struct UdpRelayPool {
    ctx: Arc<RouterContext>,
    reply_tx: mpsc::Sender<UdpReply>,
    sessions: Arc<RwLock<HashMap<UdpSessionKey, UdpSessionHandle>>>,
    start_time: Instant,
    next_session_id: AtomicU64,
    reaper_task: StdMutex<Option<JoinHandle<()>>>,
}

impl Drop for UdpRelayPool {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.reaper_task.lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
    }
}

impl UdpRelayPool {
    pub fn new(ctx: Arc<RouterContext>, reply_tx: mpsc::Sender<UdpReply>) -> Arc<Self> {
        let pool = Arc::new(Self {
            ctx,
            reply_tx,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            start_time: Instant::now(),
            next_session_id: AtomicU64::new(1),
            reaper_task: StdMutex::new(None),
        });
        let weak = Arc::downgrade(&pool);
        let handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let Some(reaper) = weak.upgrade() else {
                    break;
                };
                if reaper.reply_tx.is_closed() {
                    break;
                }
                let now_ms = reaper.now_ms();
                let mut map = reaper.sessions.write().unwrap();
                map.retain(|_, h| {
                    let last = h.last_active_ms.load(Ordering::Relaxed);
                    now_ms.saturating_sub(last) < 100_000
                });
            }
        });
        *pool.reaper_task.lock().unwrap() = Some(handle);
        pool
    }

    fn now_ms(&self) -> u64 {
        self.start_time.elapsed().as_millis() as u64
    }

    pub async fn handle_packet(&self, client: SocketAddr, orig_dst: SocketAddr, payload: Vec<u8>) {
        if payload.is_empty() {
            return;
        }
        // Intercept TUN DNS (port 53 to virtual DNS 172.19.0.2 / fdfe:dcba:9876::2 or any DNS when Split DNS enabled)
        if self.ctx.cfg.dns.enabled && orig_dst.port() == 53 {
            self.ctx
                .stats
                .tx_bytes
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
            if let Ok(resp) = self.ctx.dns.handle_query(&payload).await {
                self.ctx
                    .stats
                    .rx_bytes
                    .fetch_add(resp.len() as u64, Ordering::Relaxed);
                let _ = self
                    .reply_tx
                    .send(UdpReply {
                        src: orig_dst,
                        dst: client,
                        payload: resp,
                    })
                    .await;
            }
            return;
        }

        let is_fake = self.ctx.dns.is_fake_ip(orig_dst.ip()) || self.ctx.dns.is_fakeip_range(orig_dst.ip());
        let domain = self.ctx.dns.lookup_domain(orig_dst.ip());
        let dst_ip = if is_fake { None } else { Some(orig_dst.ip()) };
        let action = self
            .ctx
            .rules
            .read()
            .unwrap()
            .decide(domain.as_deref(), dst_ip, true, orig_dst.port());

        match action {
            Action::Block => (),
            Action::Proxy => {
                if !self.ctx.cfg.udp_enabled || self.ctx.upstream.active_uot_version() == 0 {
                    return;
                }
                let target = if is_fake {
                    let Some(ref dom) = domain else {
                        // Strict anti-SSRF: never forward unmapped 198.18.0.0/15 or FakeIP to UoT
                        return;
                    };
                    if let Some(real_ip) = self
                        .ctx
                        .dns
                        .resolve_remote_ip(dom, orig_dst.is_ipv6())
                        .await
                    {
                        TargetAddr::Ip(SocketAddr::new(real_ip, orig_dst.port()))
                    } else {
                        TargetAddr::Domain(dom.clone(), orig_dst.port())
                    }
                } else {
                    TargetAddr::Ip(orig_dst)
                };
                self.dispatch(client, orig_dst, target, payload, true).await;
            }
            Action::Direct => {
                if is_fake || self.ctx.is_self_or_tun_loop_target(orig_dst) {
                    return;
                }
                self.dispatch(client, orig_dst, TargetAddr::Ip(orig_dst), payload, false)
                    .await;
            }
        }
    }

    async fn dispatch(
        &self,
        client: SocketAddr,
        orig_dst: SocketAddr,
        target: TargetAddr,
        payload: Vec<u8>,
        is_proxy: bool,
    ) {
        let key = UdpSessionKey {
            client,
            is_proxy,
            is_v6: orig_dst.is_ipv6(),
        };
        let now_ms = self.now_ms();
        let existing = {
            let map = self.sessions.read().unwrap();
            map.get(&key)
                .map(|h| (h.id, h.tx.clone(), h.last_active_ms.clone()))
        };
        let mut pkt = (orig_dst, target, payload);
        if let Some((existing_id, tx, last_ms)) = existing {
            last_ms.store(now_ms, Ordering::Relaxed);
            match tx.try_send(pkt) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Drop excess burst packet without tearing down active NAT/UoT session
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(p)) => {
                    pkt = p;
                    let mut map = self.sessions.write().unwrap();
                    if map.get(&key).map(|h| h.id) == Some(existing_id) {
                        map.remove(&key);
                    }
                }
            }
        }

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(64);
        let last_active_ms = Arc::new(AtomicU64::new(now_ms));
        self.sessions.write().unwrap().insert(
            key.clone(),
            UdpSessionHandle {
                id: session_id,
                tx: tx.clone(),
                last_active_ms: last_active_ms.clone(),
            },
        );
        let _ = tx.try_send(pkt);

        let ctx = self.ctx.clone();
        let reply_tx = self.reply_tx.clone();
        let sessions = self.sessions.clone();
        let start_time = self.start_time;
        tokio::spawn(async move {
            ctx.stats.active_udp.fetch_add(1, Ordering::Relaxed);
            let _udp_guard = ActiveCounter(&ctx.stats.active_udp);
            if is_proxy {
                run_uot_session(
                    ctx.clone(),
                    client,
                    rx,
                    reply_tx,
                    last_active_ms,
                    start_time,
                )
                .await;
            } else {
                run_direct_udp(
                    ctx.clone(),
                    client,
                    orig_dst.is_ipv6(),
                    rx,
                    reply_tx,
                    last_active_ms,
                    start_time,
                )
                .await;
            }
            let mut map = sessions.write().unwrap();
            if map.get(&key).map(|h| h.id) == Some(session_id) {
                map.remove(&key);
            }
        });
    }
}

async fn run_uot_session(
    ctx: Arc<RouterContext>,
    client: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<UdpReply>,
    last_active_ms: Arc<AtomicU64>,
    start_time: Instant,
) {
    let socks = ctx.upstream.active_socks();
    let uot_ver = ctx.upstream.active_uot_version();
    if uot_ver == 0 {
        return;
    }
    let Ok(conn) = UotConn::dial_multiplexed(&socks, uot_ver, Duration::from_secs(8)).await else {
        return;
    };
    let (mut reader, mut writer) = conn.into_split();
    let fake_rev = Arc::new(RwLock::new(HashMap::<SocketAddr, SocketAddr>::new()));
    let fr_r = fake_rev.clone();
    let stats_r = ctx.stats.clone();
    let last_r = last_active_ms.clone();

    let mut read_task = tokio::spawn(async move {
        while let Ok(Ok((TargetAddr::Ip(sa), data))) =
            tokio::time::timeout(Duration::from_secs(110), reader.recv_packet()).await
        {
            last_r.store(start_time.elapsed().as_millis() as u64, Ordering::Relaxed);
            stats_r.rx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            let src = fr_r.read().unwrap().get(&sa).copied().unwrap_or(sa);
            if reply_tx
                .send(UdpReply {
                    src,
                    dst: client,
                    payload: data,
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            _ = &mut read_task => break,
            pkt = tokio::time::timeout(Duration::from_secs(100), rx.recv()) => {
                match pkt {
                    Ok(Some((orig_dst, target, data))) => {
                        last_active_ms.store(start_time.elapsed().as_millis() as u64, Ordering::Relaxed);
                        if let TargetAddr::Ip(real_sa) = target {
                            if real_sa != orig_dst {
                                let mut fr = fake_rev.write().unwrap();
                                if fr.len() >= 2048 {
                                    fr.clear();
                                }
                                fr.insert(real_sa, orig_dst);
                            }
                        }
                        ctx.stats.tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                        if writer.send_packet(&target, &data).await.is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }
    let _ = writer.shutdown().await;
    read_task.abort();
}

async fn run_direct_udp(
    ctx: Arc<RouterContext>,
    client: SocketAddr,
    is_v6: bool,
    mut rx: mpsc::Receiver<(SocketAddr, TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<UdpReply>,
    last_active_ms: Arc<AtomicU64>,
    start_time: Instant,
) {
    let Ok(sock) = bind_direct_udp(is_v6, ctx.so_mark, ctx.outbound_ifindex) else {
        return;
    };
    let sock = Arc::new(sock);
    let sr = sock.clone();
    let stats_r = ctx.stats.clone();
    let last_r = last_active_ms.clone();

    let mut read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match tokio::time::timeout(Duration::from_secs(90), sr.recv_from(&mut buf)).await {
                Ok(Ok((n, peer))) => {
                    last_r.store(start_time.elapsed().as_millis() as u64, Ordering::Relaxed);
                    stats_r.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if reply_tx
                        .send(UdpReply {
                            src: peer,
                            dst: client,
                            payload: buf[..n].to_vec(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                // On Windows, transient ICMP Port Unreachable can surface as WSAECONNRESET (10054)
                // on a shared unconnected UDP NAT socket; never kill the whole session for one peer.
                Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                _ => break,
            }
        }
    });

    loop {
        tokio::select! {
            _ = &mut read_task => break,
            pkt = tokio::time::timeout(Duration::from_secs(90), rx.recv()) => {
                match pkt {
                    Ok(Some((_, target, data))) => {
                        last_active_ms.store(start_time.elapsed().as_millis() as u64, Ordering::Relaxed);
                        if let TargetAddr::Ip(sa) = target {
                            ctx.stats.tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                            if sock.send_to(&data, sa).await.is_err() {
                                break;
                            }
                        }
                    }
                    _ => break,
                }
            }
        }
    }
    read_task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RoutingMode;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    fn make_test_ctx(mode: RoutingMode, upstream_socks: String) -> Arc<RouterContext> {
        let cfg = AppConfig {
            routing_mode: mode,
            ..Default::default()
        };
        let empty_dir = std::env::temp_dir().join(format!(
            "naive_inbound_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg, &empty_dir, &[])));
        let logs = LogStore::new(64);
        let upstream = UpstreamManager::new(upstream_socks, None, false, logs.clone());
        let up_dns = upstream.clone();
        let dns = SplitDnsService::new(
            cfg.dns.clone(),
            0,
            rules.clone(),
            Arc::new(move || up_dns.active_socks()),
        );
        Arc::new(RouterContext {
            cfg,
            rules,
            dns,
            direct_dns_cache: DirectDnsCache::new(),
            upstream,
            stats: Arc::new(TrafficStats::default()),
            logs,
            so_mark: 0,
            outbound_ifindex: 0,
            mixed_listen_port: 0,
        })
    }

    #[tokio::test]
    async fn relay_tcp_direct_updates_stats_in_real_time_before_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let (hold_tx, hold_rx) = oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Round 1: initial_payload (16B) + streamed upload (4096B), reply with 8192B download
            let mut r1 = vec![0u8; 16 + 4096];
            sock.read_exact(&mut r1).await.unwrap();
            sock.write_all(&vec![0xABu8; 8192]).await.unwrap();

            // Round 2 while still open: upload 2048B, reply with 4096B
            let mut r2 = vec![0u8; 2048];
            sock.read_exact(&mut r2).await.unwrap();
            sock.write_all(&vec![0xCDu8; 4096]).await.unwrap();

            // Keep connection alive until test releases it
            let _ = hold_rx.await;
        });

        let ctx = make_test_ctx(RoutingMode::BypassCn, "127.0.0.1:1".to_string());
        let (mut app_side, relay_side) = tokio::io::duplex(64 * 1024);

        let relay_ctx = ctx.clone();
        let relay_task = tokio::spawn(async move {
            relay_tcp(
                relay_ctx,
                TargetAddr::Ip(target_addr),
                relay_side,
                vec![0x11u8; 16],
            )
            .await
        });

        // Round 1 streaming while TCP connection remains open
        app_side.write_all(&vec![0x22u8; 4096]).await.unwrap();
        let mut down1 = vec![0u8; 8192];
        app_side.read_exact(&mut down1).await.unwrap();

        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 16 + 4096);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 8192);

        // Round 2 streaming on the exact same open TCP connection
        app_side.write_all(&vec![0x33u8; 2048]).await.unwrap();
        let mut down2 = vec![0u8; 4096];
        app_side.read_exact(&mut down2).await.unwrap();

        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 16 + 4096 + 2048);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 8192 + 4096);

        // Now close cleanly and verify zero double-counting on teardown
        drop(app_side);
        let _ = hold_tx.send(());
        relay_task.await.unwrap().unwrap();
        server.await.unwrap();

        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 0);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 16 + 4096 + 2048);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 8192 + 4096);
    }

    #[tokio::test]
    async fn relay_tcp_proxy_updates_stats_in_real_time_before_close() {
        // Minimal mock SOCKS5 upstream server
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let (hold_tx, hold_rx) = oneshot::channel::<()>();

        let socks_server = tokio::spawn(async move {
            let (mut sock, _) = socks_listener.accept().await.unwrap();
            // Method negotiation: [0x05, 0x01, 0x00] -> [0x05, 0x00]
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet[0], 0x05);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            // CONNECT request: domain target
            let mut hdr = [0u8; 4];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x05);
            assert_eq!(hdr[1], 0x01);
            assert_eq!(hdr[3], 0x03);
            let mut dlen = [0u8; 1];
            sock.read_exact(&mut dlen).await.unwrap();
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            sock.read_exact(&mut rest).await.unwrap();

            // Reply success
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            // Stream data over proxied tunnel while keeping connection open
            let mut up = vec![0u8; 24 + 3000];
            sock.read_exact(&mut up).await.unwrap();
            sock.write_all(&vec![0x55u8; 10_000]).await.unwrap();

            let _ = hold_rx.await;
        });

        let ctx = make_test_ctx(RoutingMode::Global, socks_addr.to_string());
        let (mut app_side, relay_side) = tokio::io::duplex(64 * 1024);

        let relay_ctx = ctx.clone();
        let relay_task = tokio::spawn(async move {
            relay_tcp(
                relay_ctx,
                TargetAddr::Domain("stream.example.com".to_string(), 443),
                relay_side,
                vec![0x77u8; 24],
            )
            .await
        });

        app_side.write_all(&vec![0x88u8; 3000]).await.unwrap();
        let mut down = vec![0u8; 10_000];
        app_side.read_exact(&mut down).await.unwrap();

        // Must reflect live streamed bytes BEFORE tunnel closes
        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 24 + 3000);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 10_000);

        drop(app_side);
        let _ = hold_tx.send(());
        relay_task.await.unwrap().unwrap();
        socks_server.await.unwrap();

        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 0);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 24 + 3000);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 10_000);
    }

    #[test]
    fn direct_dns_cache_case_insensitive_bounded_and_clearable() {
        let cache = DirectDnsCache::new();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(114, 114, 114, 114));
        cache.insert("Example.COM.", vec![ip]);
        assert_eq!(cache.get("example.com"), Some(vec![ip]));
        assert_eq!(cache.get("EXAMPLE.COM."), Some(vec![ip]));

        for i in 0..(DIRECT_DNS_CACHE_MAX_ENTRIES + 50) {
            cache.insert(&format!("host-{i}.cn"), vec![ip]);
        }
        assert!(cache.len() <= DIRECT_DNS_CACHE_MAX_ENTRIES);

        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.get("example.com"), None);
    }

    #[tokio::test]
    async fn relay_tcp_direct_uses_bound_split_dns_and_caches_when_outbound_ifindex_nonzero() {
        use crate::dns::wire::{build_ip_response, parse_question};
        use tokio::net::UdpSocket;

        // 1. Mock local CN UDP DNS server resolving a synthetic domain to 127.0.0.1
        let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_dns_addr = mock_dns.local_addr().unwrap();
        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = mock_dns.recv_from(&mut buf).await {
                if let Some(q) = parse_question(&buf[..n]) {
                    let resp = build_ip_response(
                        &buf[..n],
                        &q,
                        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                        60,
                    );
                    let _ = mock_dns.send_to(&resp, peer).await;
                }
            }
        });

        // 2. Local direct TCP echo server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            sock.write_all(b"pong").await.unwrap();
        });

        // 3. RouterContext with outbound_ifindex != 0 (simulates macOS TUN mode)
        let mut cfg = AppConfig {
            routing_mode: RoutingMode::Direct,
            ..Default::default()
        };
        cfg.dns.cn_servers = vec![mock_dns_addr.to_string()];
        let empty_dir = std::env::temp_dir().join(format!(
            "naive_inbound_antiloop_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg, &empty_dir, &[])));
        let logs = LogStore::new(32);
        let upstream = UpstreamManager::new("127.0.0.1:1".to_string(), None, false, logs.clone());
        let up_dns = upstream.clone();
        let dns = SplitDnsService::new_with_outbound(
            cfg.dns.clone(),
            0,
            42,
            rules.clone(),
            Arc::new(move || up_dns.active_socks()),
        );
        let ctx = Arc::new(RouterContext {
            cfg,
            rules,
            dns,
            direct_dns_cache: DirectDnsCache::new(),
            upstream,
            stats: Arc::new(TrafficStats::default()),
            logs,
            so_mark: 0,
            outbound_ifindex: 42,
            mixed_listen_port: 0,
        });

        let (mut app_side, relay_side) = tokio::io::duplex(4096);
        let relay_ctx = ctx.clone();
        let relay_task = tokio::spawn(async move {
            relay_tcp(
                relay_ctx,
                TargetAddr::Domain("direct-antiloop.test.invalid".to_string(), port),
                relay_side,
                b"ping".to_vec(),
            )
            .await
        });

        let mut reply = [0u8; 4];
        app_side.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        drop(app_side);

        relay_task.await.unwrap().unwrap();
        echo_task.await.unwrap();
        dns_task.await.unwrap();

        // DirectDnsCache must have cached the resolved IP cleanly
        assert_eq!(
            ctx.direct_dns_cache.get("direct-antiloop.test.invalid"),
            Some(vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)])
        );
    }

    #[tokio::test]
    async fn upstream_manager_reconfigure_backup_updates_target_and_resets_state() {
        let logs = LogStore::new(16);
        let mgr = UpstreamManager::new("127.0.0.1:10808".to_string(), None, false, logs);
        assert_eq!(mgr.active_socks(), "127.0.0.1:10808");
        assert_eq!(
            mgr.active_socks_addr(),
            "127.0.0.1:10808".parse::<SocketAddr>().unwrap()
        );
        assert!(!mgr.is_using_backup());
        assert!(mgr.spawn_failover_loop().is_none());

        // Enable backup live
        mgr.reconfigure_backup(Some("127.0.0.1:10809".to_string()), true);
        assert!(!mgr.is_using_backup());
        let loop_handle = mgr.spawn_failover_loop().expect("failover loop enabled");
        loop_handle.abort();

        // Simulate active failover to backup
        mgr.using_backup.store(true, Ordering::Release);
        assert!(mgr.is_using_backup());
        assert_eq!(mgr.active_socks(), "127.0.0.1:10809");
        assert_eq!(
            mgr.active_socks_addr(),
            "127.0.0.1:10809".parse::<SocketAddr>().unwrap()
        );

        // Reconfigure to a new backup port: must reset using_backup to false immediately
        mgr.reconfigure_backup(Some("127.0.0.1:10810".to_string()), true);
        assert!(!mgr.is_using_backup());
        assert_eq!(mgr.active_socks(), "127.0.0.1:10808");

        // Next failover uses the newly configured backup address
        mgr.using_backup.store(true, Ordering::Release);
        assert!(mgr.is_using_backup());
        assert_eq!(mgr.active_socks(), "127.0.0.1:10810");
        assert_eq!(
            mgr.active_socks_addr(),
            "127.0.0.1:10810".parse::<SocketAddr>().unwrap()
        );

        // Disable backup live: resets using_backup and suppresses failover loop
        mgr.reconfigure_backup(None, false);
        assert!(!mgr.is_using_backup());
        assert_eq!(mgr.active_socks(), "127.0.0.1:10808");
        assert!(mgr.spawn_failover_loop().is_none());
    }

    #[tokio::test]
    async fn relay_tcp_intercepts_virtual_tun_dns_over_tcp_and_blocks_self_loops() {
        use crate::dns::wire::{build_query, extract_answer_ips, QTYPE_A, QTYPE_AAAA};

        let mut cfg = AppConfig {
            routing_mode: RoutingMode::Global,
            ..Default::default()
        };
        cfg.dns.mode = crate::config::DnsMode::Fakeip;
        let empty_dir = std::env::temp_dir().join(format!(
            "naive_inbound_dnstcp_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg, &empty_dir, &[])));
        let logs = LogStore::new(32);
        let upstream = UpstreamManager::new_with_uot(
            "127.0.0.1:10808".to_string(),
            2,
            Some("127.0.0.1:10809".to_string()),
            0,
            true,
            logs.clone(),
        );
        let up_dns = upstream.clone();
        let dns = SplitDnsService::new(
            cfg.dns.clone(),
            0,
            rules.clone(),
            Arc::new(move || up_dns.active_socks()),
        );
        let ctx = Arc::new(RouterContext {
            cfg,
            rules,
            dns,
            direct_dns_cache: DirectDnsCache::new(),
            upstream,
            stats: Arc::new(TrafficStats::default()),
            logs,
            so_mark: 0,
            outbound_ifindex: 0,
            mixed_listen_port: 1088,
        });

        // 1. Verify self-listener and TUN-subnet loop guard
        assert!(ctx.is_self_or_tun_loop_target("127.0.0.1:1088".parse().unwrap()));
        assert!(ctx.is_self_or_tun_loop_target("[::1]:1088".parse().unwrap()));
        assert!(ctx.is_self_or_tun_loop_target("127.0.0.1:10808".parse().unwrap()));
        assert!(ctx.is_self_or_tun_loop_target("127.0.0.1:10809".parse().unwrap()));
        assert!(ctx.is_self_or_tun_loop_target("172.19.0.1:445".parse().unwrap()));
        assert!(ctx.is_self_or_tun_loop_target("172.19.0.2:80".parse().unwrap()));
        assert!(ctx.is_self_or_tun_loop_target("[fdfe:dcba:9876::2]:443".parse().unwrap()));
        assert!(!ctx.is_self_or_tun_loop_target("127.0.0.1:8080".parse().unwrap()));
        assert!(!ctx.is_self_or_tun_loop_target("192.168.1.1:80".parse().unwrap()));

        // 2. Verify per-node UoT version tracking across primary / backup / hot-swap
        assert_eq!(ctx.upstream.active_uot_version(), 2);
        ctx.upstream.using_backup.store(true, Ordering::Release);
        assert_eq!(ctx.upstream.active_uot_version(), 0);
        ctx.upstream.set_primary_uot_version(1);
        ctx.upstream.using_backup.store(false, Ordering::Release);
        assert_eq!(ctx.upstream.active_uot_version(), 1);

        // 3. Verify DNS-over-TCP interception on virtual TUN DNS 172.19.0.2:53 + ipv6_enabled toggle
        let (mut client_side, server_side) = tokio::io::duplex(4096);
        let relay_ctx = ctx.clone();
        let task = tokio::spawn(async move {
            relay_tcp(
                relay_ctx,
                TargetAddr::Ip("172.19.0.2:53".parse().unwrap()),
                server_side,
                Vec::new(),
            )
            .await
        });

        let q4 = build_query(0x4242, "cloudflare.com", QTYPE_A);
        let mut framed = Vec::new();
        framed.extend_from_slice(&(q4.len() as u16).to_be_bytes());
        framed.extend_from_slice(&q4);
        client_side.write_all(&framed).await.unwrap();

        let mut rlen_b = [0u8; 2];
        client_side.read_exact(&mut rlen_b).await.unwrap();
        let rlen = u16::from_be_bytes(rlen_b) as usize;
        let mut rbuf = vec![0u8; rlen];
        client_side.read_exact(&mut rbuf).await.unwrap();
        let ips = extract_answer_ips(&rbuf);
        assert_eq!(ips.len(), 1);
        assert!(ctx.dns.is_fake_ip(ips[0]));

        // When ipv6_enabled is false, AAAA over TCP returns empty NOERROR immediately
        ctx.dns.set_ipv6_enabled(false);
        let q6 = build_query(0x4243, "cloudflare.com", QTYPE_AAAA);
        let mut framed6 = Vec::new();
        framed6.extend_from_slice(&(q6.len() as u16).to_be_bytes());
        framed6.extend_from_slice(&q6);
        client_side.write_all(&framed6).await.unwrap();

        client_side.read_exact(&mut rlen_b).await.unwrap();
        let rlen6 = u16::from_be_bytes(rlen_b) as usize;
        let mut rbuf6 = vec![0u8; rlen6];
        client_side.read_exact(&mut rbuf6).await.unwrap();
        assert!(extract_answer_ips(&rbuf6).is_empty());
        assert!(ctx.stats.tx_bytes.load(Ordering::Relaxed) > 0);
        assert!(ctx.stats.rx_bytes.load(Ordering::Relaxed) > 0);

        drop(client_side);
        task.await.unwrap().unwrap();
    }
}
