pub mod mixed;
pub mod tun_stack;

use crate::config::AppConfig;
use crate::dns::SplitDnsService;
use crate::log_buf::{LogCategory, LogStore};
use crate::router::{Action, RuleEngine};
use crate::sniff::{sniff_tcp, SniffResult};
use crate::socks5::{bind_direct_udp, dial_direct_tcp, socks5_connect, TargetAddr};
use crate::uot::UotConn;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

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

pub struct UpstreamManager {
    pub primary_socks: String,
    pub backup_socks: Option<String>,
    pub failover_enabled: bool,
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
        Arc::new(Self {
            primary_socks,
            backup_socks,
            failover_enabled,
            using_backup: AtomicBool::new(false),
            logs,
        })
    }

    pub fn active_socks(&self) -> String {
        if self.failover_enabled && self.using_backup.load(Ordering::Relaxed) {
            if let Some(ref b) = self.backup_socks {
                return b.clone();
            }
        }
        self.primary_socks.clone()
    }

    pub fn is_using_backup(&self) -> bool {
        self.failover_enabled
            && self.backup_socks.is_some()
            && self.using_backup.load(Ordering::Relaxed)
    }

    pub fn spawn_failover_loop(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        if !self.failover_enabled || self.backup_socks.is_none() {
            return None;
        }
        let mgr = self.clone();
        Some(tokio::spawn(async move {
            let probe = TargetAddr::Domain("www.gstatic.com".to_string(), 80);
            let mut fails = 0u32;
            let mut recovers = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let ok = socks5_connect(&mgr.primary_socks, &probe, Duration::from_secs(5))
                    .await
                    .is_ok();
                if ok {
                    fails = 0;
                    if mgr.using_backup.load(Ordering::Relaxed) {
                        recovers += 1;
                        if recovers >= 2 {
                            mgr.using_backup.store(false, Ordering::Relaxed);
                            recovers = 0;
                            mgr.logs.push(
                                LogCategory::Router,
                                "Primary node recovered; switched back from backup",
                            );
                        }
                    }
                } else {
                    recovers = 0;
                    if !mgr.using_backup.load(Ordering::Relaxed) {
                        fails += 1;
                        if fails >= 3 {
                            mgr.using_backup.store(true, Ordering::Relaxed);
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
    pub upstream: Arc<UpstreamManager>,
    pub stats: Arc<TrafficStats>,
    pub logs: LogStore,
    pub so_mark: u32,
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

    let mut first_buf = initial_payload;
    let mut dst_domain: Option<String>;
    let mut dst_ip: Option<IpAddr> = None;
    let dst_port = initial_target.port();
    let mut is_fake_ip = false;

    match &initial_target {
        TargetAddr::Domain(d, _) => dst_domain = Some(d.clone()),
        TargetAddr::Ip(sa) => {
            if ctx.dns.is_fake_ip(sa.ip()) {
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
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(120), client.read(&mut peek)).await {
            if n > 0 {
                peek.truncate(n);
                first_buf = peek;
            }
        }
    }
    if dst_domain.is_none() && !first_buf.is_empty() {
        if let Some(SniffResult::TlsSni(s) | SniffResult::HttpHost(s)) = sniff_tcp(&first_buf) {
            dst_domain = Some(s);
        }
    }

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
            let connect_addr = match dst_ip {
                Some(ip) => SocketAddr::new(ip, dst_port),
                None => {
                    let Some(ref dom) = dst_domain else {
                        return Ok(());
                    };
                    let addrs = tokio::net::lookup_host((dom.as_str(), dst_port)).await?;
                    let Some(sa) = addrs.into_iter().next() else {
                        return Ok(());
                    };
                    sa
                }
            };
            let mut remote = dial_direct_tcp(connect_addr, ctx.so_mark, Duration::from_secs(8)).await?;
            if !first_buf.is_empty() {
                remote.write_all(&first_buf).await?;
                ctx.stats.tx_bytes.fetch_add(first_buf.len() as u64, Ordering::Relaxed);
            }
            if let Ok((tx, rx)) = tokio::io::copy_bidirectional(&mut client, &mut remote).await {
                ctx.stats.tx_bytes.fetch_add(tx, Ordering::Relaxed);
                ctx.stats.rx_bytes.fetch_add(rx, Ordering::Relaxed);
            }
        }
        Action::Proxy => {
            let target = if let Some(dom) = dst_domain {
                TargetAddr::Domain(dom, dst_port)
            } else {
                initial_target
            };
            let socks = ctx.upstream.active_socks();
            let mut remote = socks5_connect(&socks, &target, Duration::from_secs(10)).await?;
            if !first_buf.is_empty() {
                remote.write_all(&first_buf).await?;
                ctx.stats.tx_bytes.fetch_add(first_buf.len() as u64, Ordering::Relaxed);
            }
            if let Ok((tx, rx)) = tokio::io::copy_bidirectional(&mut client, &mut remote).await {
                ctx.stats.tx_bytes.fetch_add(tx, Ordering::Relaxed);
                ctx.stats.rx_bytes.fetch_add(rx, Ordering::Relaxed);
            }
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
    tx: mpsc::Sender<(SocketAddr, TargetAddr, Vec<u8>)>,
    last_active: Arc<RwLock<Instant>>,
}

pub struct UdpRelayPool {
    ctx: Arc<RouterContext>,
    reply_tx: mpsc::Sender<UdpReply>,
    sessions: Arc<RwLock<HashMap<UdpSessionKey, UdpSessionHandle>>>,
}

impl UdpRelayPool {
    pub fn new(ctx: Arc<RouterContext>, reply_tx: mpsc::Sender<UdpReply>) -> Arc<Self> {
        let pool = Arc::new(Self {
            ctx,
            reply_tx,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        });
        let reaper = pool.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let now = Instant::now();
                let mut map = reaper.sessions.write().unwrap();
                map.retain(|_, h| now.duration_since(*h.last_active.read().unwrap()) < Duration::from_secs(100));
            }
        });
        pool
    }

    pub async fn handle_packet(&self, client: SocketAddr, orig_dst: SocketAddr, payload: Vec<u8>) {
        if payload.is_empty() {
            return;
        }
        // Intercept TUN DNS (port 53 to virtual DNS 172.19.0.2 or any DNS when Split DNS enabled)
        if self.ctx.cfg.dns.enabled && orig_dst.port() == 53 {
            if let Ok(resp) = self.ctx.dns.handle_query(&payload).await {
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

        let is_fake = self.ctx.dns.is_fake_ip(orig_dst.ip());
        let domain = self.ctx.dns.lookup_domain(orig_dst.ip());
        let dst_ip = if is_fake { None } else { Some(orig_dst.ip()) };
        let action = self
            .ctx
            .rules
            .read()
            .unwrap()
            .decide(domain.as_deref(), dst_ip, true, orig_dst.port());

        match action {
            Action::Block => return,
            Action::Proxy => {
                if !self.ctx.cfg.udp_enabled || self.ctx.cfg.uot_version == 0 {
                    return;
                }
                let target = if is_fake {
                    let Some(ref dom) = domain else {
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
                if is_fake {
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
        let existing = {
            let map = self.sessions.read().unwrap();
            map.get(&key).map(|h| (h.tx.clone(), h.last_active.clone()))
        };
        let mut pkt = (orig_dst, target, payload);
        if let Some((tx, last)) = existing {
            *last.write().unwrap() = Instant::now();
            match tx.try_send(pkt) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(p)) | Err(mpsc::error::TrySendError::Closed(p)) => {
                    pkt = p;
                }
            }
            self.sessions.write().unwrap().remove(&key);
        }

        let (tx, rx) = mpsc::channel(64);
        let last_active = Arc::new(RwLock::new(Instant::now()));
        self.sessions.write().unwrap().insert(
            key.clone(),
            UdpSessionHandle {
                tx: tx.clone(),
                last_active: last_active.clone(),
            },
        );
        let _ = tx.try_send(pkt);

        let ctx = self.ctx.clone();
        let reply_tx = self.reply_tx.clone();
        let sessions = self.sessions.clone();
        tokio::spawn(async move {
            ctx.stats.active_udp.fetch_add(1, Ordering::Relaxed);
            if is_proxy {
                run_uot_session(ctx.clone(), client, rx, reply_tx, last_active).await;
            } else {
                run_direct_udp(ctx.clone(), client, orig_dst.is_ipv6(), rx, reply_tx, last_active).await;
            }
            ctx.stats.active_udp.fetch_sub(1, Ordering::Relaxed);
            sessions.write().unwrap().remove(&key);
        });
    }
}

async fn run_uot_session(
    ctx: Arc<RouterContext>,
    client: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<UdpReply>,
    last_active: Arc<RwLock<Instant>>,
) {
    let socks = ctx.upstream.active_socks();
    let Ok(conn) = UotConn::dial_multiplexed(&socks, ctx.cfg.uot_version, Duration::from_secs(8)).await else {
        return;
    };
    let (mut reader, mut writer) = conn.into_split();
    let fake_rev = Arc::new(RwLock::new(HashMap::<SocketAddr, SocketAddr>::new()));
    let fr_r = fake_rev.clone();
    let stats_r = ctx.stats.clone();
    let last_r = last_active.clone();

    let read_task = tokio::spawn(async move {
        loop {
            match tokio::time::timeout(Duration::from_secs(110), reader.recv_packet()).await {
                Ok(Ok((TargetAddr::Ip(sa), data))) => {
                    *last_r.write().unwrap() = Instant::now();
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
                _ => break,
            }
        }
    });

    while let Some((orig_dst, target, data)) = rx.recv().await {
        *last_active.write().unwrap() = Instant::now();
        if let TargetAddr::Ip(real_sa) = target {
            if real_sa != orig_dst {
                fake_rev.write().unwrap().insert(real_sa, orig_dst);
            }
        }
        ctx.stats.tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        if writer.send_packet(&target, &data).await.is_err() {
            break;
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
    last_active: Arc<RwLock<Instant>>,
) {
    let Ok(sock) = bind_direct_udp(is_v6, ctx.so_mark) else {
        return;
    };
    let sock = Arc::new(sock);
    let sr = sock.clone();
    let stats_r = ctx.stats.clone();
    let last_r = last_active.clone();

    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match tokio::time::timeout(Duration::from_secs(90), sr.recv_from(&mut buf)).await {
                Ok(Ok((n, peer))) => {
                    *last_r.write().unwrap() = Instant::now();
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
                _ => break,
            }
        }
    });

    while let Some((_, target, data)) = rx.recv().await {
        *last_active.write().unwrap() = Instant::now();
        if let TargetAddr::Ip(sa) = target {
            ctx.stats.tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            if sock.send_to(&data, sa).await.is_err() {
                break;
            }
        }
    }
    read_task.abort();
}
