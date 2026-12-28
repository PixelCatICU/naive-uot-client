//! High-level unified EngineController shared by Desktop (macOS/Win/Linux) and Android.

mod bypass;
mod probe;

pub use probe::{ProbeItem, ProbeReport};

use bypass::PreResolvedHostCache;
use crate::config::{AppConfig, RoutingMode};
use crate::dns::SplitDnsService;
use crate::inbound::mixed::serve_mixed_listener;
use crate::inbound::tun_stack::run_tun_stack;
use crate::inbound::{DirectDnsCache, RouterContext, TrafficStats, UpstreamManager};
use crate::log_buf::{LogCategory, LogStore};
use crate::naive_proc::{locate_naive_binary, query_naive_version, NaiveProcess};
use crate::router::{RuleEngine, RuleStats};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;

pub type TunChannels = (mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>);

#[derive(Debug, Clone, Default)]
pub struct RuntimeSnapshot {
    pub running: bool,
    pub naive_running: bool,
    pub active_node_label: String,
    pub using_backup: bool,
    pub naive_version: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub active_tcp: u64,
    pub active_udp: u64,
    pub uptime_secs: u64,
    pub rules: RuleStats,
}

#[derive(Default)]
struct CachedVersion {
    configured_path: String,
    path: Option<PathBuf>,
    mtime: Option<SystemTime>,
    version: String,
    checked_at: Option<std::time::Instant>,
    initialized: bool,
}

struct RunningSession {
    naive: Option<NaiveProcess>,
    ctx: Arc<RouterContext>,
    inbound_tasks: Vec<JoinHandle<()>>,
    aux_tasks: Vec<JoinHandle<()>>,
    server_ips: Vec<IpAddr>,
    so_mark: u32,
    outbound_ifindex: u32,
    effective_mixed_port: u16,
}

fn is_port_conflict_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
    )
}

fn next_fallback_port(port: u16) -> u16 {
    if !(1024..65535).contains(&port) {
        10240
    } else {
        port + 1
    }
}

/// Bind a local TCP listener on `bind_host:preferred_port`, automatically falling back
/// to nearby free ports (or an OS ephemeral port) if `preferred_port` is already in use
/// (`WSAEADDRINUSE` / `os error 10048`) or reserved by Windows Hyper-V/WinNAT (`os error 10013`).
async fn bind_tcp_with_fallback(
    bind_host: &str,
    preferred_port: u16,
    exclude_ports: &[u16],
) -> Result<(TcpListener, u16), String> {
    let mut first_err = None;
    if !exclude_ports.contains(&preferred_port) {
        let addr = format!("{bind_host}:{preferred_port}");
        match TcpListener::bind(&addr).await {
            Ok(listener) => {
                let actual = listener
                    .local_addr()
                    .map(|a| a.port())
                    .unwrap_or(preferred_port);
                return Ok((listener, actual));
            }
            Err(e) if is_port_conflict_error(&e) => {
                first_err = Some(e);
            }
            Err(e) => {
                return Err(format!("本地混合代理端口 {addr} 绑定失败: {e}"));
            }
        }
    }

    let mut candidate = next_fallback_port(preferred_port);
    for _ in 0..32 {
        if !exclude_ports.contains(&candidate) {
            let addr = format!("{bind_host}:{candidate}");
            if let Ok(listener) = TcpListener::bind(&addr).await {
                let actual = listener.local_addr().map(|a| a.port()).unwrap_or(candidate);
                return Ok((listener, actual));
            }
        }
        candidate = next_fallback_port(candidate);
    }

    let ephemeral_addr = format!("{bind_host}:0");
    match TcpListener::bind(&ephemeral_addr).await {
        Ok(listener) => {
            let actual = listener
                .local_addr()
                .map_err(|e| format!("读取本地混合代理动态端口失败: {e}"))?
                .port();
            Ok((listener, actual))
        }
        Err(e) => {
            let reason = first_err.unwrap_or(e);
            Err(format!(
                "本地混合代理端口 {bind_host}:{preferred_port} 绑定失败（自动回退也失败）: {reason}"
            ))
        }
    }
}

/// Probe `127.0.0.1:preferred_port` for internal `naive` SOCKS listen ports, automatically
/// picking a nearby free loopback port if occupied (e.g. by v2rayN on 10808/10809 or Hyper-V).
fn pick_available_loopback_port(preferred_port: u16, exclude_ports: &[u16]) -> Result<u16, String> {
    if !exclude_ports.contains(&preferred_port)
        && std::net::TcpListener::bind(("127.0.0.1", preferred_port)).is_ok()
    {
        return Ok(preferred_port);
    }

    let mut candidate = next_fallback_port(preferred_port);
    for _ in 0..32 {
        if !exclude_ports.contains(&candidate)
            && std::net::TcpListener::bind(("127.0.0.1", candidate)).is_ok()
        {
            return Ok(candidate);
        }
        candidate = next_fallback_port(candidate);
    }

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("分配本地内部代理端口失败: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("读取本地内部代理端口失败: {e}"))?
        .port();
    Ok(port)
}

pub struct EngineController {
    data_dir: PathBuf,
    rules_dir: PathBuf,
    config: Arc<RwLock<AppConfig>>,
    logs: LogStore,
    /// Synchronous mutex (never held across `.await`) for live status & rule hot-reloads.
    session: Arc<StdMutex<Option<RunningSession>>>,
    /// Async mutex serializing `start_with_tun` and `stop` to prevent concurrent start/stop races.
    lifecycle: Arc<AsyncMutex<()>>,
    last_rule_stats: Arc<RwLock<RuleStats>>,
    version_cache: Arc<StdMutex<CachedVersion>>,
    /// Short-lived cache of node hostnames resolved during `collect_tun_bypass_ips()` before
    /// system DNS is switched to TUN (`172.19.0.2`), preventing macOS startup DNS deadlocks
    /// and guaranteeing `naive` `host-resolver-rules` match the exact installed bypass routes.
    pre_resolved_hosts: StdMutex<PreResolvedHostCache>,
    probe_seq: AtomicU64,
    config_revision: AtomicU64,
}

impl EngineController {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let rules_dir = data_dir.join("rules");
        let _ = std::fs::create_dir_all(&rules_dir);
        let cfg = AppConfig::load_or_default(&data_dir);
        Arc::new(Self {
            data_dir,
            rules_dir,
            config: Arc::new(RwLock::new(cfg)),
            logs: LogStore::new(400),
            session: Arc::new(StdMutex::new(None)),
            lifecycle: Arc::new(AsyncMutex::new(())),
            last_rule_stats: Arc::new(RwLock::new(RuleStats::default())),
            version_cache: Arc::new(StdMutex::new(CachedVersion::default())),
            pre_resolved_hosts: StdMutex::new(HashMap::new()),
            probe_seq: AtomicU64::new(1),
            config_revision: AtomicU64::new(1),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn rules_dir(&self) -> &Path {
        &self.rules_dir
    }

    pub fn logs(&self) -> &LogStore {
        &self.logs
    }

    pub fn config(&self) -> AppConfig {
        self.config.read().unwrap().clone()
    }

    pub fn config_revision(&self) -> u64 {
        self.config_revision.load(Ordering::Acquire)
    }

    pub fn update_config<F: FnOnce(&mut AppConfig)>(&self, f: F) -> Result<AppConfig, String> {
        let mut cfg = self.config.write().unwrap();
        f(&mut cfg);
        self.config_revision.fetch_add(1, Ordering::Release);
        cfg.save(&self.data_dir)?;
        Ok(cfg.clone())
    }

    pub fn set_routing_mode_live(&self, mode: RoutingMode) -> Result<(), String> {
        let cfg = self.update_config(|c| c.routing_mode = mode)?;
        let old_engine = {
            let guard = self.session.lock().unwrap();
            if let Some(ref sess) = *guard {
                let new_engine = RuleEngine::build(&cfg, &self.rules_dir, &sess.server_ips);
                let stats = new_engine.stats();
                let prev = std::mem::replace(&mut *sess.ctx.rules.write().unwrap(), new_engine);
                sess.ctx.dns.clear_cache();
                sess.ctx.direct_dns_cache.clear();
                *self.last_rule_stats.write().unwrap() = stats;
                self.logs.push(
                    LogCategory::Router,
                    format!("分流模式已热切换为: {}", mode.as_str()),
                );
                Some(prev)
            } else {
                None
            }
        };
        if let Some(prev) = old_engine {
            drop(prev);
            crate::mem::release_unused_memory_to_os();
        }
        Ok(())
    }

    pub fn reload_rules_live(&self) -> RuleStats {
        let cfg = self.config();
        let (stats, old_engine) = {
            let guard = self.session.lock().unwrap();
            let server_ips = guard
                .as_ref()
                .map(|s| s.server_ips.as_slice())
                .unwrap_or(&[]);
            let new_engine = RuleEngine::build(&cfg, &self.rules_dir, server_ips);
            let stats = new_engine.stats();
            *self.last_rule_stats.write().unwrap() = stats.clone();
            let prev = if let Some(ref sess) = *guard {
                let old = std::mem::replace(&mut *sess.ctx.rules.write().unwrap(), new_engine);
                sess.ctx.dns.clear_cache();
                sess.ctx.direct_dns_cache.clear();
                self.logs.push(
                    LogCategory::Router,
                    format!(
                        "规则热重载完成：chinalist={}, chnroute={}/{}, gfwlist={}, adblock={}",
                        stats.chinalist_domains,
                        stats.chnroute_v4,
                        stats.chnroute_v6,
                        stats.gfwlist_domains,
                        stats.adblock_domains
                    ),
                );
                Some(old)
            } else {
                drop(new_engine);
                None
            };
            (stats, prev)
        };
        drop(old_engine);
        crate::mem::release_unused_memory_to_os();
        stats
    }

    /// Query `naive --version` with 15s in-memory TTL + path/mtime caching so periodic UI
    /// snapshot ticks never scan disk or trigger Windows Defender metadata checks every 2s.
    pub fn naive_version(&self) -> String {
        let configured_path = self.config.read().unwrap().naive_bin_path.clone();
        let now = std::time::Instant::now();
        {
            let cache = self.version_cache.lock().unwrap();
            if cache.initialized
                && cache.configured_path == configured_path
                && cache
                    .checked_at
                    .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(15))
            {
                return cache.version.clone();
            }
        }

        let located = locate_naive_binary(&configured_path, &self.data_dir);
        let mtime = located
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok())
            .and_then(|m| m.modified().ok());

        {
            let mut cache = self.version_cache.lock().unwrap();
            if cache.initialized
                && cache.configured_path == configured_path
                && cache.path == located
                && cache.mtime == mtime
            {
                cache.checked_at = Some(now);
                return cache.version.clone();
            }
        }

        let ver = match located {
            Some(ref p) => query_naive_version(p),
            None => "未安装".to_string(),
        };

        let mut cache = self.version_cache.lock().unwrap();
        cache.configured_path = configured_path;
        cache.path = located;
        cache.mtime = mtime;
        cache.version = ver.clone();
        cache.checked_at = Some(now);
        cache.initialized = true;
        ver
    }

    /// Start naive core + mixed proxy + optional TUN packet channels (default outbound options: `0, 0`).
    /// Preserves 100% source compatibility for Android VpnService and existing callers.
    pub async fn start_with_tun(&self, tun_channels: Option<TunChannels>) -> Result<(), String> {
        self.start_with_tun_opts(tun_channels, 0, 0).await
    }

    /// Start naive core + mixed proxy + optional TUN packet channels with explicit outbound
    /// anti-loop socket binding (`outbound_ifindex` for macOS `IP_BOUND_IF`, `so_mark` for Linux `SO_MARK`).
    pub async fn start_with_tun_opts(
        &self,
        tun_channels: Option<TunChannels>,
        outbound_ifindex: u32,
        so_mark: u32,
    ) -> Result<(), String> {
        let _life = self.lifecycle.lock().await;
        self.stop_locked().await;

        let cfg = self.config();
        let primary = cfg
            .active_node()
            .cloned()
            .ok_or_else(|| "请先在「节点管理」添加并选择一个可用节点".to_string())?;
        let backup = cfg.backup_node().cloned();

        let bin_path = locate_naive_binary(&cfg.naive_bin_path, &self.data_dir)
            .ok_or_else(|| {
                "未找到 naive 内核二进制，请先在「自动更新」中下载或检查安装包".to_string()
            })?;

        // Pre-bind local mixed proxy listener before spawning naive, automatically falling back
        // to an available port if the preferred port is occupied (e.g. Windows os error 10048/10013).
        let bind_host = if cfg.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
        let (mixed_listener, effective_mixed_port) =
            bind_tcp_with_fallback(bind_host, cfg.mixed_port, &[]).await?;
        if effective_mixed_port != cfg.mixed_port {
            self.logs.push(
                LogCategory::Router,
                format!(
                    "本地混合代理端口 {bind_host}:{} 已被占用或受系统保留，已自动切换至 {bind_host}:{effective_mixed_port}",
                    cfg.mixed_port
                ),
            );
        }

        let effective_primary_port =
            pick_available_loopback_port(cfg.primary_socks_port, &[effective_mixed_port])?;
        if effective_primary_port != cfg.primary_socks_port {
            self.logs.push(
                LogCategory::Naive,
                format!(
                    "内部主节点端口 127.0.0.1:{} 已被占用，已自动切换至 127.0.0.1:{effective_primary_port}",
                    cfg.primary_socks_port
                ),
            );
        }
        let effective_backup_port = if backup.is_some() {
            let p = pick_available_loopback_port(
                cfg.backup_socks_port,
                &[effective_mixed_port, effective_primary_port],
            )?;
            if p != cfg.backup_socks_port {
                self.logs.push(
                    LogCategory::Naive,
                    format!(
                        "内部备用节点端口 127.0.0.1:{} 已被占用，已自动切换至 127.0.0.1:{p}",
                        cfg.backup_socks_port
                    ),
                );
            }
            p
        } else {
            cfg.backup_socks_port
        };

        // Pre-resolve proxy server IPs for anti-loop bypass and naive host-resolver-rules injection.
        // Prefer freshly pre-resolved IPs from `collect_tun_bypass_ips()`; if absent and
        // `outbound_ifindex != 0` (macOS TUN DNS already set to 172.19.0.2), resolve via a bound
        // CN UDP DNS query instead of OS `lookup_host` to avoid a startup DNS deadlock.
        let mut server_ips = Vec::new();
        let bootstrap_dns = if outbound_ifindex != 0 || so_mark != 0 {
            let empty_rules = Arc::new(RwLock::new(RuleEngine::build(&cfg, &self.rules_dir, &[])));
            Some(SplitDnsService::new_with_outbound(
                cfg.dns.clone(),
                so_mark,
                outbound_ifindex,
                empty_rules,
                Arc::new(String::new),
            ))
        } else {
            None
        };

        let primary_resolved_ip = self
            .resolve_node_ips(&primary, bootstrap_dns.as_deref(), &mut server_ips)
            .await;
        let backup_resolved_ip = if let Some(ref b) = backup {
            self.resolve_node_ips(b, bootstrap_dns.as_deref(), &mut server_ips)
                .await
        } else {
            None
        };

        let mut naive_cfg = cfg.clone();
        naive_cfg.mixed_port = effective_mixed_port;
        naive_cfg.primary_socks_port = effective_primary_port;
        naive_cfg.backup_socks_port = effective_backup_port;

        let run_dir = self.data_dir.join("run");
        let naive = NaiveProcess::start_with_ips(
            &bin_path,
            &naive_cfg,
            &primary,
            backup.as_ref(),
            primary_resolved_ip,
            backup_resolved_ip,
            &run_dir,
            self.logs.clone(),
        )
        .await?;

        let rules_engine = RuleEngine::build(&cfg, &self.rules_dir, &server_ips);
        *self.last_rule_stats.write().unwrap() = rules_engine.stats();
        let rules = Arc::new(RwLock::new(rules_engine));

        let primary_socks = format!("127.0.0.1:{effective_primary_port}");
        let backup_socks = backup
            .as_ref()
            .map(|_| format!("127.0.0.1:{effective_backup_port}"));
        let backup_uot = backup
            .as_ref()
            .map(|b| b.uot_version)
            .unwrap_or(primary.uot_version);
        let upstream = UpstreamManager::new_with_uot(
            primary_socks,
            primary.uot_version,
            backup_socks,
            backup_uot,
            cfg.failover_enabled && backup.is_some(),
            self.logs.clone(),
        );

        let mut aux_tasks = Vec::new();
        if let Some(h) = upstream.spawn_failover_loop() {
            aux_tasks.push(h);
        }

        let up_dns = upstream.clone();
        let dns = SplitDnsService::new_with_outbound(
            cfg.dns.clone(),
            so_mark,
            outbound_ifindex,
            rules.clone(),
            Arc::new(move || up_dns.active_socks()),
        );
        dns.set_ipv6_enabled(cfg.ipv6);

        let mut sess_cfg = cfg.clone();
        sess_cfg.mixed_port = effective_mixed_port;
        sess_cfg.primary_socks_port = effective_primary_port;
        sess_cfg.backup_socks_port = effective_backup_port;
        sess_cfg.uot_version = primary.uot_version;

        let ctx = Arc::new(RouterContext {
            cfg: sess_cfg,
            rules,
            dns,
            direct_dns_cache: DirectDnsCache::new(),
            upstream,
            stats: Arc::new(TrafficStats::default()),
            logs: self.logs.clone(),
            so_mark,
            outbound_ifindex,
            mixed_listen_port: effective_mixed_port,
        });

        aux_tasks.push(probe::spawn_tunnel_prewarm(ctx.upstream.primary_addr));

        let mut inbound_tasks = Vec::new();
        let mixed_ctx = ctx.clone();
        inbound_tasks.push(tokio::spawn(async move {
            if let Err(e) = serve_mixed_listener(mixed_ctx.clone(), mixed_listener).await {
                mixed_ctx
                    .logs
                    .push(LogCategory::Router, format!("Mixed proxy error: {e}"));
            }
        }));

        if let Some((rx, tx)) = tun_channels {
            let tun_ctx = ctx.clone();
            inbound_tasks.push(tokio::spawn(async move {
                run_tun_stack(tun_ctx, rx, tx).await;
            }));
        }

        *self.session.lock().unwrap() = Some(RunningSession {
            naive: Some(naive),
            ctx,
            inbound_tasks,
            aux_tasks,
            server_ips,
            so_mark,
            outbound_ifindex,
            effective_mixed_port,
        });
        let _ = self.update_config(|c| c.enabled = true);
        self.logs.push(
            LogCategory::Router,
            format!(
                "服务已启动：节点={}, 模式={}, 本地端口={bind_host}:{effective_mixed_port}",
                primary.display_label(),
                cfg.routing_mode.as_str()
            ),
        );
        Ok(())
    }

    /// Seamlessly hot-swap the upstream `naive` process, backup failover config, and anti-loop
    /// routing rules without tearing down local `mixed_listener` or `tun_stack` inbound tasks.
    pub async fn hot_swap_upstream(&self) -> Result<(), String> {
        let _life = self.lifecycle.lock().await;

        let (session_dns, primary_socks_port, so_mark, outbound_ifindex, effective_mixed_port) = {
            let guard = self.session.lock().unwrap();
            let Some(ref sess) = *guard else {
                return Ok(());
            };
            (
                sess.ctx.dns.clone(),
                sess.ctx.upstream.primary_addr.port(),
                sess.so_mark,
                sess.outbound_ifindex,
                sess.effective_mixed_port,
            )
        };

        let cfg = self.config();
        let primary = cfg
            .active_node()
            .cloned()
            .ok_or_else(|| "请先在「节点管理」添加并选择一个可用节点".to_string())?;
        let backup = cfg.backup_node().cloned();
        let bin_path = locate_naive_binary(&cfg.naive_bin_path, &self.data_dir).ok_or_else(|| {
            "未找到 naive 内核二进制，请先在「自动更新」中下载或检查安装包".to_string()
        })?;

        let mut new_server_ips = Vec::new();
        let bootstrap_dns = if outbound_ifindex != 0 || so_mark != 0 {
            Some(session_dns.as_ref())
        } else {
            None
        };
        let primary_resolved_ip = self
            .resolve_node_ips(&primary, bootstrap_dns, &mut new_server_ips)
            .await;
        let backup_resolved_ip = if let Some(ref b) = backup {
            self.resolve_node_ips(b, bootstrap_dns, &mut new_server_ips)
                .await
        } else {
            None
        };

        // Extract only the old upstream naive process & aux tasks; inbound_tasks (mixed + TUN) stay alive!
        let (old_naive, old_aux_tasks) = {
            let mut guard = self.session.lock().unwrap();
            let Some(ref mut sess) = *guard else {
                return Ok(());
            };
            (sess.naive.take(), std::mem::take(&mut sess.aux_tasks))
        };

        for t in &old_aux_tasks {
            t.abort();
        }
        for t in old_aux_tasks {
            let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
        }
        if let Some(naive) = old_naive {
            naive.stop().await;
        }

        // Keep listening port aligned with the live UpstreamManager primary_addr.
        let effective_backup_port = if backup.is_some() {
            pick_available_loopback_port(
                cfg.backup_socks_port,
                &[effective_mixed_port, primary_socks_port],
            )?
        } else {
            cfg.backup_socks_port
        };
        let mut naive_cfg = cfg.clone();
        naive_cfg.primary_socks_port = primary_socks_port;
        naive_cfg.backup_socks_port = effective_backup_port;
        let run_dir = self.data_dir.join("run");
        let new_naive = match NaiveProcess::start_with_ips(
            &bin_path,
            &naive_cfg,
            &primary,
            backup.as_ref(),
            primary_resolved_ip,
            backup_resolved_ip,
            &run_dir,
            self.logs.clone(),
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                self.logs.push(
                    LogCategory::Router,
                    format!("无感热切换节点失败: {e}"),
                );
                // Tear down the remaining session (mixed + TUN inbound tasks) so a failed
                // hot-swap never leaves a zombie session blackholing traffic.
                self.stop_locked().await;
                return Err(e);
            }
        };

        let new_rules = RuleEngine::build(&cfg, &self.rules_dir, &new_server_ips);
        let new_stats = new_rules.stats();
        let backup_socks = backup
            .as_ref()
            .map(|_| format!("127.0.0.1:{effective_backup_port}"));
        let backup_uot = backup
            .as_ref()
            .map(|b| b.uot_version)
            .unwrap_or(primary.uot_version);

        let swap_outcome = {
            let mut guard = self.session.lock().unwrap();
            if let Some(ref mut sess) = *guard {
                sess.naive = Some(new_naive);
                sess.server_ips = new_server_ips;
                sess.ctx
                    .upstream
                    .set_primary_uot_version(primary.uot_version);
                sess.ctx.upstream.reconfigure_backup_with_uot(
                    backup_socks,
                    backup_uot,
                    cfg.failover_enabled && backup.is_some(),
                );
                sess.ctx.dns.set_ipv6_enabled(cfg.ipv6);
                let prev_rules = std::mem::replace(&mut *sess.ctx.rules.write().unwrap(), new_rules);
                sess.ctx.dns.clear_cache();
                sess.ctx.direct_dns_cache.clear();
                *self.last_rule_stats.write().unwrap() = new_stats;

                let mut new_aux = Vec::new();
                if let Some(h) = sess.ctx.upstream.spawn_failover_loop() {
                    new_aux.push(h);
                }
                new_aux.push(probe::spawn_tunnel_prewarm(sess.ctx.upstream.primary_addr));
                sess.aux_tasks = new_aux;
                Ok(prev_rules)
            } else {
                Err(new_naive)
            }
        };

        let old_rules = match swap_outcome {
            Ok(prev) => prev,
            Err(orphan) => {
                orphan.stop().await;
                return Ok(());
            }
        };

        drop(old_rules);
        crate::mem::release_unused_memory_to_os();
        self.logs.push(
            LogCategory::Router,
            format!(
                "已无感热切换节点：{}{}",
                primary.display_label(),
                backup
                    .as_ref()
                    .map(|b| format!(" (备用: {})", b.display_label()))
                    .unwrap_or_default()
            ),
        );
        Ok(())
    }

    pub async fn stop(&self) {
        let _life = self.lifecycle.lock().await;
        self.stop_locked().await;
    }

    async fn stop_locked(&self) {
        let prev = self.session.lock().unwrap().take();
        if let Some(sess) = prev {
            for t in &sess.aux_tasks {
                t.abort();
            }
            for t in &sess.inbound_tasks {
                t.abort();
            }
            // Deterministically await aborted tasks so listeners and TUN channels drop before returning
            for t in sess.aux_tasks {
                let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
            }
            for t in sess.inbound_tasks {
                let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
            }
            if let Some(naive) = sess.naive {
                naive.stop().await;
            }
            drop(sess.ctx);
            crate::mem::release_unused_memory_to_os();
            self.logs.push(LogCategory::Router, "代理服务已彻底停止");
        }
        let _ = self.update_config(|c| c.enabled = false);
    }

    pub fn is_running_sync(&self) -> bool {
        self.session.lock().unwrap().is_some()
    }

    /// Return the actual bound local mixed proxy port of the running session (or the configured
    /// `mixed_port` when stopped), ensuring OS system proxy uses the live port after auto-fallback.
    pub fn effective_mixed_port(&self) -> u16 {
        if let Some(ref sess) = *self.session.lock().unwrap() {
            sess.effective_mixed_port
        } else {
            self.config.read().unwrap().mixed_port
        }
    }

    /// Return a clone of `AppConfig` with `mixed_port` set to the live running session's
    /// `effective_mixed_port` so updaters using `use_local_proxy` connect to the actual port
    /// even after automatic port-conflict fallback.
    pub fn effective_config(&self) -> AppConfig {
        let mut cfg = self.config();
        cfg.mixed_port = self.effective_mixed_port();
        cfg
    }

    /// Cheaply read `(running, tx_bytes, rx_bytes)` without cloning config or probing child status.
    pub fn traffic_counters_sync(&self) -> (bool, u64, u64) {
        let guard = self.session.lock().unwrap();
        if let Some(ref sess) = *guard {
            (
                true,
                sess.ctx.stats.tx_bytes.load(Ordering::Relaxed),
                sess.ctx.stats.rx_bytes.load(Ordering::Relaxed),
            )
        } else {
            (false, 0, 0)
        }
    }

    /// Cheaply read `(running, routing_mode, show_tray_speed, config_revision, tx_bytes, rx_bytes)`
    /// for tray updates without cloning `AppConfig` or `Vec<NodeConfig>`.
    pub fn tray_snapshot_sync(&self) -> (bool, RoutingMode, bool, u64, u64, u64) {
        let (routing_mode, show_tray_speed, config_revision) = {
            let cfg = self.config.read().unwrap();
            (
                cfg.routing_mode,
                cfg.show_tray_speed,
                self.config_revision.load(Ordering::Acquire),
            )
        };
        let (running, tx_bytes, rx_bytes) = self.traffic_counters_sync();
        (
            running,
            routing_mode,
            show_tray_speed,
            config_revision,
            tx_bytes,
            rx_bytes,
        )
    }

    /// Cheaply read `(active_node_id, Vec<(node.id, node.display_label())>)` so the tray node
    /// submenu only rebuilds when `config_revision` changes.
    pub fn tray_nodes_snapshot(&self) -> (String, Vec<(String, String)>) {
        let cfg = self.config.read().unwrap();
        let active_id = cfg
            .active_node()
            .map(|n| n.id.clone())
            .unwrap_or_default();
        let nodes = cfg
            .nodes
            .iter()
            .map(|n| (n.id.clone(), n.display_label()))
            .collect();
        (active_id, nodes)
    }

    /// Inspect live routing decision using the active session's `RuleEngine` (preserving `server_ips`).
    pub fn decide_live(
        &self,
        dst_domain: Option<&str>,
        dst_ip: Option<IpAddr>,
        is_udp: bool,
        dst_port: u16,
    ) -> Option<crate::router::Action> {
        let guard = self.session.lock().unwrap();
        let sess = guard.as_ref()?;
        let action = sess
            .ctx
            .rules
            .read()
            .unwrap()
            .decide(dst_domain, dst_ip, is_udp, dst_port);
        Some(action)
    }

    /// Return the resolved proxy server IPs preserved by the active session for anti-loop bypass.
    pub fn live_server_ips(&self) -> Vec<IpAddr> {
        self.session
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.server_ips.clone())
            .unwrap_or_default()
    }

    pub fn snapshot(&self) -> RuntimeSnapshot {
        let active_label = {
            let cfg = self.config.read().unwrap();
            cfg.active_node()
                .map(|n| n.display_label())
                .unwrap_or_else(|| "未选择节点".to_string())
        };
        let naive_ver = self.naive_version();
        let rules = self.last_rule_stats.read().unwrap().clone();

        let mut guard = self.session.lock().unwrap();
        if let Some(ref mut sess) = *guard {
            return RuntimeSnapshot {
                running: true,
                naive_running: sess.naive.as_mut().is_some_and(|n| n.is_running()),
                active_node_label: active_label,
                using_backup: sess.ctx.upstream.is_using_backup(),
                naive_version: naive_ver,
                tx_bytes: sess.ctx.stats.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: sess.ctx.stats.rx_bytes.load(Ordering::Relaxed),
                active_tcp: sess.ctx.stats.active_tcp.load(Ordering::Relaxed),
                active_udp: sess.ctx.stats.active_udp.load(Ordering::Relaxed),
                uptime_secs: sess.ctx.stats.start_time.elapsed().as_secs(),
                rules,
            };
        }

        RuntimeSnapshot {
            running: false,
            naive_running: false,
            active_node_label: active_label,
            using_backup: false,
            naive_version: naive_ver,
            rules,
            ..RuntimeSnapshot::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::Action;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn test_live_mode_switch_preserves_resolved_public_server_ips() {
        let dir = std::env::temp_dir().join(format!(
            "naive_ctrl_srvip_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ctrl = EngineController::new(dir.clone());
        let cfg = ctrl.config();
        let resolved_proxy_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let other_public_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let server_ips = vec![resolved_proxy_ip];

        let rules = Arc::new(RwLock::new(RuleEngine::build(
            &cfg,
            ctrl.rules_dir(),
            &server_ips,
        )));
        let upstream = UpstreamManager::new(
            "127.0.0.1:10808".to_string(),
            None,
            false,
            ctrl.logs().clone(),
        );
        let up_dns = upstream.clone();
        let dns = SplitDnsService::new(
            cfg.dns.clone(),
            0,
            rules.clone(),
            Arc::new(move || up_dns.active_socks()),
        );
        let ctx = Arc::new(RouterContext {
            cfg: cfg.clone(),
            rules,
            dns,
            direct_dns_cache: DirectDnsCache::new(),
            upstream,
            stats: Arc::new(TrafficStats::default()),
            logs: ctrl.logs().clone(),
            so_mark: 0,
            outbound_ifindex: 0,
            mixed_listen_port: 0,
        });

        // Spawn a harmless short-lived sleeper child so RunningSession is authentic
        #[cfg(unix)]
        let naive = {
            let dummy_node = crate::config::NodeConfig {
                id: "n1".into(),
                remark: "r".into(),
                protocol: "https".into(),
                server: "proxy.example.com".into(),
                port: 443,
                username: String::new(),
                password: String::new(),
                padding: true,
                uot_version: 2,
                insecure_concurrency: 1,
                extra_headers: String::new(),
                host_resolver_ip: String::new(),
                no_post_quantum: false,
            };
            let script = dir.join("fake_naive.sh");
            std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            NaiveProcess::start(
                &script,
                &cfg,
                &dummy_node,
                None,
                &dir.join("run"),
                ctrl.logs().clone(),
            )
            .await
            .unwrap()
        };

        #[cfg(unix)]
        {
            *ctrl.session.lock().unwrap() = Some(RunningSession {
                naive: Some(naive),
                ctx,
                inbound_tasks: Vec::new(),
                aux_tasks: Vec::new(),
                server_ips,
                so_mark: 0,
                outbound_ifindex: 0,
                effective_mixed_port: cfg.mixed_port,
            });

            // Switch live to Global mode: proxy server IP MUST stay Direct (anti-loop),
            // while other public IPs must go Proxy.
            ctrl.set_routing_mode_live(RoutingMode::Global).unwrap();
            assert_eq!(ctrl.live_server_ips(), vec![resolved_proxy_ip]);
            assert_eq!(
                ctrl.decide_live(None, Some(resolved_proxy_ip), false, 443),
                Some(Action::Direct)
            );
            assert_eq!(
                ctrl.decide_live(None, Some(other_public_ip), false, 443),
                Some(Action::Proxy)
            );

            // Live rule reload must ALSO preserve resolved server_ips!
            ctrl.reload_rules_live();
            assert_eq!(
                ctrl.decide_live(None, Some(resolved_proxy_ip), false, 443),
                Some(Action::Direct)
            );
            assert_eq!(
                ctrl.decide_live(None, Some(other_public_ip), false, 443),
                Some(Action::Proxy)
            );

            ctrl.stop().await;
            assert!(!ctrl.is_running_sync());
            let (running, mode, show_speed, rev, tx, rx) = ctrl.tray_snapshot_sync();
            assert!(!running);
            assert_eq!(mode, RoutingMode::Global);
            assert!(show_speed);
            assert!(rev > 1);
            assert_eq!((tx, rx), (0, 0));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_config_revision_and_tray_nodes_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "naive_ctrl_rev_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ctrl = EngineController::new(dir.clone());
        let (_, _, _, rev0, _, _) = ctrl.tray_snapshot_sync();
        assert_eq!(rev0, 1);
        assert_eq!(ctrl.tray_nodes_snapshot(), (String::new(), Vec::new()));

        let n1 = crate::config::NodeConfig {
            id: "node-1".into(),
            remark: "Tokyo".into(),
            protocol: "https".into(),
            server: "tokyo.example.com".into(),
            port: 443,
            username: String::new(),
            password: String::new(),
            padding: true,
            uot_version: 2,
            insecure_concurrency: 1,
            extra_headers: String::new(),
            host_resolver_ip: String::new(),
            no_post_quantum: false,
        };
        let n2 = crate::config::NodeConfig {
            id: "node-2".into(),
            remark: String::new(),
            protocol: "quic".into(),
            server: "la.example.com".into(),
            port: 8443,
            username: String::new(),
            password: String::new(),
            padding: true,
            uot_version: 2,
            insecure_concurrency: 1,
            extra_headers: String::new(),
            host_resolver_ip: String::new(),
            no_post_quantum: false,
        };

        ctrl.update_config(|c| {
            c.nodes = vec![n1, n2];
            c.active_node_id = "node-2".into();
        })
        .unwrap();

        let (_, _, _, rev1, _, _) = ctrl.tray_snapshot_sync();
        assert_eq!(rev1, 2);
        let (active, nodes) = ctrl.tray_nodes_snapshot();
        assert_eq!(active, "node-2");
        assert_eq!(
            nodes,
            vec![
                ("node-1".to_string(), "Tokyo".to_string()),
                ("node-2".to_string(), "la.example.com:8443".to_string()),
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_start_with_tun_opts_propagates_outbound_ifindex_and_so_mark() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "naive_ctrl_tunopts_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ctrl = EngineController::new(dir.clone());
        let script = dir.join("fake_naive_tunopts.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mixed_port = probe::allocate_ephemeral_port().unwrap();
        let primary_socks_port = probe::allocate_ephemeral_port().unwrap();

        ctrl.update_config(|c| {
            c.naive_bin_path = script.to_string_lossy().into_owned();
            c.mixed_port = mixed_port;
            c.primary_socks_port = primary_socks_port;
            c.nodes = vec![crate::config::NodeConfig {
                id: "n1".into(),
                remark: "Test".into(),
                protocol: "https".into(),
                server: "203.0.113.42".into(),
                port: 443,
                username: String::new(),
                password: String::new(),
                padding: true,
                uot_version: 2,
                insecure_concurrency: 1,
                extra_headers: String::new(),
                host_resolver_ip: String::new(),
                no_post_quantum: false,
            }];
            c.active_node_id = "n1".into();
        })
        .unwrap();

        ctrl.start_with_tun_opts(None, 7, 0x100).await.unwrap();
        {
            let guard = ctrl.session.lock().unwrap();
            let sess = guard.as_ref().expect("active session");
            assert_eq!(sess.ctx.outbound_ifindex, 7);
            assert_eq!(sess.ctx.so_mark, 0x100);
            assert_eq!(sess.ctx.dns.outbound_ifindex, 7);
            assert_eq!(
                sess.server_ips,
                vec!["203.0.113.42".parse::<IpAddr>().unwrap()]
            );
        }
        ctrl.stop().await;

        // Also confirm `start_with_tun` delegates cleanly to `(0, 0)`
        ctrl.start_with_tun(None).await.unwrap();
        {
            let guard = ctrl.session.lock().unwrap();
            let sess = guard.as_ref().expect("active session");
            assert_eq!(sess.ctx.outbound_ifindex, 0);
            assert_eq!(sess.ctx.so_mark, 0);
            assert_eq!(sess.ctx.dns.outbound_ifindex, 0);
        }
        ctrl.stop().await;

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_hot_swap_upstream_noop_when_stopped() {
        let dir = std::env::temp_dir().join(format!(
            "naive_ctrl_hotswap_noop_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ctrl = EngineController::new(dir.clone());
        assert!(!ctrl.is_running_sync());
        assert!(ctrl.hot_swap_upstream().await.is_ok());
        assert!(!ctrl.is_running_sync());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_hot_swap_upstream_keeps_inbound_alive_and_updates_server_ips_and_backup() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "naive_ctrl_hotswap_live_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ctrl = EngineController::new(dir.clone());
        let script = dir.join("fake_naive_hotswap.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"naive test\"; exit 0; fi\nexec sleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mixed_port = probe::allocate_ephemeral_port().unwrap();
        let primary_socks_port = probe::allocate_ephemeral_port().unwrap();
        let backup_socks_port = probe::allocate_ephemeral_port().unwrap();

        let node1 = crate::config::NodeConfig {
            id: "n1".into(),
            remark: "Tokyo".into(),
            protocol: "https".into(),
            server: "203.0.113.11".into(),
            port: 443,
            username: String::new(),
            password: String::new(),
            padding: true,
            uot_version: 2,
            insecure_concurrency: 1,
            extra_headers: String::new(),
            host_resolver_ip: String::new(),
            no_post_quantum: false,
        };
        let node2 = crate::config::NodeConfig {
            id: "n2".into(),
            remark: "Osaka".into(),
            protocol: "https".into(),
            server: "198.51.100.22".into(),
            port: 8443,
            username: String::new(),
            password: String::new(),
            padding: true,
            uot_version: 2,
            insecure_concurrency: 1,
            extra_headers: String::new(),
            host_resolver_ip: String::new(),
            no_post_quantum: false,
        };
        let node3 = crate::config::NodeConfig {
            id: "n3".into(),
            remark: "Backup".into(),
            protocol: "https".into(),
            server: "192.0.2.33".into(),
            port: 443,
            username: String::new(),
            password: String::new(),
            padding: true,
            uot_version: 2,
            insecure_concurrency: 1,
            extra_headers: String::new(),
            host_resolver_ip: String::new(),
            no_post_quantum: false,
        };

        ctrl.update_config(|c| {
            c.naive_bin_path = script.to_string_lossy().into_owned();
            c.routing_mode = RoutingMode::Global;
            c.mixed_port = mixed_port;
            c.primary_socks_port = primary_socks_port;
            c.backup_socks_port = backup_socks_port;
            c.nodes = vec![node1];
            c.active_node_id = "n1".into();
            c.backup_node_id = String::new();
            c.failover_enabled = false;
        })
        .unwrap();

        ctrl.start_with_tun_opts(None, 0, 0).await.unwrap();

        let (ctx_ptr_before, inbound_count_before) = {
            let guard = ctrl.session.lock().unwrap();
            let sess = guard.as_ref().expect("running session");
            assert_eq!(sess.inbound_tasks.len(), 1);
            assert!(!sess.inbound_tasks[0].is_finished());
            assert_eq!(sess.aux_tasks.len(), 1); // pre-warm only (failover disabled)
            // Populate direct_dns_cache to verify hot_swap clears it
            sess.ctx.direct_dns_cache.insert(
                "stale.example.cn",
                vec!["1.2.3.4".parse::<IpAddr>().unwrap()],
            );
            (Arc::as_ptr(&sess.ctx) as usize, sess.inbound_tasks.len())
        };

        let ip1: IpAddr = "203.0.113.11".parse().unwrap();
        let ip2: IpAddr = "198.51.100.22".parse().unwrap();
        let ip3: IpAddr = "192.0.2.33".parse().unwrap();
        assert_eq!(ctrl.live_server_ips(), vec![ip1]);
        assert_eq!(ctrl.decide_live(None, Some(ip1), false, 443), Some(Action::Direct));
        assert_eq!(ctrl.decide_live(None, Some(ip2), false, 8443), Some(Action::Proxy));

        // Replace nodes with n2 (active) and n3 (backup) and enable failover
        ctrl.update_config(|c| {
            c.nodes = vec![node2, node3];
            c.active_node_id = "n2".into();
            c.backup_node_id = "n3".into();
            c.failover_enabled = true;
        })
        .unwrap();

        ctrl.hot_swap_upstream().await.unwrap();

        // Mixed listener must remain alive and connectable on the same port without rebinding!
        let _conn = tokio::net::TcpStream::connect(("127.0.0.1", mixed_port))
            .await
            .expect("mixed listener must stay alive across hot-swap");

        // Verify RouterContext identity, inbound_tasks untouched, aux_tasks respawned with failover + pre-warm,
        // direct_dns_cache cleared, and server_ips + anti-loop rules updated to n2 + n3.
        {
            let guard = ctrl.session.lock().unwrap();
            let sess = guard.as_ref().expect("running session after hot-swap");
            assert_eq!(Arc::as_ptr(&sess.ctx) as usize, ctx_ptr_before);
            assert_eq!(sess.inbound_tasks.len(), inbound_count_before);
            assert!(!sess.inbound_tasks[0].is_finished());
            assert_eq!(sess.aux_tasks.len(), 2); // failover loop + pre-warm
            assert!(sess.ctx.direct_dns_cache.is_empty());
            assert!(!sess.ctx.upstream.is_using_backup());
            assert!(sess.naive.is_some());
        }

        assert_eq!(ctrl.live_server_ips(), vec![ip2, ip3]);
        assert_eq!(ctrl.decide_live(None, Some(ip2), false, 8443), Some(Action::Direct));
        assert_eq!(ctrl.decide_live(None, Some(ip3), false, 443), Some(Action::Direct));
        assert_eq!(ctrl.decide_live(None, Some(ip1), false, 443), Some(Action::Proxy));

        let snap = ctrl.snapshot();
        assert!(snap.running);
        assert!(snap.naive_running);
        assert_eq!(snap.active_node_label, "Osaka");

        ctrl.stop().await;
        assert!(!ctrl.is_running_sync());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_hot_swap_upstream_failure_cleans_up_session_completely() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "naive_ctrl_hotswap_fail_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ctrl = EngineController::new(dir.clone());
        let good_script = dir.join("fake_naive_good.sh");
        std::fs::write(
            &good_script,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"naive test\"; exit 0; fi\nexec sleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&good_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Executable file with nonexistent shebang: passes `locate_naive_binary` but fails `Command::spawn`.
        let broken_script = dir.join("fake_naive_broken.sh");
        std::fs::write(&broken_script, "#!/nonexistent/naive_test_interpreter\n").unwrap();
        std::fs::set_permissions(&broken_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mixed_port = probe::allocate_ephemeral_port().unwrap();
        let primary_socks_port = probe::allocate_ephemeral_port().unwrap();

        ctrl.update_config(|c| {
            c.naive_bin_path = good_script.to_string_lossy().into_owned();
            c.mixed_port = mixed_port;
            c.primary_socks_port = primary_socks_port;
            c.nodes = vec![crate::config::NodeConfig {
                id: "n1".into(),
                remark: "Start".into(),
                protocol: "https".into(),
                server: "203.0.113.11".into(),
                port: 443,
                username: String::new(),
                password: String::new(),
                padding: true,
                uot_version: 2,
                insecure_concurrency: 1,
                extra_headers: String::new(),
                host_resolver_ip: String::new(),
                no_post_quantum: false,
            }];
            c.active_node_id = "n1".into();
        })
        .unwrap();

        ctrl.start_with_tun_opts(None, 0, 0).await.unwrap();
        assert!(ctrl.is_running_sync());

        // Point to broken binary so NaiveProcess::start_with_ips fails after old_naive.stop().
        ctrl.update_config(|c| {
            c.naive_bin_path = broken_script.to_string_lossy().into_owned();
        })
        .unwrap();

        let err = ctrl
            .hot_swap_upstream()
            .await
            .expect_err("hot_swap_upstream must fail when new naive spawn fails");
        assert!(err.contains("failed to spawn naive binary"), "unexpected err: {err}");

        // Session must be completely stopped (no zombie mixed/TUN tasks, enabled=false).
        assert!(!ctrl.is_running_sync());
        assert!(!ctrl.config().enabled);
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", mixed_port))
                .await
                .is_err(),
            "mixed listener must be closed after failed hot_swap rollback"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bind_tcp_and_loopback_port_auto_fallback_when_occupied() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_port = occupied.local_addr().unwrap().port();

        let (_listener, fallback_mixed) = bind_tcp_with_fallback("127.0.0.1", busy_port, &[])
            .await
            .expect("should automatically fall back when preferred port is occupied");
        assert_ne!(fallback_mixed, busy_port);

        let fallback_socks = pick_available_loopback_port(busy_port, &[fallback_mixed])
            .expect("should pick free loopback port when preferred port is occupied");
        assert_ne!(fallback_socks, busy_port);
        assert_ne!(fallback_socks, fallback_mixed);
    }
}
