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
    path: Option<PathBuf>,
    mtime: Option<SystemTime>,
    version: String,
    initialized: bool,
}

struct RunningSession {
    naive: NaiveProcess,
    ctx: Arc<RouterContext>,
    tasks: Vec<JoinHandle<()>>,
    server_ips: Vec<IpAddr>,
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

    /// Query `naive --version` with path+mtime caching so 1.5s UI snapshot ticks never respawn `naive`.
    pub fn naive_version(&self) -> String {
        let cfg = self.config();
        let located = locate_naive_binary(&cfg.naive_bin_path, &self.data_dir);
        let mtime = located
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok())
            .and_then(|m| m.modified().ok());

        {
            let cache = self.version_cache.lock().unwrap();
            if cache.initialized && cache.path == located && cache.mtime == mtime {
                return cache.version.clone();
            }
        }

        let ver = match located {
            Some(ref p) => query_naive_version(p),
            None => "未安装".to_string(),
        };

        let mut cache = self.version_cache.lock().unwrap();
        cache.path = located;
        cache.mtime = mtime;
        cache.version = ver.clone();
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

        // Pre-bind local mixed proxy listener before spawning naive so port conflicts fail fast
        let bind_host = if cfg.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
        let mixed_addr = format!("{bind_host}:{}", cfg.mixed_port);
        let mixed_listener = TcpListener::bind(&mixed_addr)
            .await
            .map_err(|e| format!("本地混合代理端口 {mixed_addr} 绑定失败: {e}"))?;

        // Pre-resolve proxy server IPs for anti-loop bypass and naive host-resolver-rules injection.
        // Prefer freshly pre-resolved IPs from `collect_tun_bypass_ips()`; if absent and
        // `outbound_ifindex != 0` (macOS TUN DNS already set to 172.19.0.2), resolve via a bound
        // CN UDP DNS query instead of OS `lookup_host` to avoid a startup DNS deadlock.
        let mut server_ips = Vec::new();
        let bootstrap_dns = if outbound_ifindex != 0 {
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

        let run_dir = self.data_dir.join("run");
        let naive = NaiveProcess::start_with_ips(
            &bin_path,
            &cfg,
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

        let primary_socks = format!("127.0.0.1:{}", cfg.primary_socks_port);
        let backup_socks = backup
            .as_ref()
            .map(|_| format!("127.0.0.1:{}", cfg.backup_socks_port));
        let upstream = UpstreamManager::new(
            primary_socks,
            backup_socks,
            cfg.failover_enabled && backup.is_some(),
            self.logs.clone(),
        );

        let mut tasks = Vec::new();
        if let Some(h) = upstream.spawn_failover_loop() {
            tasks.push(h);
        }

        let up_dns = upstream.clone();
        let dns = SplitDnsService::new_with_outbound(
            cfg.dns.clone(),
            so_mark,
            outbound_ifindex,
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
            logs: self.logs.clone(),
            so_mark,
            outbound_ifindex,
        });

        tasks.push(probe::spawn_tunnel_prewarm(ctx.upstream.primary_addr));

        let mixed_ctx = ctx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(e) = serve_mixed_listener(mixed_ctx.clone(), mixed_listener).await {
                mixed_ctx
                    .logs
                    .push(LogCategory::Router, format!("Mixed proxy error: {e}"));
            }
        }));

        if let Some((rx, tx)) = tun_channels {
            let tun_ctx = ctx.clone();
            tasks.push(tokio::spawn(async move {
                run_tun_stack(tun_ctx, rx, tx).await;
            }));
        }

        *self.session.lock().unwrap() = Some(RunningSession {
            naive,
            ctx,
            tasks,
            server_ips,
        });
        let _ = self.update_config(|c| c.enabled = true);
        self.logs.push(
            LogCategory::Router,
            format!(
                "服务已启动：节点={}, 模式={}",
                primary.display_label(),
                cfg.routing_mode.as_str()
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
            for t in &sess.tasks {
                t.abort();
            }
            // Deterministically await aborted tasks so listeners and TUN channels drop before returning
            for t in sess.tasks {
                let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
            }
            sess.naive.stop().await;
            drop(sess.ctx);
            crate::mem::release_unused_memory_to_os();
            self.logs.push(LogCategory::Router, "代理服务已彻底停止");
        }
        let _ = self.update_config(|c| c.enabled = false);
    }

    pub fn is_running_sync(&self) -> bool {
        self.session.lock().unwrap().is_some()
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
        let cfg = self.config();
        let active_label = cfg
            .active_node()
            .map(|n| n.display_label())
            .unwrap_or_else(|| "未选择节点".to_string());
        let naive_ver = self.naive_version();
        let rules = self.last_rule_stats.read().unwrap().clone();

        let mut guard = self.session.lock().unwrap();
        if let Some(ref mut sess) = *guard {
            return RuntimeSnapshot {
                running: true,
                naive_running: sess.naive.is_running(),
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
                naive,
                ctx,
                tasks: Vec::new(),
                server_ips,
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
}
