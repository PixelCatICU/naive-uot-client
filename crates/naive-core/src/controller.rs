//! High-level unified EngineController shared by Desktop (macOS/Win/Linux) and Android.

use crate::config::{AppConfig, RoutingMode};
use crate::dns::wire::{build_query, QTYPE_A};
use crate::dns::SplitDnsService;
use crate::inbound::mixed::serve_mixed;
use crate::inbound::tun_stack::run_tun_stack;
use crate::inbound::{RouterContext, TrafficStats, UpstreamManager};
use crate::log_buf::{LogCategory, LogStore};
use crate::naive_proc::{locate_naive_binary, query_naive_version, NaiveProcess};
use crate::router::{RuleEngine, RuleStats};
use crate::socks5::{dial_direct_tcp, socks5_connect, TargetAddr};
use crate::uot::UotConn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Default)]
pub struct ProbeItem {
    pub ok: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct ProbeReport {
    pub direct_cn: ProbeItem,
    pub proxy_tcp: ProbeItem,
    pub proxy_uot: ProbeItem,
}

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

struct RunningSession {
    naive: NaiveProcess,
    ctx: Arc<RouterContext>,
    tasks: Vec<JoinHandle<()>>,
}

pub struct EngineController {
    data_dir: PathBuf,
    rules_dir: PathBuf,
    config: Arc<RwLock<AppConfig>>,
    logs: LogStore,
    session: Arc<Mutex<Option<RunningSession>>>,
    last_rule_stats: Arc<RwLock<RuleStats>>,
}

impl EngineController {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let rules_dir = data_dir.join("rules");
        let _ = std::fs::create_dir_all(&rules_dir);
        let cfg = AppConfig::load_or_default(&data_dir);
        let initial_stats = RuleEngine::build(&cfg, &rules_dir, &[]).stats();
        Arc::new(Self {
            data_dir,
            rules_dir,
            config: Arc::new(RwLock::new(cfg)),
            logs: LogStore::new(400),
            session: Arc::new(Mutex::new(None)),
            last_rule_stats: Arc::new(RwLock::new(initial_stats)),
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

    pub fn update_config<F: FnOnce(&mut AppConfig)>(&self, f: F) -> Result<AppConfig, String> {
        let mut cfg = self.config.write().unwrap();
        f(&mut cfg);
        cfg.save(&self.data_dir)?;
        Ok(cfg.clone())
    }

    pub fn set_routing_mode_live(&self, mode: RoutingMode) -> Result<(), String> {
        let cfg = self.update_config(|c| c.routing_mode = mode)?;
        if let Ok(guard) = self.session.try_lock() {
            if let Some(ref sess) = *guard {
                let mut rules = sess.ctx.rules.write().unwrap();
                *rules = RuleEngine::build(&cfg, &self.rules_dir, &[]);
                *self.last_rule_stats.write().unwrap() = rules.stats();
                self.logs.push(
                    LogCategory::Router,
                    format!("分流模式已热切换为: {}", mode.as_str()),
                );
            }
        }
        Ok(())
    }

    pub fn reload_rules_live(&self) -> RuleStats {
        let cfg = self.config();
        let new_engine = RuleEngine::build(&cfg, &self.rules_dir, &[]);
        let stats = new_engine.stats();
        *self.last_rule_stats.write().unwrap() = stats.clone();
        if let Ok(guard) = self.session.try_lock() {
            if let Some(ref sess) = *guard {
                let mut rules = sess.ctx.rules.write().unwrap();
                *rules = new_engine;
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
            }
        }
        stats
    }

    pub fn naive_version(&self) -> String {
        let cfg = self.config();
        match locate_naive_binary(&cfg.naive_bin_path, &self.data_dir) {
            Some(p) => query_naive_version(&p),
            None => "未安装".to_string(),
        }
    }

    /// Start naive core + mixed proxy + optional TUN packet channels (for Android VpnService or Desktop TUN).
    pub async fn start_with_tun(
        &self,
        tun_channels: Option<(mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>)>,
    ) -> Result<(), String> {
        self.stop().await;

        let cfg = self.config();
        let primary = cfg
            .active_node()
            .cloned()
            .ok_or_else(|| "请先在「节点管理」添加并选择一个可用节点".to_string())?;
        let backup = cfg.backup_node().cloned();

        let bin_path = locate_naive_binary(&cfg.naive_bin_path, &self.data_dir)
            .ok_or_else(|| "未找到 naive 内核二进制，请先在「自动更新」中下载或检查安装包".to_string())?;

        // Pre-resolve proxy server IPs for anti-loop bypass
        let mut server_ips = Vec::new();
        if let Ok(addrs) = tokio::net::lookup_host((primary.server.as_str(), primary.port)).await {
            for sa in addrs {
                server_ips.push(sa.ip());
            }
        }
        if let Some(ref b) = backup {
            if let Ok(addrs) = tokio::net::lookup_host((b.server.as_str(), b.port)).await {
                for sa in addrs {
                    server_ips.push(sa.ip());
                }
            }
        }

        let run_dir = self.data_dir.join("run");
        let naive = NaiveProcess::start(
            &bin_path,
            &cfg,
            &primary,
            backup.as_ref(),
            &run_dir,
            self.logs.clone(),
        )
        .await?;

        let rules_engine = RuleEngine::build(&cfg, &self.rules_dir, &server_ips);
        *self.last_rule_stats.write().unwrap() = rules_engine.stats();
        let rules = Arc::new(RwLock::new(rules_engine));

        let primary_socks = format!("127.0.0.1:{}", cfg.primary_socks_port);
        let backup_socks = backup.as_ref().map(|_| format!("127.0.0.1:{}", cfg.backup_socks_port));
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
            upstream,
            stats: Arc::new(TrafficStats::default()),
            logs: self.logs.clone(),
            so_mark: 0,
        });

        let bind_host = if cfg.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
        let mixed_addr = format!("{bind_host}:{}", cfg.mixed_port);
        let mixed_ctx = ctx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(e) = serve_mixed(mixed_ctx.clone(), mixed_addr).await {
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

        *self.session.lock().await = Some(RunningSession { naive, ctx, tasks });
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
        let prev = self.session.lock().await.take();
        if let Some(sess) = prev {
            for t in sess.tasks {
                t.abort();
            }
            sess.naive.stop().await;
            self.logs.push(LogCategory::Router, "代理服务已彻底停止");
        }
        let _ = self.update_config(|c| c.enabled = false);
    }

    pub fn is_running_sync(&self) -> bool {
        self.session
            .try_lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    pub fn snapshot(&self) -> RuntimeSnapshot {
        let cfg = self.config();
        let active_label = cfg
            .active_node()
            .map(|n| n.display_label())
            .unwrap_or_else(|| "未选择节点".to_string());
        let naive_ver = self.naive_version();
        let rules = self.last_rule_stats.read().unwrap().clone();

        if let Ok(mut guard) = self.session.try_lock() {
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

    pub async fn probe_connectivity(&self) -> ProbeReport {
        let (socks_addr, uot_ver) = {
            let guard = self.session.lock().await;
            match &*guard {
                Some(sess) => (sess.ctx.upstream.active_socks(), sess.ctx.cfg.uot_version),
                None => {
                    let c = self.config();
                    (format!("127.0.0.1:{}", c.primary_socks_port), c.uot_version)
                }
            }
        };

        let (direct_cn, proxy_tcp, proxy_uot) = tokio::join!(
            probe_direct_cn(),
            probe_socks_tcp(&socks_addr),
            probe_proxy_uot(&socks_addr, uot_ver)
        );
        ProbeReport {
            direct_cn,
            proxy_tcp,
            proxy_uot,
        }
    }

    /// Test a specific node's real latency (spawns an ephemeral naive process on a temporary port if not active).
    pub async fn test_node_latency(&self, node_id: &str) -> ProbeItem {
        let cfg = self.config();
        let Some(node) = cfg.nodes.iter().find(|n| n.id == node_id).cloned() else {
            return ProbeItem {
                ok: false,
                latency_ms: 0,
                detail: "节点不存在".to_string(),
            };
        };

        // Reuse active tunnel if already running on this node
        if let Some(active) = cfg.active_node() {
            if active.id == node.id && self.is_running_sync() {
                return probe_socks_tcp(&format!("127.0.0.1:{}", cfg.primary_socks_port)).await;
            }
        }

        let Some(bin_path) = locate_naive_binary(&cfg.naive_bin_path, &self.data_dir) else {
            return ProbeItem {
                ok: false,
                latency_ms: 0,
                detail: "未安装 naive 内核".to_string(),
            };
        };

        let mut tmp_cfg = cfg.clone();
        tmp_cfg.primary_socks_port = 19188;
        let tmp_dir = self.data_dir.join("run_probe");
        let proc = match NaiveProcess::start(&bin_path, &tmp_cfg, &node, None, &tmp_dir, self.logs.clone()).await {
            Ok(p) => p,
            Err(e) => {
                return ProbeItem {
                    ok: false,
                    latency_ms: 0,
                    detail: e,
                }
            }
        };
        tokio::time::sleep(Duration::from_millis(600)).await;
        let res = probe_socks_tcp("127.0.0.1:19188").await;
        proc.stop().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
        res
    }
}

async fn probe_direct_cn() -> ProbeItem {
    let t0 = Instant::now();
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 443);
    match dial_direct_tcp(dst, 0, Duration::from_secs(4)).await {
        Ok(_) => ProbeItem {
            ok: true,
            latency_ms: t0.elapsed().as_millis() as u64,
            detail: "223.5.5.5:443".to_string(),
        },
        Err(e) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: e.to_string(),
        },
    }
}

async fn probe_socks_tcp(socks: &str) -> ProbeItem {
    let t0 = Instant::now();
    let target = TargetAddr::Domain("www.gstatic.com".to_string(), 80);
    match socks5_connect(socks, &target, Duration::from_secs(6)).await {
        Ok(mut stream) => {
            let _ = stream
                .write_all(b"HEAD /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n")
                .await;
            let mut buf = [0u8; 64];
            let ok = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut buf))
                .await
                .map(|r| r.map(|n| n > 0).unwrap_or(false))
                .unwrap_or(false);
            ProbeItem {
                ok,
                latency_ms: t0.elapsed().as_millis() as u64,
                detail: "www.gstatic.com:80".to_string(),
            }
        }
        Err(e) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: e.to_string(),
        },
    }
}

async fn probe_proxy_uot(socks: &str, uot_ver: u8) -> ProbeItem {
    if uot_ver == 0 {
        return ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: "UoT 已关闭".to_string(),
        };
    }
    let t0 = Instant::now();
    let dst = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
    let mut conn = match UotConn::dial_connected(socks, uot_ver, dst.clone(), Duration::from_secs(6)).await {
        Ok(c) => c,
        Err(e) => {
            return ProbeItem {
                ok: false,
                latency_ms: 0,
                detail: e.to_string(),
            }
        }
    };
    let q = build_query(0x2468, "cloudflare.com", QTYPE_A);
    if let Err(e) = conn.send_packet(&dst, &q).await {
        return ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: e.to_string(),
        };
    }
    match tokio::time::timeout(Duration::from_secs(5), conn.recv_packet()).await {
        Ok(Ok((_, resp))) if resp.len() >= 12 && resp[0] == 0x24 && resp[1] == 0x68 => ProbeItem {
            ok: true,
            latency_ms: t0.elapsed().as_millis() as u64,
            detail: format!("UoT v{uot_ver} 1.1.1.1:53 OK"),
        },
        Ok(Ok(_)) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: "无效 DNS 回包".to_string(),
        },
        Ok(Err(e)) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: e.to_string(),
        },
        Err(_) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: "UoT 探测超时".to_string(),
        },
    }
}
