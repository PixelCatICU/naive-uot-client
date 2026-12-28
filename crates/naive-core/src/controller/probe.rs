//! Connectivity probes (direct CN, SOCKS5 TCP, UoT UDP), node latency testing, and tunnel pre-warm.

use super::EngineController;
use crate::dns::wire::{build_query, QTYPE_A};
use crate::naive_proc::{locate_naive_binary, NaiveProcess};
use crate::socks5::{dial_direct_tcp, socks5_connect, socks5_connect_addr, TargetAddr};
use crate::uot::UotConn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

impl EngineController {
    pub async fn probe_connectivity(&self) -> ProbeReport {
        let (socks_addr, uot_ver, so_mark, outbound_ifindex) = {
            let guard = self.session.lock().unwrap();
            match &*guard {
                Some(sess) => (
                    sess.ctx.upstream.active_socks(),
                    sess.ctx.upstream.active_uot_version(),
                    sess.ctx.so_mark,
                    sess.ctx.outbound_ifindex,
                ),
                None => {
                    let c = self.config();
                    let uot = c
                        .active_node()
                        .map(|n| n.uot_version)
                        .unwrap_or(c.uot_version);
                    (
                        format!("127.0.0.1:{}", c.primary_socks_port),
                        uot,
                        0,
                        0,
                    )
                }
            }
        };

        let (direct_cn, proxy_tcp, proxy_uot) = tokio::join!(
            probe_direct_cn(so_mark, outbound_ifindex),
            probe_socks_tcp(&socks_addr),
            probe_proxy_uot(&socks_addr, uot_ver)
        );
        ProbeReport {
            direct_cn,
            proxy_tcp,
            proxy_uot,
        }
    }

    /// Test a specific node's real latency (spawns an ephemeral naive process on a free ephemeral port if not active).
    pub async fn test_node_latency(&self, node_id: &str) -> ProbeItem {
        let cfg = self.config();
        let Some(node) = cfg.nodes.iter().find(|n| n.id == node_id).cloned() else {
            return ProbeItem {
                ok: false,
                latency_ms: 0,
                detail: "节点不存在".to_string(),
            };
        };

        // Reuse active tunnel's ACTUAL bound loopback port if already running on this node
        if let Some(active) = cfg.active_node() {
            if active.id == node.id {
                let live_primary_socks = {
                    let guard = self.session.lock().unwrap();
                    guard
                        .as_ref()
                        .map(|sess| sess.ctx.upstream.primary_socks.clone())
                };
                if let Some(socks) = live_primary_socks {
                    return probe_socks_tcp(&socks).await;
                }
            }
        }

        let Some(bin_path) = locate_naive_binary(&cfg.naive_bin_path, &self.data_dir) else {
            return ProbeItem {
                ok: false,
                latency_ms: 0,
                detail: "未安装 naive 内核".to_string(),
            };
        };

        let probe_port = match allocate_ephemeral_port() {
            Ok(p) => p,
            Err(e) => {
                return ProbeItem {
                    ok: false,
                    latency_ms: 0,
                    detail: format!("分配临时测速端口失败: {e}"),
                }
            }
        };

        let mut tmp_cfg = cfg.clone();
        tmp_cfg.primary_socks_port = probe_port;
        let seq = self.probe_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_dir = self
            .data_dir
            .join(format!("run_probe_{}_{}", std::process::id(), seq));
        let _dir_guard = ProbeDirGuard(tmp_dir.clone());

        let mut proc = match NaiveProcess::start(
            &bin_path,
            &tmp_cfg,
            &node,
            None,
            &tmp_dir,
            self.logs.clone(),
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                return ProbeItem {
                    ok: false,
                    latency_ms: 0,
                    detail: e,
                }
            }
        };

        let socks_addr = format!("127.0.0.1:{probe_port}");
        let ready_deadline = Instant::now() + Duration::from_millis(2500);
        let mut ready = false;
        while Instant::now() < ready_deadline {
            if !proc.is_running() {
                break;
            }
            if tokio::net::TcpStream::connect(&socks_addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let res = if ready {
            probe_socks_tcp(&socks_addr).await
        } else {
            ProbeItem {
                ok: false,
                latency_ms: 0,
                detail: "临时 naive 测速进程启动失败或超时".to_string(),
            }
        };
        proc.stop().await;
        res
    }
}

/// Non-blocking tunnel pre-warm: once naive binds its local SOCKS5 port, open and close a
/// lightweight CONNECT to pre-warm the TLS 1.3 + HTTP/2 (or QUIC) tunnel in the background.
pub(super) fn spawn_tunnel_prewarm(warm_addr: SocketAddr) -> JoinHandle<()> {
    tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_millis(1500);
        let mut ready = false;
        while Instant::now() < deadline {
            if tokio::net::TcpStream::connect(warm_addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if ready {
            let target = TargetAddr::Domain("www.gstatic.com".to_string(), 443);
            let _ = socks5_connect_addr(warm_addr, &target, Duration::from_secs(3)).await;
        }
    })
}

struct ProbeDirGuard(PathBuf);
impl Drop for ProbeDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) fn allocate_ephemeral_port() -> std::io::Result<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

async fn probe_direct_cn(so_mark: u32, outbound_ifindex: u32) -> ProbeItem {
    let t0 = Instant::now();
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 443);
    match dial_direct_tcp(dst, so_mark, outbound_ifindex, Duration::from_secs(4)).await {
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
            if let Err(e) = stream
                .write_all(b"HEAD /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n")
                .await
            {
                return ProbeItem {
                    ok: false,
                    latency_ms: 0,
                    detail: format!("请求写入失败: {e}"),
                };
            }
            let mut buf = [0u8; 64];
            let ok = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut buf))
                .await
                .map(|r| r.map(|n| n > 0).unwrap_or(false))
                .unwrap_or(false);
            ProbeItem {
                ok,
                latency_ms: if ok { t0.elapsed().as_millis() as u64 } else { 0 },
                detail: if ok {
                    "www.gstatic.com:80".to_string()
                } else {
                    "HTTP 响应超时或关闭".to_string()
                },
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
    let mut conn =
        match UotConn::dial_connected(socks, uot_ver, dst.clone(), Duration::from_secs(6)).await {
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
