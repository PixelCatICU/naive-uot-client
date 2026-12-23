//! TUN bypass IP collection, anti-loop node resolution, and pre-resolved host cache helpers.

use super::EngineController;
use crate::config::NodeConfig;
use crate::dns::fakeip::{is_rfc2544_benchmark, FakeIpPool};
use crate::dns::SplitDnsService;
use crate::router::ip_radix::is_private_or_reserved;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub(super) type PreResolvedHostCache = HashMap<String, (Vec<IpAddr>, Instant)>;

impl EngineController {
    fn cache_pre_resolved_host(&self, host: &str, ips: Vec<IpAddr>) {
        if ips.is_empty() {
            return;
        }
        let key = host.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        let mut cache = self.pre_resolved_hosts.lock().unwrap();
        let now = Instant::now();
        cache.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(60));
        cache.insert(key, (ips, now));
    }

    fn get_pre_resolved_host(&self, host: &str) -> Option<Vec<IpAddr>> {
        let key = host.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let now = Instant::now();
        let cache = self.pre_resolved_hosts.lock().unwrap();
        cache.get(&key).and_then(|(ips, ts)| {
            if now.saturating_duration_since(*ts) < Duration::from_secs(60) && !ips.is_empty() {
                Some(ips.clone())
            } else {
                None
            }
        })
    }

    /// Collect deduplicated public unicast IPs that must bypass desktop TUN routes
    /// (active & backup node `server` + `host_resolver_ip`, plus configured `dns.cn_servers`).
    pub async fn collect_tun_bypass_ips(&self) -> Vec<IpAddr> {
        let cfg = self.config();
        let fakeip = FakeIpPool::new(&cfg.dns.fakeip_v4, &cfg.dns.fakeip_v6);
        let mut out: Vec<IpAddr> = Vec::new();

        let push_if_valid = |ip: IpAddr, out: &mut Vec<IpAddr>| {
            if !is_private_or_reserved(ip)
                && !fakeip.is_fake_ip(ip)
                && !is_rfc2544_benchmark(ip)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        };

        let mut nodes_to_collect = Vec::new();
        if let Some(primary) = cfg.active_node() {
            nodes_to_collect.push(primary.clone());
        }
        if let Some(backup) = cfg.backup_node() {
            nodes_to_collect.push(backup.clone());
        }

        for node in &nodes_to_collect {
            if let Some(ip) = parse_ip_literal(&node.host_resolver_ip) {
                push_if_valid(ip, &mut out);
            }
            let server = node.server.trim();
            if server.is_empty() {
                continue;
            }
            if let Some(ip) = parse_ip_literal(server) {
                push_if_valid(ip, &mut out);
            } else if let Ok(Ok(addrs)) = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((server, node.port)),
            )
            .await
            {
                let mut host_ips = Vec::new();
                for sa in addrs {
                    let ip = sa.ip();
                    if !fakeip.is_fake_ip(ip) && !is_rfc2544_benchmark(ip) {
                        if !host_ips.contains(&ip) {
                            host_ips.push(ip);
                        }
                        push_if_valid(ip, &mut out);
                    }
                }
                self.cache_pre_resolved_host(server, host_ips);
            }
        }

        for srv in &cfg.dns.cn_servers {
            if let Some(ip) = parse_dns_server_ip(srv) {
                push_if_valid(ip, &mut out);
            }
        }

        out
    }

    pub(super) async fn resolve_node_ips(
        &self,
        node: &NodeConfig,
        bootstrap_dns: Option<&SplitDnsService>,
        server_ips: &mut Vec<IpAddr>,
    ) -> Option<IpAddr> {
        if let Some(ip) = parse_ip_literal(&node.host_resolver_ip) {
            if !server_ips.contains(&ip) {
                server_ips.push(ip);
            }
        }
        let server = node.server.trim();
        if server.is_empty() {
            return None;
        }
        if let Some(ip) = parse_ip_literal(server) {
            if !server_ips.contains(&ip) {
                server_ips.push(ip);
            }
            return Some(ip);
        }

        let candidates: Vec<IpAddr> = if let Some(cached) = self.get_pre_resolved_host(server) {
            cached
        } else if let Some(dns) = bootstrap_dns {
            let mut ips = Vec::new();
            if let Some(ip) = dns.resolve_direct_ip(server, false).await {
                ips.push(ip);
            }
            ips
        } else if let Ok(Ok(addrs)) = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::lookup_host((server, node.port)),
        )
        .await
        {
            addrs.map(|sa| sa.ip()).collect()
        } else {
            Vec::new()
        };

        let mut first_ip = None;
        let mut preferred_v4 = None;
        for ip in candidates {
            if first_ip.is_none() {
                first_ip = Some(ip);
            }
            if preferred_v4.is_none() && ip.is_ipv4() {
                preferred_v4 = Some(ip);
            }
            if !server_ips.contains(&ip) {
                server_ips.push(ip);
            }
        }
        preferred_v4.or(first_ip)
    }
}

fn parse_ip_literal(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<IpAddr>().ok()
}

fn parse_dns_server_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    parse_ip_literal(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[tokio::test]
    async fn test_collect_tun_bypass_ips_deduplicates_and_filters_private_and_fakeip() {
        let dir = std::env::temp_dir().join(format!(
            "naive_ctrl_bypass_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ctrl = EngineController::new(dir.clone());
        let primary = NodeConfig {
            id: "n-primary".into(),
            remark: "Primary".into(),
            protocol: "https".into(),
            server: "203.0.113.10".into(),
            port: 443,
            username: String::new(),
            password: String::new(),
            padding: true,
            uot_version: 2,
            insecure_concurrency: 1,
            extra_headers: String::new(),
            host_resolver_ip: "198.51.100.20".into(),
            no_post_quantum: false,
        };
        let backup = NodeConfig {
            id: "n-backup".into(),
            remark: "Backup".into(),
            protocol: "https".into(),
            server: "203.0.113.10".into(), // duplicate of primary
            port: 443,
            username: String::new(),
            password: String::new(),
            padding: true,
            uot_version: 2,
            insecure_concurrency: 1,
            extra_headers: String::new(),
            host_resolver_ip: "192.168.1.1".into(), // private -> must be excluded
            no_post_quantum: false,
        };
        ctrl.update_config(|c| {
            c.nodes = vec![primary, backup];
            c.active_node_id = "n-primary".into();
            c.backup_node_id = "n-backup".into();
            c.dns.cn_servers = vec![
                "223.5.5.5:53".into(),
                "119.29.29.29".into(),
                "223.5.5.5".into(),      // duplicate
                "127.0.0.1:5353".into(), // loopback -> excluded
                "198.18.0.5:53".into(),  // FakeIP -> excluded
                "172.19.0.2:53".into(),  // private TUN IP -> excluded
                "[2400:3200::1]:53".into(),
            ];
        })
        .unwrap();

        let ips = ctrl.collect_tun_bypass_ips().await;
        assert_eq!(
            ips,
            vec![
                "198.51.100.20".parse::<IpAddr>().unwrap(),
                "203.0.113.10".parse::<IpAddr>().unwrap(),
                "223.5.5.5".parse::<IpAddr>().unwrap(),
                "119.29.29.29".parse::<IpAddr>().unwrap(),
                "2400:3200::1".parse::<IpAddr>().unwrap(),
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
