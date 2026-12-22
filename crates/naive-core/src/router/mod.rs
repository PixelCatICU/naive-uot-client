pub mod domain_trie;
pub mod ip_radix;

use crate::config::{AppConfig, RoutingMode};
use domain_trie::DomainMatcher;
use ip_radix::{is_private_or_reserved, IpRadixSet};
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Direct,
    Proxy,
    Block,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RuleStats {
    pub chinalist_domains: usize,
    pub chnroute_v4: usize,
    pub chnroute_v6: usize,
    pub gfwlist_domains: usize,
    pub adblock_domains: usize,
    pub direct_domains: usize,
    pub direct_ips: usize,
    pub proxy_domains: usize,
    pub proxy_ips: usize,
    pub block_domains: usize,
    pub block_ips: usize,
}

pub struct RuleEngine {
    pub mode: RoutingMode,
    pub block_quic_udp443: bool,

    server_ips: IpRadixSet,
    server_domains: DomainMatcher,

    block_domains: DomainMatcher,
    block_ips: IpRadixSet,

    direct_domains: DomainMatcher,
    direct_ips: IpRadixSet,

    proxy_domains: DomainMatcher,
    proxy_ips: IpRadixSet,

    chinalist: DomainMatcher,
    chnroute: IpRadixSet,
    gfwlist: DomainMatcher,

    stats: RuleStats,
}

impl RuleEngine {
    pub fn build(cfg: &AppConfig, rules_dir: &Path, server_ips: &[IpAddr]) -> Self {
        let mut engine = Self {
            mode: cfg.routing_mode,
            block_quic_udp443: cfg.block_quic_udp443,
            server_ips: IpRadixSet::new(),
            server_domains: DomainMatcher::new(),
            block_domains: DomainMatcher::new(),
            block_ips: IpRadixSet::new(),
            direct_domains: DomainMatcher::new(),
            direct_ips: IpRadixSet::new(),
            proxy_domains: DomainMatcher::new(),
            proxy_ips: IpRadixSet::new(),
            chinalist: DomainMatcher::new(),
            chnroute: IpRadixSet::new(),
            gfwlist: DomainMatcher::new(),
            stats: RuleStats::default(),
        };

        // Proxy node anti-loop protection
        for node in &cfg.nodes {
            if let Ok(ip) = node.server.parse::<IpAddr>() {
                engine.server_ips.insert_cidr_str(&ip.to_string());
            } else {
                engine.server_domains.add_exact(&node.server);
            }
            if !node.host_resolver_ip.is_empty() {
                engine.server_ips.insert_cidr_str(&node.host_resolver_ip);
            }
        }
        for &ip in server_ips {
            engine.server_ips.insert_cidr_str(&ip.to_string());
        }

        // Load large routing rulesets on-demand strictly according to the active RoutingMode
        // so unused rule databases never consume RAM until switched to.
        let need_china = matches!(
            cfg.routing_mode,
            RoutingMode::BypassCn | RoutingMode::BypassCnIp
        );
        let need_gfw = matches!(cfg.routing_mode, RoutingMode::ProxyForeign);

        if need_china && cfg.rules.enable_chinalist {
            engine.chinalist.load_file(rules_dir.join("chinalist.txt"));
        }
        if need_china && cfg.rules.enable_chnroute {
            engine.chnroute.load_file(rules_dir.join("chnroute.txt"));
            engine.chnroute.load_file(rules_dir.join("chnroute6.txt"));
        }
        if need_gfw && cfg.rules.enable_gfwlist {
            engine.gfwlist.load_file(rules_dir.join("gfwlist.txt"));
        }
        if cfg.rules.enable_adblock && cfg.dns.adblock_enabled {
            engine.block_domains.load_file(rules_dir.join("adblock.txt"));
        }
        engine.block_domains.compact();
        let adblock_count = engine.block_domains.len();

        load_mixed_file(
            rules_dir.join("custom_block.txt"),
            &mut engine.block_domains,
            &mut engine.block_ips,
        );
        if cfg.rules.enable_remote_blocklist {
            load_mixed_file(
                rules_dir.join("remote_blocklist.txt"),
                &mut engine.block_domains,
                &mut engine.block_ips,
            );
        }

        load_mixed_file(
            rules_dir.join("custom_direct.txt"),
            &mut engine.direct_domains,
            &mut engine.direct_ips,
        );
        if cfg.rules.enable_remote_whitelist {
            load_mixed_file(
                rules_dir.join("remote_whitelist.txt"),
                &mut engine.direct_domains,
                &mut engine.direct_ips,
            );
        }

        load_mixed_file(
            rules_dir.join("custom_proxy.txt"),
            &mut engine.proxy_domains,
            &mut engine.proxy_ips,
        );
        if cfg.rules.enable_remote_blacklist {
            load_mixed_file(
                rules_dir.join("remote_blacklist.txt"),
                &mut engine.proxy_domains,
                &mut engine.proxy_ips,
            );
        }

        // Compact all domain matchers and IP interval sets into minimal flat buffers
        engine.server_domains.compact();
        engine.block_domains.compact();
        engine.direct_domains.compact();
        engine.proxy_domains.compact();
        engine.chinalist.compact();
        engine.gfwlist.compact();

        engine.server_ips.compact();
        engine.block_ips.compact();
        engine.direct_ips.compact();
        engine.proxy_ips.compact();
        engine.chnroute.compact();

        engine.stats = RuleStats {
            chinalist_domains: engine.chinalist.len(),
            chnroute_v4: engine.chnroute.v4_len(),
            chnroute_v6: engine.chnroute.v6_len(),
            gfwlist_domains: engine.gfwlist.len(),
            adblock_domains: adblock_count,
            direct_domains: engine.direct_domains.len(),
            direct_ips: engine.direct_ips.len(),
            proxy_domains: engine.proxy_domains.len(),
            proxy_ips: engine.proxy_ips.len(),
            block_domains: engine.block_domains.len(),
            block_ips: engine.block_ips.len(),
        };
        crate::mem::release_unused_memory_to_os();
        engine
    }

    pub fn stats(&self) -> RuleStats {
        self.stats.clone()
    }

    pub fn decide_dns(&self, domain: &str) -> Action {
        if self.server_domains.matches(domain) {
            return Action::Direct;
        }
        if self.block_domains.matches(domain) {
            return Action::Block;
        }
        if self.direct_domains.matches(domain) {
            return Action::Direct;
        }
        if self.proxy_domains.matches(domain) {
            return Action::Proxy;
        }
        match self.mode {
            RoutingMode::Direct => Action::Direct,
            RoutingMode::Global => Action::Proxy,
            RoutingMode::BypassCn => {
                if self.chinalist.matches(domain) {
                    Action::Direct
                } else {
                    Action::Proxy
                }
            }
            RoutingMode::ProxyForeign => {
                if self.gfwlist.matches(domain) {
                    Action::Proxy
                } else {
                    Action::Direct
                }
            }
            RoutingMode::BypassCnIp => {
                if !self.chinalist.is_empty() && !self.chinalist.matches(domain) {
                    Action::Proxy
                } else {
                    Action::Direct
                }
            }
            RoutingMode::Custom => Action::Direct,
        }
    }

    pub fn decide(
        &self,
        dst_domain: Option<&str>,
        dst_ip: Option<IpAddr>,
        is_udp: bool,
        dst_port: u16,
    ) -> Action {
        if let Some(d) = dst_domain {
            if self.server_domains.matches(d) {
                return Action::Direct;
            }
        }
        if let Some(ip) = dst_ip {
            if self.server_ips.contains(ip) || is_private_or_reserved(ip) {
                return Action::Direct;
            }
        }

        if let Some(d) = dst_domain {
            if self.block_domains.matches(d) {
                return Action::Block;
            }
        }
        if let Some(ip) = dst_ip {
            if self.block_ips.contains(ip) {
                return Action::Block;
            }
        }

        if let Some(d) = dst_domain {
            if self.direct_domains.matches(d) {
                return Action::Direct;
            }
        }
        if let Some(ip) = dst_ip {
            if self.direct_ips.contains(ip) {
                return Action::Direct;
            }
        }

        let mut action = None;
        if let Some(d) = dst_domain {
            if self.proxy_domains.matches(d) {
                action = Some(Action::Proxy);
            }
        }
        if action.is_none() {
            if let Some(ip) = dst_ip {
                if self.proxy_ips.contains(ip) {
                    action = Some(Action::Proxy);
                }
            }
        }

        let final_action = action.unwrap_or_else(|| match self.mode {
            RoutingMode::Direct => Action::Direct,
            RoutingMode::Global => Action::Proxy,
            RoutingMode::BypassCn => {
                if let Some(d) = dst_domain {
                    if self.chinalist.matches(d) {
                        return Action::Direct;
                    }
                }
                if let Some(ip) = dst_ip {
                    if self.chnroute.contains(ip) {
                        return Action::Direct;
                    }
                }
                Action::Proxy
            }
            RoutingMode::ProxyForeign => {
                if let Some(d) = dst_domain {
                    if self.gfwlist.matches(d) {
                        return Action::Proxy;
                    }
                }
                Action::Direct
            }
            RoutingMode::BypassCnIp => {
                if let Some(ip) = dst_ip {
                    if self.chnroute.contains(ip) {
                        return Action::Direct;
                    }
                    return Action::Proxy;
                }
                if let Some(d) = dst_domain {
                    if self.chinalist.matches(d) {
                        return Action::Direct;
                    }
                }
                Action::Proxy
            }
            RoutingMode::Custom => Action::Direct,
        });

        if final_action == Action::Proxy && is_udp && dst_port == 443 && self.block_quic_udp443 {
            return Action::Block;
        }
        final_action
    }
}

fn load_mixed_file<P: AsRef<Path>>(
    path: P,
    domains: &mut DomainMatcher,
    ips: &mut IpRadixSet,
) {
    let Ok(raw) = std::fs::read_to_string(path.as_ref()) else {
        return;
    };
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if !ips.insert_cidr_str(l) {
            domains.add_rule_line(l);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn on_demand_ruleset_loading_respects_routing_mode() {
        let dir = std::env::temp_dir().join(format!(
            "naive_ondemand_rules_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("chinalist.txt"), "baidu.com\nqq.com\n").unwrap();
        std::fs::write(dir.join("chnroute.txt"), "223.5.5.0/24\n").unwrap();
        std::fs::write(dir.join("chnroute6.txt"), "240e::/32\n").unwrap();
        std::fs::write(dir.join("gfwlist.txt"), "google.com\nyoutube.com\n").unwrap();
        std::fs::write(dir.join("adblock.txt"), "ads.tracker.test\n").unwrap();
        std::fs::write(dir.join("custom_direct.txt"), "my-direct.test\n").unwrap();
        std::fs::write(dir.join("custom_proxy.txt"), "my-proxy.test\n").unwrap();

        // 1. Global mode: skips chinalist, chnroute/chnroute6, and gfwlist; keeps adblock/custom
        let cfg_global = AppConfig {
            routing_mode: RoutingMode::Global,
            ..Default::default()
        };
        let eng_global = RuleEngine::build(&cfg_global, &dir, &[]);
        let st_g = eng_global.stats();
        assert_eq!(st_g.chinalist_domains, 0);
        assert_eq!(st_g.chnroute_v4, 0);
        assert_eq!(st_g.chnroute_v6, 0);
        assert_eq!(st_g.gfwlist_domains, 0);
        assert_eq!(st_g.adblock_domains, 1);
        assert_eq!(st_g.direct_domains, 1);
        assert_eq!(st_g.proxy_domains, 1);
        assert_eq!(eng_global.decide(Some("baidu.com"), None, false, 443), Action::Proxy);
        assert_eq!(eng_global.decide(Some("ads.tracker.test"), None, false, 443), Action::Block);
        assert_eq!(eng_global.decide(Some("my-direct.test"), None, false, 443), Action::Direct);

        // 2. BypassCn mode: loads chinalist + chnroute/chnroute6, skips gfwlist
        let cfg_cn = AppConfig {
            routing_mode: RoutingMode::BypassCn,
            ..Default::default()
        };
        let eng_cn = RuleEngine::build(&cfg_cn, &dir, &[]);
        let st_cn = eng_cn.stats();
        assert_eq!(st_cn.chinalist_domains, 2);
        assert_eq!(st_cn.chnroute_v4, 1);
        assert_eq!(st_cn.chnroute_v6, 1);
        assert_eq!(st_cn.gfwlist_domains, 0);
        assert_eq!(eng_cn.decide(Some("www.baidu.com"), None, false, 443), Action::Direct);
        assert_eq!(
            eng_cn.decide(None, Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))), false, 443),
            Action::Direct
        );
        assert_eq!(eng_cn.decide(Some("google.com"), None, false, 443), Action::Proxy);

        // 3. ProxyForeign mode: loads gfwlist, skips chinalist & chnroute/chnroute6
        let cfg_gfw = AppConfig {
            routing_mode: RoutingMode::ProxyForeign,
            ..Default::default()
        };
        let eng_gfw = RuleEngine::build(&cfg_gfw, &dir, &[]);
        let st_gfw = eng_gfw.stats();
        assert_eq!(st_gfw.chinalist_domains, 0);
        assert_eq!(st_gfw.chnroute_v4, 0);
        assert_eq!(st_gfw.chnroute_v6, 0);
        assert_eq!(st_gfw.gfwlist_domains, 2);
        assert_eq!(eng_gfw.decide(Some("www.google.com"), None, false, 443), Action::Proxy);
        assert_eq!(eng_gfw.decide(Some("www.baidu.com"), None, false, 443), Action::Direct);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
