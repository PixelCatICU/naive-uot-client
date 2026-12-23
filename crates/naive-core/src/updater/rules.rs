//! Rule list metadata, anti-HTML payload validation, atomic rule downloads, and rollback.

use super::http::fetch_bytes;
use super::{format_utc_timestamp_now, RuleListMeta};
use crate::config::AppConfig;
use crate::log_buf::{LogCategory, LogStore};
use std::fs;
use std::path::Path;

pub struct RuleSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub filename: &'static str,
    pub min_lines: usize,
}

pub const RULE_SPECS: &[RuleSpec] = &[
    RuleSpec {
        key: "chinalist",
        label: "大陆直连域名白名单 (chinalist)",
        filename: "chinalist.txt",
        min_lines: 100,
    },
    RuleSpec {
        key: "chnroute",
        label: "大陆直连 IPv4 白名单 (chnroute)",
        filename: "chnroute.txt",
        min_lines: 100,
    },
    RuleSpec {
        key: "chnroute6",
        label: "大陆直连 IPv6 白名单 (chnroute6)",
        filename: "chnroute6.txt",
        min_lines: 50,
    },
    RuleSpec {
        key: "gfwlist",
        label: "外网代理黑名单 (GFWList)",
        filename: "gfwlist.txt",
        min_lines: 50,
    },
    RuleSpec {
        key: "adblock",
        label: "广告屏蔽黑名单 (AdBlock)",
        filename: "adblock.txt",
        min_lines: 50,
    },
    RuleSpec {
        key: "remote_whitelist",
        label: "自定义远程直连白名单",
        filename: "remote_whitelist.txt",
        min_lines: 1,
    },
    RuleSpec {
        key: "remote_blacklist",
        label: "自定义远程代理黑名单",
        filename: "remote_blacklist.txt",
        min_lines: 1,
    },
    RuleSpec {
        key: "remote_blocklist",
        label: "自定义远程屏蔽黑名单",
        filename: "remote_blocklist.txt",
        min_lines: 1,
    },
];

pub fn url_for_rule<'a>(cfg: &'a AppConfig, key: &str) -> Option<&'a str> {
    let u = match key {
        "chinalist" => &cfg.rules.url_chinalist,
        "chnroute" => &cfg.rules.url_chnroute,
        "chnroute6" => &cfg.rules.url_chnroute6,
        "gfwlist" => &cfg.rules.url_gfwlist,
        "adblock" => &cfg.rules.url_adblock,
        "remote_whitelist" => &cfg.rules.url_remote_whitelist,
        "remote_blacklist" => &cfg.rules.url_remote_blacklist,
        "remote_blocklist" => &cfg.rules.url_remote_blocklist,
        _ => return None,
    };
    let trimmed = u.trim();
    if trimmed.is_empty() {
        None
    } else if key == "chnroute6" && trimmed == crate::config::LEGACY_DEAD_CHNROUTE6_URL {
        Some(crate::config::DEFAULT_CHNROUTE6_URL)
    } else {
        Some(trimmed)
    }
}

pub fn list_rule_metas(rules_dir: &Path) -> Vec<RuleListMeta> {
    let meta_dir = rules_dir.join(".meta");
    RULE_SPECS
        .iter()
        .map(|spec| {
            let p = rules_dir.join(spec.filename);
            let bak = rules_dir.join(format!("{}.bak", spec.filename));
            let entries = fs::read_to_string(&p)
                .map(|s| {
                    s.lines()
                        .filter(|l| {
                            let t = l.trim();
                            !t.is_empty() && !t.starts_with('#')
                        })
                        .count()
                })
                .unwrap_or(0);
            let updated_at = fs::read_to_string(meta_dir.join(format!("{}.updated", spec.key)))
                .unwrap_or_else(|_| "未更新".to_string())
                .trim()
                .to_string();
            RuleListMeta {
                key: spec.key.to_string(),
                label: spec.label.to_string(),
                filename: spec.filename.to_string(),
                entries,
                has_backup: bak.is_file(),
                updated_at,
            }
        })
        .collect()
}

pub fn validate_rule_payload(content: &str, min_lines: usize) -> Result<usize, String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("downloaded rule file is empty".to_string());
    }
    if content.as_bytes().contains(&0) {
        return Err("rejected binary/NUL payload".to_string());
    }
    let head: String = trimmed
        .lines()
        .take(25)
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    for bad in [
        "<!doctype",
        "<html",
        "<head",
        "<body",
        "<script",
        "<title>404",
        "403 forbidden",
        "404 not found",
        "502 bad gateway",
        "503 service",
    ] {
        if head.contains(bad) {
            return Err(format!("rejected HTML error page ({bad})"));
        }
    }
    if trimmed.starts_with('{') && head.contains("\"message\"") {
        return Err("rejected JSON API error payload".to_string());
    }
    let count = content
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty()
                && !t.starts_with('#')
                && !t.starts_with('!')
                && !t.starts_with("[autoproxy")
                && !t.starts_with("[AutoProxy")
        })
        .count();
    if count < min_lines {
        return Err(format!("too few entries: {count} < minimum {min_lines}"));
    }
    Ok(count)
}

pub async fn update_single_rule(
    key: &str,
    cfg: &AppConfig,
    rules_dir: &Path,
    local_socks_available: bool,
    logs: &LogStore,
) -> Result<usize, String> {
    let spec = RULE_SPECS
        .iter()
        .find(|s| s.key == key)
        .ok_or_else(|| format!("unknown rule key: {key}"))?;
    let Some(url) = url_for_rule(cfg, key) else {
        logs.push(LogCategory::Updater, format!("跳过 [{key}]：未配置订阅 URL"));
        return Ok(0);
    };

    logs.push(LogCategory::Updater, format!("正在下载 [{key}] ← {url}"));
    let bytes = fetch_bytes(url, cfg, local_socks_available).await?;
    let raw_text = std::str::from_utf8(&bytes)
        .map_err(|_| "downloaded rule file is not valid UTF-8".to_string())?;
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);
    let count = validate_rule_payload(text, spec.min_lines)?;

    fs::create_dir_all(rules_dir).map_err(|e| e.to_string())?;
    let meta_dir = rules_dir.join(".meta");
    fs::create_dir_all(&meta_dir).map_err(|e| e.to_string())?;

    let dest = rules_dir.join(spec.filename);
    let bak = rules_dir.join(format!("{}.bak", spec.filename));
    let tmp = rules_dir.join(format!("{}.tmp.{}", spec.filename, std::process::id()));

    fs::write(&tmp, text.as_bytes()).map_err(|e| e.to_string())?;
    if dest.is_file() {
        let _ = fs::copy(&dest, &bak);
    }
    if let Err(e) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("atomic replace failed for {}: {e}", spec.filename));
    }

    let ts = format_utc_timestamp_now();
    let _ = fs::write(
        meta_dir.join(format!("{key}.updated")),
        format!("{ts} ({count} 条)"),
    );
    logs.push(
        LogCategory::Updater,
        format!("更新成功 [{key}]：{count} 条有效规则"),
    );
    Ok(count)
}

pub fn rollback_single_rule(key: &str, rules_dir: &Path, logs: &LogStore) -> Result<(), String> {
    let spec = RULE_SPECS
        .iter()
        .find(|s| s.key == key)
        .ok_or_else(|| format!("unknown rule key: {key}"))?;
    let dest = rules_dir.join(spec.filename);
    let bak = rules_dir.join(format!("{}.bak", spec.filename));
    if !bak.is_file() {
        return Err(format!("规则 [{key}] 没有可回滚的历史备份"));
    }
    let count = fs::read_to_string(&bak)
        .map(|s| {
            s.lines()
                .filter(|l| {
                    let t = l.trim();
                    !t.is_empty() && !t.starts_with('#')
                })
                .count()
        })
        .unwrap_or(0);
    fs::rename(&bak, &dest).map_err(|e| e.to_string())?;
    let meta_dir = rules_dir.join(".meta");
    let _ = fs::create_dir_all(&meta_dir);
    let ts = format_utc_timestamp_now();
    let _ = fs::write(
        meta_dir.join(format!("{key}.updated")),
        format!("已回滚 {ts} ({count} 条)"),
    );
    logs.push(
        LogCategory::Updater,
        format!("已回滚规则 [{key}] 至上一备份版本"),
    );
    Ok(())
}

pub async fn update_all_enabled_rules(
    cfg: &AppConfig,
    rules_dir: &Path,
    local_socks_available: bool,
    logs: &LogStore,
) -> (usize, usize) {
    let checks = [
        ("chinalist", cfg.rules.enable_chinalist),
        ("chnroute", cfg.rules.enable_chnroute),
        ("chnroute6", cfg.rules.enable_chnroute),
        ("gfwlist", cfg.rules.enable_gfwlist),
        ("adblock", cfg.rules.enable_adblock),
        ("remote_whitelist", cfg.rules.enable_remote_whitelist),
        ("remote_blacklist", cfg.rules.enable_remote_blacklist),
        ("remote_blocklist", cfg.rules.enable_remote_blocklist),
    ];
    let mut ok = 0;
    let mut fail = 0;
    for (k, enabled) in checks {
        if !enabled || url_for_rule(cfg, k).is_none() {
            continue;
        }
        match update_single_rule(k, cfg, rules_dir, local_socks_available, logs).await {
            Ok(_) => ok += 1,
            Err(e) => {
                logs.push(LogCategory::Updater, format!("更新失败 [{k}]: {e}"));
                fail += 1;
            }
        }
    }
    logs.push(
        LogCategory::Updater,
        format!("黑白名单批量更新完成：成功 {ok}，失败 {fail}"),
    );
    (ok, fail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DEFAULT_CHNROUTE6_URL, LEGACY_DEAD_CHNROUTE6_URL};

    #[test]
    fn url_for_rule_rewrites_legacy_dead_chnroute6_url() {
        let mut cfg = AppConfig::default();
        assert_eq!(url_for_rule(&cfg, "chnroute6"), Some(DEFAULT_CHNROUTE6_URL));

        cfg.rules.url_chnroute6 = format!("  {LEGACY_DEAD_CHNROUTE6_URL}  ");
        assert_eq!(url_for_rule(&cfg, "chnroute6"), Some(DEFAULT_CHNROUTE6_URL));

        cfg.rules.url_chnroute6 = "https://example.com/my-chnroute6.txt".to_string();
        assert_eq!(
            url_for_rule(&cfg, "chnroute6"),
            Some("https://example.com/my-chnroute6.txt")
        );
    }
}
