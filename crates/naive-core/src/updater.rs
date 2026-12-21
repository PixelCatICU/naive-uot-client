//! Async updater for all 8 whitelist/blacklist rule sets, GitHub Release version checks,
//! and desktop `klzgrad/naiveproxy` core updates with anti-HTML validation & rollback.

use crate::config::AppConfig;
use crate::log_buf::{LogCategory, LogStore};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleListMeta {
    pub key: String,
    pub label: String,
    pub filename: String,
    pub entries: usize,
    pub has_backup: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VersionCheckResult {
    pub app_local: String,
    pub app_latest: String,
    pub app_download_url: String,
    pub naive_local: String,
    pub naive_latest: String,
    pub platform_tag: String,
}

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
    if u.trim().is_empty() {
        None
    } else {
        Some(u.trim())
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
    if content.trim().is_empty() {
        return Err("downloaded rule file is empty".to_string());
    }
    let head: String = content.lines().take(20).collect::<Vec<_>>().join("\n").to_ascii_lowercase();
    for bad in ["<!doctype", "<html", "<head", "<title>404", "403 forbidden", "502 bad gateway"] {
        if head.contains(bad) {
            return Err(format!("rejected HTML error page ({bad})"));
        }
    }
    let count = content
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count();
    if count < min_lines {
        return Err(format!("too few entries: {count} < minimum {min_lines}"));
    }
    Ok(count)
}

fn apply_github_mirror(url: &str, mirror: &str) -> String {
    let m = mirror.trim();
    if m.is_empty() {
        return url.to_string();
    }
    if url.starts_with("https://github.com/")
        || url.starts_with("https://raw.githubusercontent.com/")
        || url.starts_with("https://api.github.com/")
    {
        let prefix = if m.ends_with('/') {
            m.to_string()
        } else {
            format!("{m}/")
        };
        return format!("{prefix}{url}");
    }
    url.to_string()
}

async fn fetch_bytes(
    url: &str,
    cfg: &AppConfig,
    local_socks_available: bool,
) -> Result<Vec<u8>, String> {
    // 1. Try via local running proxy first if enabled
    if cfg.update.use_local_proxy && local_socks_available {
        let proxy_url = format!("socks5h://127.0.0.1:{}", cfg.mixed_port);
        if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
            if let Ok(client) = reqwest::Client::builder()
                .proxy(proxy)
                .user_agent("naive-uot-client/1.0")
                .timeout(Duration::from_secs(45))
                .build()
            {
                if let Ok(resp) = client.get(url).send().await {
                    if resp.status().is_success() {
                        if let Ok(bytes) = resp.bytes().await {
                            return Ok(bytes.to_vec());
                        }
                    }
                }
            }
        }
    }

    // 2. Try direct or via configured GitHub mirror
    let mirror_url = apply_github_mirror(url, &cfg.update.github_proxy);
    let client = reqwest::Client::builder()
        .user_agent("naive-uot-client/1.0")
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(&mirror_url)
        .send()
        .await
        .map_err(|e| format!("HTTP request failed ({mirror_url}): {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {} for {mirror_url}", resp.status()));
    }
    resp.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| format!("read body failed: {e}"))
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
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let count = validate_rule_payload(&text, spec.min_lines)?;

    fs::create_dir_all(rules_dir).map_err(|e| e.to_string())?;
    let meta_dir = rules_dir.join(".meta");
    fs::create_dir_all(&meta_dir).map_err(|e| e.to_string())?;

    let dest = rules_dir.join(spec.filename);
    if dest.is_file() {
        let _ = fs::copy(&dest, rules_dir.join(format!("{}.bak", spec.filename)));
    }
    let tmp = rules_dir.join(format!("{}.tmp", spec.filename));
    fs::write(&tmp, text.as_bytes()).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;

    let ts = unix_time_hms();
    let _ = fs::write(meta_dir.join(format!("{key}.updated")), format!("{ts} ({count} 条)"));
    logs.push(LogCategory::Updater, format!("更新成功 [{key}]：{count} 条有效规则"));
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
    fs::rename(&bak, &dest).map_err(|e| e.to_string())?;
    logs.push(LogCategory::Updater, format!("已回滚规则 [{key}] 至上一备份版本"));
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

pub async fn check_versions(
    cfg: &AppConfig,
    naive_local: String,
    local_socks_available: bool,
) -> VersionCheckResult {
    let mut res = VersionCheckResult {
        app_local: format!("v{}", env!("CARGO_PKG_VERSION")),
        app_latest: "unknown".to_string(),
        app_download_url: String::new(),
        naive_local,
        naive_latest: "unknown".to_string(),
        platform_tag: current_platform_tag().to_string(),
    };

    if let Ok(bytes) = fetch_bytes(
        "https://api.github.com/repos/klzgrad/naiveproxy/releases/latest",
        cfg,
        local_socks_available,
    )
    .await
    {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
            if let Some(tag) = v.get("tag_name").and_then(|t| t.as_str()) {
                res.naive_latest = tag.to_string();
            }
        }
    }

    let app_api = format!(
        "https://api.github.com/repos/{}/releases/latest",
        cfg.update.github_repo.trim()
    );
    if let Ok(bytes) = fetch_bytes(&app_api, cfg, local_socks_available).await {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
            if let Some(tag) = v.get("tag_name").and_then(|t| t.as_str()) {
                res.app_latest = tag.to_string();
            }
            if let Some(assets) = v.get("assets").and_then(|a| a.as_array()) {
                let want = current_app_asset_keyword();
                for a in assets {
                    let name = a.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    if name.contains(want) {
                        res.app_download_url = a
                            .get("browser_download_url")
                            .and_then(|u| u.as_str())
                            .unwrap_or("")
                            .to_string();
                        break;
                    }
                }
            }
        }
    }

    res
}

/// Download & install the latest official `klzgrad/naiveproxy` binary for Desktop (macOS/Win/Linux).
#[cfg(not(target_os = "android"))]
pub async fn update_desktop_naive_binary(
    cfg: &AppConfig,
    data_dir: &Path,
    local_socks_available: bool,
    logs: &LogStore,
) -> Result<PathBuf, String> {
    let suffix = desktop_naive_asset_suffix()
        .ok_or_else(|| "unsupported desktop platform for auto-download".to_string())?;
    logs.push(
        LogCategory::Updater,
        format!("正在查询 klzgrad/naiveproxy 最新 Release ({suffix})..."),
    );
    let rel_bytes = fetch_bytes(
        "https://api.github.com/repos/klzgrad/naiveproxy/releases/latest",
        cfg,
        local_socks_available,
    )
    .await?;
    let rel: serde_json::Value =
        serde_json::from_slice(&rel_bytes).map_err(|e| format!("parse release JSON: {e}"))?;
    let tag = rel
        .get("tag_name")
        .and_then(|t| t.as_str())
        .unwrap_or("latest");
    let asset_url = rel
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|arr| {
            arr.iter().find_map(|item| {
                let name = item.get("name")?.as_str()?;
                if name.ends_with(suffix) {
                    item.get("browser_download_url")?.as_str().map(|s| s.to_string())
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| format!("no matching naiveproxy asset ending with {suffix}"))?;

    logs.push(LogCategory::Updater, format!("正在下载 naiveproxy {tag}..."));
    let archive_bytes = fetch_bytes(&asset_url, cfg, local_socks_available).await?;
    let tmp_dir = data_dir.join("tmp_naive_upd");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;

    let archive_path = tmp_dir.join(if suffix.ends_with(".zip") {
        "naive.zip"
    } else {
        "naive.tar.xz"
    });
    fs::write(&archive_path, &archive_bytes).map_err(|e| e.to_string())?;

    let extract_dir = tmp_dir.join("extracted");
    fs::create_dir_all(&extract_dir).map_err(|e| e.to_string())?;

    #[cfg(target_os = "windows")]
    let status = std::process::Command::new("tar")
        .args(["-xf", &archive_path.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
        .status()
        .map_err(|e| format!("tar extract failed: {e}"))?;
    #[cfg(not(target_os = "windows"))]
    let status = std::process::Command::new("tar")
        .args(["-xJf", &archive_path.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
        .status()
        .map_err(|e| format!("tar -xJf failed: {e}"))?;

    if !status.success() {
        return Err("failed to extract naiveproxy archive".to_string());
    }

    let target_name = if cfg!(windows) { "naive.exe" } else { "naive" };
    let found = find_file_recursive(&extract_dir, target_name)
        .ok_or_else(|| format!("'{target_name}' not found inside archive"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&found, fs::Permissions::from_mode(0o755));
    }

    let ver = crate::naive_proc::query_naive_version(&found);
    if ver == "not installed" || ver.is_empty() {
        return Err("downloaded naive binary failed --version verification".to_string());
    }

    let bin_dir = data_dir.join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
    let dest = bin_dir.join(target_name);
    if dest.is_file() {
        let _ = fs::copy(&dest, bin_dir.join(format!("{target_name}.bak")));
    }
    fs::rename(&found, &dest).or_else(|_| fs::copy(&found, &dest).map(|_| ())).map_err(|e| e.to_string())?;
    let _ = fs::remove_dir_all(&tmp_dir);

    logs.push(
        LogCategory::Updater,
        format!("naive 内核更新成功：{ver} → {}", dest.display()),
    );
    Ok(dest)
}

#[cfg(not(target_os = "android"))]
fn find_file_recursive(dir: &Path, filename: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().and_then(|n| n.to_str()) == Some(filename) {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_file_recursive(&p, filename) {
                return Some(found);
            }
        }
    }
    None
}

#[cfg(not(target_os = "android"))]
fn desktop_naive_asset_suffix() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("mac-arm64-arm64.tar.xz"),
        ("macos", "x86_64") => Some("mac-x64-x64.tar.xz"),
        ("windows", "x86_64") => Some("win-x64.zip"),
        ("windows", "aarch64") => Some("win-arm64.zip"),
        ("linux", "x86_64") => Some("linux-x64.tar.xz"),
        ("linux", "aarch64") => Some("linux-arm64.tar.xz"),
        _ => None,
    }
}

pub fn current_platform_tag() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "macos-arm64",
        ("macos", "x86_64") => "macos-x64",
        ("windows", "x86_64") => "windows-x64",
        ("windows", "aarch64") => "windows-arm64",
        ("linux", "x86_64") => "linux-x64",
        ("linux", "aarch64") => "linux-arm64",
        ("android", "aarch64") => "android-arm64-v8a",
        ("android", "arm") => "android-armeabi-v7a",
        ("android", "x86_64") => "android-x86_64",
        _ => "unknown",
    }
}

fn current_app_asset_keyword() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "macos-arm64",
        ("macos", "x86_64") => "macos-x64",
        ("windows", "x86_64") => "windows-x64",
        ("windows", "aarch64") => "windows-arm64",
        ("linux", "x86_64") => "linux-x64",
        ("linux", "aarch64") => "linux-arm64",
        ("android", "aarch64") => "arm64-v8a.apk",
        ("android", "arm") => "armeabi-v7a.apk",
        ("android", "x86_64") => "x86_64.apk",
        _ => "universal",
    }
}

fn unix_time_hms() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("ts:{secs}")
}
