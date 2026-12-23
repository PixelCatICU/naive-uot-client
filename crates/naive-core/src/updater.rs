//! Async updater for all 8 whitelist/blacklist rule sets, GitHub Release version checks,
//! desktop `klzgrad/naiveproxy` core updates with anti-HTML validation & rollback,
//! and SHA-256 verified desktop in-app self-update with atomic swap & auto-relaunch.

use crate::config::AppConfig;
use crate::log_buf::{LogCategory, LogStore};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(45);
#[cfg(not(target_os = "android"))]
const ARCHIVE_FETCH_TIMEOUT: Duration = Duration::from_secs(180);

/// Pure-Rust FIPS-180-4 SHA-256 round constants.
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Compute lowercase hexadecimal FIPS-180-4 SHA-256 digest with zero external dependencies.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        let block: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
        sha256_compress(&mut state, block);
    }

    let rem = chunks.remainder();
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    let total_pad_len = if rem.len() + 1 + 8 <= 64 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());

    let first: &[u8; 64] = pad[..64].try_into().expect("first padded block");
    sha256_compress(&mut state, first);
    if total_pad_len == 128 {
        let second: &[u8; 64] = pad[64..128].try_into().expect("second padded block");
        sha256_compress(&mut state, second);
    }

    let mut out = String::with_capacity(64);
    for word in state {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

/// Verify `payload` against a `SHA256SUMS` text file for `filename`.
/// Supports standard `<64-hex>  <filename>` and `<64-hex> *<filename>` formats (ignoring `./` prefix).
/// Strictly rejects missing entries, conflicting duplicate entries, or digest mismatches.
pub fn verify_sha256sums(sums_text: &str, filename: &str, payload: &[u8]) -> Result<(), String> {
    let target = filename.trim();
    let target = target.strip_prefix("./").unwrap_or(target);
    if target.is_empty() {
        return Err("empty target filename for SHA256SUMS verification".to_string());
    }

    let sums_text = sums_text.strip_prefix('\u{feff}').unwrap_or(sums_text);
    let mut expected: Option<String> = None;

    for raw_line in sums_text.lines() {
        let line = raw_line.trim_end_matches('\r').trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((hash_part, rest)) = line.split_once(|c: char| c.is_ascii_whitespace()) else {
            continue;
        };
        if hash_part.len() != 64 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let rest = rest.trim_start();
        let entry_name = rest.strip_prefix('*').unwrap_or(rest).trim();
        let entry_name = entry_name.strip_prefix("./").unwrap_or(entry_name);
        if entry_name == target {
            let lower = hash_part.to_ascii_lowercase();
            if let Some(ref prev) = expected {
                if prev != &lower {
                    return Err(format!(
                        "SHA256SUMS contains conflicting hashes for '{target}'"
                    ));
                }
            } else {
                expected = Some(lower);
            }
        }
    }

    let expected = expected
        .ok_or_else(|| format!("SHA256SUMS missing entry for '{target}'"))?;
    let actual = sha256_hex(payload);
    if actual != expected {
        return Err(format!(
            "SHA256 mismatch for '{target}': expected {expected}, got {actual}"
        ));
    }
    Ok(())
}

fn parse_semver(version: &str) -> Option<(u64, u64, u64, bool)> {
    let trimmed = version.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let without_build = stripped.split('+').next()?;
    let (core, is_prerelease) = match without_build.split_once('-') {
        Some((c, pre)) => (c, !pre.is_empty()),
        None => (without_build, false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, is_prerelease))
}

/// Compare two semver strings (`v1.0.8` < `v1.0.9` < `v1.0.10`, stripping leading `v`).
/// Returns `true` strictly when `latest` is newer than `local`.
pub fn is_newer_semver(local: &str, latest: &str) -> bool {
    let (Some((l_maj, l_min, l_pat, l_pre)), Some((r_maj, r_min, r_pat, r_pre))) =
        (parse_semver(local), parse_semver(latest))
    else {
        return false;
    };
    match (r_maj, r_min, r_pat).cmp(&(l_maj, l_min, l_pat)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        // Promote from prerelease (e.g. 1.0.9-rc.1) to stable (1.0.9), never vice versa.
        std::cmp::Ordering::Equal => l_pre && !r_pre,
    }
}

/// Detect the enclosing macOS `.app` bundle directory from an executable path like
/// `/Applications/NaiveProxy-UoT.app/Contents/MacOS/naive-uot-client`.
pub fn detect_macos_app_bundle(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name() != Some(OsStr::new("MacOS")) {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name() != Some(OsStr::new("Contents")) {
        return None;
    }
    let bundle_dir = contents_dir.parent()?;
    if bundle_dir.extension() != Some(OsStr::new("app")) {
        return None;
    }
    Some(bundle_dir.to_path_buf())
}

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
            !t.is_empty() && !t.starts_with('#') && !t.starts_with('!') && !t.starts_with("[autoproxy")
                && !t.starts_with("[AutoProxy")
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
    fetch_bytes_with_timeout(url, cfg, local_socks_available, DEFAULT_FETCH_TIMEOUT).await
}

async fn fetch_bytes_with_timeout(
    url: &str,
    cfg: &AppConfig,
    local_socks_available: bool,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    // 1. Try via local running proxy first if enabled
    if cfg.update.use_local_proxy && local_socks_available {
        let proxy_url = format!("socks5h://127.0.0.1:{}", cfg.mixed_port);
        if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
            if let Ok(client) = reqwest::Client::builder()
                .proxy(proxy)
                .user_agent("naive-uot-client/1.0")
                .timeout(timeout)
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

    // 2. Try configured GitHub mirror first (if set), then fall back to direct URL
    let mirror_url = apply_github_mirror(url, &cfg.update.github_proxy);
    let client = reqwest::Client::builder()
        .user_agent("naive-uot-client/1.0")
        .timeout(timeout)
        .build()
        .map_err(|e| e.to_string())?;

    let mut urls_to_try = vec![mirror_url.as_str()];
    if mirror_url != url {
        urls_to_try.push(url);
    }

    let mut last_err = String::new();
    for target_url in urls_to_try {
        match client.get(target_url).send().await {
            Ok(resp) => {
                if resp.status().is_success() {
                    match resp.bytes().await {
                        Ok(b) => return Ok(b.to_vec()),
                        Err(e) => last_err = format!("read body failed ({target_url}): {e}"),
                    }
                } else {
                    last_err = format!("HTTP {} for {target_url}", resp.status());
                }
            }
            Err(e) => {
                last_err = format!("HTTP request failed ({target_url}): {e}");
            }
        }
    }
    Err(last_err)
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
                let platform = current_platform_tag();
                if let Some(url) = select_app_release_asset(assets, platform) {
                    res.app_download_url = url;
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
    let archive_bytes = fetch_bytes_with_timeout(
        &asset_url,
        cfg,
        local_socks_available,
        ARCHIVE_FETCH_TIMEOUT,
    )
    .await?;
    if archive_bytes.len() < 65_536 {
        return Err(format!(
            "downloaded archive suspiciously small ({} bytes)",
            archive_bytes.len()
        ));
    }
    let head = String::from_utf8_lossy(&archive_bytes[..archive_bytes.len().min(256)]).to_ascii_lowercase();
    if head.contains("<!doctype") || head.contains("<html") {
        return Err("downloaded archive is an HTML error page".to_string());
    }

    let tmp_dir = data_dir.join(format!("tmp_naive_upd_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
    let _tmp_guard = TempDirGuard::new(tmp_dir.clone());

    let format = if suffix.ends_with(".zip") {
        ArchiveFormat::Zip
    } else {
        ArchiveFormat::TarXz
    };
    let archive_path = tmp_dir.join(if format == ArchiveFormat::Zip {
        "naive.zip"
    } else {
        "naive.tar.xz"
    });
    fs::write(&archive_path, &archive_bytes).map_err(|e| e.to_string())?;

    let extract_dir = tmp_dir.join("extracted");
    fs::create_dir_all(&extract_dir).map_err(|e| e.to_string())?;

    extract_archive(&archive_path, &extract_dir, format)?;

    let target_name = if cfg!(windows) { "naive.exe" } else { "naive" };
    let found = find_file_recursive(&extract_dir, target_name)
        .ok_or_else(|| format!("'{target_name}' not found inside archive"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&found, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod naive binary: {e}"))?;
    }

    let ver = crate::naive_proc::query_naive_version(&found);
    if ver == "not installed" || ver == "unknown" || ver.is_empty() {
        return Err("downloaded naive binary failed --version verification".to_string());
    }

    let bin_dir = data_dir.join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
    let dest = bin_dir.join(target_name);
    install_binary_with_rollback(&found, &dest)?;

    logs.push(
        LogCategory::Updater,
        format!("naive 内核更新成功：{ver} → {}", dest.display()),
    );
    Ok(dest)
}

#[cfg(not(target_os = "android"))]
#[derive(Debug, Clone)]
pub enum DesktopUpdateOutcome {
    AlreadyLatest { current: String, latest: String },
    FallbackBrowser { url: String, reason: String },
    Ready(StagedAppUpdate),
}

#[cfg(not(target_os = "android"))]
#[derive(Debug, Clone)]
pub struct StagedAppUpdate {
    pub version: String,
    pub staged_dir: PathBuf,
    pub source_path: PathBuf,
    pub target_path: PathBuf,
    pub sibling_naive_src: Option<PathBuf>,
    pub sibling_naive_dst: Option<PathBuf>,
    pub sibling_wintun_src: Option<PathBuf>,
    pub sibling_wintun_dst: Option<PathBuf>,
}

#[cfg(not(target_os = "android"))]
fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".naive_upd_probe_{}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Download, cryptographically verify (`SHA256SUMS`), extract, and stage the latest desktop
/// release for safe atomic in-app self-update.
#[cfg(not(target_os = "android"))]
pub async fn download_and_stage_desktop_app_update(
    cfg: &AppConfig,
    data_dir: &Path,
    local_socks_available: bool,
    logs: &LogStore,
) -> Result<DesktopUpdateOutcome, String> {
    let repo = cfg.update.github_repo.trim();
    if repo.is_empty() {
        return Err("未配置 GitHub Release 仓库".to_string());
    }
    let platform_tag = current_platform_tag();
    let app_api = format!("https://api.github.com/repos/{repo}/releases/latest");
    logs.push(
        LogCategory::Updater,
        format!("正在检查客户端最新版本 ({repo}, {platform_tag})..."),
    );

    let rel_bytes = fetch_bytes(&app_api, cfg, local_socks_available)
        .await
        .map_err(|e| format!("查询最新 Release 失败: {e}"))?;
    let rel: serde_json::Value =
        serde_json::from_slice(&rel_bytes).map_err(|e| format!("解析 Release JSON 失败: {e}"))?;
    let tag = rel
        .get("tag_name")
        .and_then(|t| t.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Release JSON 缺少 tag_name".to_string())?;

    let current_ver = format!("v{}", env!("CARGO_PKG_VERSION"));
    if !is_newer_semver(&current_ver, tag) {
        logs.push(
            LogCategory::Updater,
            format!("客户端已是最新版本（当前 {current_ver}，最新 {tag}）"),
        );
        return Ok(DesktopUpdateOutcome::AlreadyLatest {
            current: current_ver,
            latest: tag.to_string(),
        });
    }

    let assets = rel
        .get("assets")
        .and_then(|a| a.as_array())
        .ok_or_else(|| "Release JSON 缺少 assets 列表".to_string())?;

    let fallback_url = select_app_release_asset(assets, platform_tag)
        .or_else(|| {
            rel.get("html_url")
                .and_then(|u| u.as_str())
                .filter(|u| !u.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| format!("https://github.com/{repo}/releases/latest"));

    let current_exe =
        std::env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径: {e}"))?;

    #[cfg(target_os = "macos")]
    let target_path = match detect_macos_app_bundle(&current_exe) {
        Some(bundle) => bundle,
        None => {
            logs.push(
                LogCategory::Updater,
                "检测到非 .app 应用包运行环境，已回退为浏览器下载",
            );
            return Ok(DesktopUpdateOutcome::FallbackBrowser {
                url: fallback_url,
                reason: "当前以开发二进制运行（非 .app 应用包），已改为浏览器下载安装包"
                    .to_string(),
            });
        }
    };

    #[cfg(not(target_os = "macos"))]
    let target_path = current_exe;

    let parent_dir = target_path
        .parent()
        .ok_or_else(|| "无法确定安装目录".to_string())?;
    if !is_dir_writable(parent_dir) {
        logs.push(
            LogCategory::Updater,
            format!(
                "当前安装目录无写入权限（{}），已回退为浏览器打开下载页",
                parent_dir.display()
            ),
        );
        return Ok(DesktopUpdateOutcome::FallbackBrowser {
            url: fallback_url,
            reason: "当前安装目录无写入权限，已改为浏览器打开下载页".to_string(),
        });
    }

    let Some((asset_name, asset_url)) = select_desktop_self_update_asset(assets, platform_tag)
    else {
        return Ok(DesktopUpdateOutcome::FallbackBrowser {
            url: fallback_url,
            reason: format!("未找到适用于 {platform_tag} 的自动更新包，已改为浏览器打开下载页"),
        });
    };

    let sums_url = select_sha256sums_asset(assets)
        .ok_or_else(|| "Release 缺少 SHA256SUMS 校验文件，已中止自动更新".to_string())?;

    logs.push(
        LogCategory::Updater,
        format!("正在下载 SHA256SUMS 校验清单 ({tag})..."),
    );
    let sums_bytes = fetch_bytes(&sums_url, cfg, local_socks_available)
        .await
        .map_err(|e| format!("下载 SHA256SUMS 失败: {e}"))?;
    let sums_text = std::str::from_utf8(&sums_bytes)
        .map_err(|_| "SHA256SUMS 不是有效的 UTF-8 文本".to_string())?;

    logs.push(
        LogCategory::Updater,
        format!("正在下载客户端 {tag} ({asset_name})..."),
    );
    let archive_bytes = fetch_bytes_with_timeout(
        &asset_url,
        cfg,
        local_socks_available,
        ARCHIVE_FETCH_TIMEOUT,
    )
    .await
    .map_err(|e| format!("下载客户端更新包失败: {e}"))?;

    if archive_bytes.is_empty() {
        return Err("下载的客户端更新包为空".to_string());
    }
    let head =
        String::from_utf8_lossy(&archive_bytes[..archive_bytes.len().min(256)]).to_ascii_lowercase();
    if head.contains("<!doctype") || head.contains("<html") {
        return Err("下载的客户端更新包为 HTML 错误页，已中止".to_string());
    }

    verify_sha256sums(sums_text, &asset_name, &archive_bytes)?;
    logs.push(
        LogCategory::Updater,
        format!("SHA256 校验通过 ({asset_name}，{} bytes)", archive_bytes.len()),
    );

    let staged_dir = data_dir.join(format!("tmp_app_upd_{}", std::process::id()));
    let _ = fs::remove_dir_all(&staged_dir);
    fs::create_dir_all(&staged_dir).map_err(|e| format!("创建临时解压目录失败: {e}"))?;
    let mut tmp_guard = TempDirGuard::new(staged_dir.clone());

    let format = if asset_name.ends_with(".zip") {
        ArchiveFormat::Zip
    } else if asset_name.ends_with(".tar.gz") || asset_name.ends_with(".tgz") {
        ArchiveFormat::TarGz
    } else if asset_name.ends_with(".tar.xz") {
        ArchiveFormat::TarXz
    } else {
        return Err(format!("不支持的更新包格式: {asset_name}"));
    };

    let archive_filename = match format {
        ArchiveFormat::Zip => "app_update.zip",
        ArchiveFormat::TarGz => "app_update.tar.gz",
        ArchiveFormat::TarXz => "app_update.tar.xz",
    };
    let archive_path = staged_dir.join(archive_filename);
    fs::write(&archive_path, &archive_bytes).map_err(|e| format!("写入更新包失败: {e}"))?;

    let extract_dir = staged_dir.join("extracted");
    fs::create_dir_all(&extract_dir).map_err(|e| format!("创建解压目录失败: {e}"))?;
    extract_archive(&archive_path, &extract_dir, format)?;

    #[cfg(target_os = "macos")]
    let (source_path, sibling_naive_src, sibling_naive_dst, sibling_wintun_src, sibling_wintun_dst) = {
        use std::os::unix::fs::PermissionsExt;
        let app_dir = extract_dir.join("NaiveProxy-UoT.app");
        let app_dir = if app_dir.is_dir() {
            app_dir
        } else {
            find_dir_recursive(&extract_dir, "NaiveProxy-UoT.app")
                .ok_or_else(|| "更新包内未找到 NaiveProxy-UoT.app".to_string())?
        };
        let main_bin = app_dir.join("Contents/MacOS/naive-uot-client");
        let main_meta = fs::metadata(&main_bin)
            .map_err(|_| "更新包内缺少 Contents/MacOS/naive-uot-client".to_string())?;
        if !main_meta.is_file() || main_meta.len() == 0 {
            return Err("更新包内的 naive-uot-client 可执行文件无效或为空".to_string());
        }
        fs::set_permissions(&main_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod naive-uot-client 失败: {e}"))?;

        let bundled_naive = app_dir.join("Contents/MacOS/naive");
        if bundled_naive.is_file() {
            let naive_meta = fs::metadata(&bundled_naive)
                .map_err(|e| format!("检查内置 naive 失败: {e}"))?;
            if naive_meta.len() == 0 {
                return Err("更新包内内置 naive 可执行文件为空".to_string());
            }
            fs::set_permissions(&bundled_naive, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod bundled naive 失败: {e}"))?;
        }

        let _ = std::process::Command::new("xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(&app_dir)
            .status();

        (app_dir, None, None, None, None)
    };

    #[cfg(not(target_os = "macos"))]
    let (source_path, sibling_naive_src, sibling_naive_dst, sibling_wintun_src, sibling_wintun_dst) = {
        let app_bin_name = if cfg!(windows) {
            "naive-uot-client.exe"
        } else {
            "naive-uot-client"
        };
        let naive_bin_name = if cfg!(windows) { "naive.exe" } else { "naive" };

        let app_bin = find_file_recursive(&extract_dir, app_bin_name)
            .ok_or_else(|| format!("更新包内未找到 {app_bin_name}"))?;
        let app_meta =
            fs::metadata(&app_bin).map_err(|e| format!("检查 {app_bin_name} 失败: {e}"))?;
        if !app_meta.is_file() || app_meta.len() == 0 {
            return Err(format!("更新包内的 {app_bin_name} 无效或为空"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&app_bin, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod {app_bin_name} 失败: {e}"))?;
        }

        let sibling_src = find_file_recursive(&extract_dir, naive_bin_name);
        let sibling_dst = if let Some(ref ns) = sibling_src {
            let nmeta =
                fs::metadata(ns).map_err(|e| format!("检查 {naive_bin_name} 失败: {e}"))?;
            if !nmeta.is_file() || nmeta.len() == 0 {
                return Err(format!("更新包内的 {naive_bin_name} 无效或为空"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(ns, fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("chmod {naive_bin_name} 失败: {e}"))?;
            }
            Some(parent_dir.join(naive_bin_name))
        } else {
            None
        };

        let (wintun_src, wintun_dst) = if cfg!(windows) {
            if let Some(ws) = find_file_recursive(&extract_dir, "wintun.dll") {
                let wmeta =
                    fs::metadata(&ws).map_err(|e| format!("检查 wintun.dll 失败: {e}"))?;
                if !wmeta.is_file() || wmeta.len() == 0 {
                    return Err("更新包内的 wintun.dll 无效或为空".to_string());
                }
                (Some(ws), Some(parent_dir.join("wintun.dll")))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        (app_bin, sibling_src, sibling_dst, wintun_src, wintun_dst)
    };

    logs.push(
        LogCategory::Updater,
        format!("客户端 {tag} 已就绪，准备替换 {}", target_path.display()),
    );

    // Keep staged_dir alive for the detached swap helper, which moves from it and deletes it.
    tmp_guard.disarm();
    Ok(DesktopUpdateOutcome::Ready(StagedAppUpdate {
        version: tag.to_string(),
        staged_dir,
        source_path,
        target_path,
        sibling_naive_src,
        sibling_naive_dst,
        sibling_wintun_src,
        sibling_wintun_dst,
    }))
}

/// Static POSIX shell script for macOS `.app` bundle atomic swap & relaunch.
/// All dynamic values are passed strictly as positional arguments (`$1`..`$5`), never interpolated.
#[cfg(any(target_os = "macos", all(unix, test)))]
const MACOS_SWAP_SCRIPT: &str = r#"trap '' HUP
pid="$1"
src="$2"
dst="$3"
tmp="$4"
relaunch="$5"
if [ -n "$pid" ] && [ "$pid" -gt 0 ] 2>/dev/null; then
  i=0
  while [ "$i" -lt 100 ]; do
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
    i=$((i + 1))
  done
fi
bak="${dst}.bak.$$"
rm -rf "$bak" 2>/dev/null || true
if [ -e "$dst" ]; then
  if ! mv "$dst" "$bak"; then
    rm -rf "$tmp"
    exit 1
  fi
fi
if mv "$src" "$dst"; then
  rm -rf "$bak" "$tmp"
else
  if [ -e "$bak" ]; then
    mv "$bak" "$dst" 2>/dev/null || true
  fi
  rm -rf "$tmp"
  exit 1
fi
xattr -dr com.apple.quarantine "$dst" 2>/dev/null || true
if [ "$relaunch" = "1" ]; then
  open -n "$dst" >/dev/null 2>&1 || true
fi
"#;

/// Static POSIX shell script for Linux binary (+ optional sibling `naive`) atomic swap & relaunch.
/// All dynamic values are passed strictly as positional arguments (`$1`..`$7`), never interpolated.
#[cfg(any(target_os = "linux", all(unix, test)))]
const LINUX_SWAP_SCRIPT: &str = r#"trap '' HUP
pid="$1"
src="$2"
dst="$3"
tmp="$4"
naive_src="$5"
naive_dst="$6"
relaunch="$7"
if [ -n "$pid" ] && [ "$pid" -gt 0 ] 2>/dev/null; then
  i=0
  while [ "$i" -lt 100 ]; do
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
    i=$((i + 1))
  done
fi
bak="${dst}.bak.$$"
rm -f "$bak" 2>/dev/null || true
if [ -e "$dst" ]; then
  if ! mv "$dst" "$bak"; then
    rm -rf "$tmp"
    exit 1
  fi
fi
if mv "$src" "$dst"; then
  chmod 755 "$dst" 2>/dev/null || true
  rm -f "$bak"
else
  if [ -e "$bak" ]; then
    mv "$bak" "$dst" 2>/dev/null || true
  fi
  rm -rf "$tmp"
  exit 1
fi
if [ -n "$naive_src" ] && [ -n "$naive_dst" ] && [ -f "$naive_src" ]; then
  nbak="${naive_dst}.bak.$$"
  rm -f "$nbak" 2>/dev/null || true
  if [ -e "$naive_dst" ]; then
    mv "$naive_dst" "$nbak" 2>/dev/null || true
  fi
  if mv "$naive_src" "$naive_dst"; then
    chmod 755 "$naive_dst" 2>/dev/null || true
    rm -f "$nbak"
  else
    if [ -e "$nbak" ]; then
      mv "$nbak" "$naive_dst" 2>/dev/null || true
    fi
  fi
fi
rm -rf "$tmp"
if [ "$relaunch" = "1" ]; then
  "$dst" >/dev/null 2>&1 &
fi
"#;

/// Static PowerShell script for Windows `.exe` (+ optional sibling `naive.exe` & `wintun.dll`)
/// swap & relaunch. All dynamic values are passed strictly via `$env:UPD_*` environment variables,
/// never interpolated.
#[cfg(any(target_os = "windows", test))]
const WINDOWS_SWAP_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$pidVal = 0
if ($env:UPD_PID) { [int]::TryParse($env:UPD_PID, [ref]$pidVal) | Out-Null }
if ($pidVal -gt 0) {
  for ($i = 0; $i -lt 100; $i++) {
    if (-not (Get-Process -Id $pidVal -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 100
  }
  Start-Sleep -Milliseconds 150
}
$src = $env:UPD_SRC
$dst = $env:UPD_DST
$tmp = $env:UPD_TMP
$bak = "$dst.bak.$PID"
$hadDst = Test-Path -LiteralPath $dst
try {
  if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue }
  if ($hadDst) {
    Move-Item -LiteralPath $dst -Destination $bak -Force
  }
  Move-Item -LiteralPath $src -Destination $dst -Force
  if ($hadDst -and (Test-Path -LiteralPath $bak)) {
    Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue
  }
} catch {
  if ($hadDst -and (Test-Path -LiteralPath $bak) -and (-not (Test-Path -LiteralPath $dst))) {
    Move-Item -LiteralPath $bak -Destination $dst -Force -ErrorAction SilentlyContinue
  }
  if ($tmp -and (Test-Path -LiteralPath $tmp)) {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
  }
  exit 1
}
$nsrc = $env:UPD_NAIVE_SRC
$ndst = $env:UPD_NAIVE_DST
if ($nsrc -and $ndst -and (Test-Path -LiteralPath $nsrc)) {
  $nbak = "$ndst.bak.$PID"
  $hadNaive = Test-Path -LiteralPath $ndst
  try {
    if (Test-Path -LiteralPath $nbak) { Remove-Item -LiteralPath $nbak -Force -ErrorAction SilentlyContinue }
    if ($hadNaive) {
      Move-Item -LiteralPath $ndst -Destination $nbak -Force
    }
    Move-Item -LiteralPath $nsrc -Destination $ndst -Force
    if ($hadNaive -and (Test-Path -LiteralPath $nbak)) {
      Remove-Item -LiteralPath $nbak -Force -ErrorAction SilentlyContinue
    }
  } catch {
    if ($hadNaive -and (Test-Path -LiteralPath $nbak) -and (-not (Test-Path -LiteralPath $ndst))) {
      Move-Item -LiteralPath $nbak -Destination $ndst -Force -ErrorAction SilentlyContinue
    }
  }
}
$wsrc = $env:UPD_WINTUN_SRC
$wdst = $env:UPD_WINTUN_DST
if ($wsrc -and $wdst -and (Test-Path -LiteralPath $wsrc)) {
  $wbak = "$wdst.bak.$PID"
  $hadWintun = Test-Path -LiteralPath $wdst
  try {
    if (Test-Path -LiteralPath $wbak) { Remove-Item -LiteralPath $wbak -Force -ErrorAction SilentlyContinue }
    if ($hadWintun) {
      Move-Item -LiteralPath $wdst -Destination $wbak -Force
    }
    Move-Item -LiteralPath $wsrc -Destination $wdst -Force
    if ($hadWintun -and (Test-Path -LiteralPath $wbak)) {
      Remove-Item -LiteralPath $wbak -Force -ErrorAction SilentlyContinue
    }
  } catch {
    if ($hadWintun -and (Test-Path -LiteralPath $wbak) -and (-not (Test-Path -LiteralPath $wdst))) {
      Move-Item -LiteralPath $wbak -Destination $wdst -Force -ErrorAction SilentlyContinue
    }
  }
}
if ($tmp -and (Test-Path -LiteralPath $tmp)) {
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
Start-Process -FilePath $dst
"#;

/// Spawn a detached OS helper that waits for the current process to exit, atomically swaps the
/// staged update into place with `.bak` rollback on failure, cleans up `staged_dir`, and relaunches.
#[cfg(not(target_os = "android"))]
pub fn spawn_self_update_and_relaunch(staged: &StagedAppUpdate) -> Result<(), String> {
    use std::process::{Command, Stdio};

    if !staged.source_path.exists() {
        return Err(format!(
            "staged update artifact missing: {}",
            staged.source_path.display()
        ));
    }

    let pid = std::process::id().to_string();

    #[cfg(target_os = "macos")]
    {
        Command::new("/bin/sh")
            .args(["-c", MACOS_SWAP_SCRIPT, "--"])
            .arg(&pid)
            .arg(&staged.source_path)
            .arg(&staged.target_path)
            .arg(&staged.staged_dir)
            .arg("1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 macOS 自动更新脚本失败: {e}"))?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let naive_src = staged
            .sibling_naive_src
            .as_deref()
            .unwrap_or(Path::new(""));
        let naive_dst = staged
            .sibling_naive_dst
            .as_deref()
            .unwrap_or(Path::new(""));
        Command::new("/bin/sh")
            .args(["-c", LINUX_SWAP_SCRIPT, "--"])
            .arg(&pid)
            .arg(&staged.source_path)
            .arg(&staged.target_path)
            .arg(&staged.staged_dir)
            .arg(naive_src)
            .arg(naive_dst)
            .arg("1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 Linux 自动更新脚本失败: {e}"))?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let naive_src = staged
            .sibling_naive_src
            .as_deref()
            .unwrap_or(Path::new(""));
        let naive_dst = staged
            .sibling_naive_dst
            .as_deref()
            .unwrap_or(Path::new(""));
        let wintun_src = staged
            .sibling_wintun_src
            .as_deref()
            .unwrap_or(Path::new(""));
        let wintun_dst = staged
            .sibling_wintun_dst
            .as_deref()
            .unwrap_or(Path::new(""));
        Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                WINDOWS_SWAP_SCRIPT,
            ])
            .env("UPD_PID", &pid)
            .env("UPD_SRC", &staged.source_path)
            .env("UPD_DST", &staged.target_path)
            .env("UPD_TMP", &staged.staged_dir)
            .env("UPD_NAIVE_SRC", naive_src)
            .env("UPD_NAIVE_DST", naive_dst)
            .env("UPD_WINTUN_SRC", wintun_src)
            .env("UPD_WINTUN_DST", wintun_dst)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 Windows 自动更新脚本失败: {e}"))?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = pid;
        Err("当前桌面系统不支持应用内自动替换更新".to_string())
    }
}

#[cfg(not(target_os = "android"))]
struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

#[cfg(not(target_os = "android"))]
impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

#[cfg(not(target_os = "android"))]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(not(target_os = "android"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveFormat {
    Zip,
    TarXz,
    TarGz,
}

#[cfg(not(target_os = "android"))]
fn extract_archive(
    archive_path: &Path,
    extract_dir: &Path,
    format: ArchiveFormat,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let tar_ok = std::process::Command::new("tar")
            .creation_flags(CREATE_NO_WINDOW)
            .arg("-xf")
            .arg(archive_path)
            .arg("-C")
            .arg(extract_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if tar_ok {
            return Ok(());
        }
        if format == ArchiveFormat::Zip {
            const EXPAND_SCRIPT: &str =
                "Expand-Archive -LiteralPath $env:UPD_ARCHIVE -DestinationPath $env:UPD_DEST -Force";
            let status = std::process::Command::new("powershell.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["-NoProfile", "-NonInteractive", "-Command", EXPAND_SCRIPT])
                .env("UPD_ARCHIVE", archive_path)
                .env("UPD_DEST", extract_dir)
                .status()
                .map_err(|e| format!("PowerShell Expand-Archive failed: {e}"))?;
            if status.success() {
                return Ok(());
            }
        }
        Err("failed to extract archive on Windows".to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let status = match format {
            ArchiveFormat::Zip => std::process::Command::new("unzip")
                .arg("-o")
                .arg(archive_path)
                .arg("-d")
                .arg(extract_dir)
                .status()
                .map_err(|e| format!("unzip failed: {e}"))?,
            ArchiveFormat::TarXz => std::process::Command::new("tar")
                .arg("-xJf")
                .arg(archive_path)
                .arg("-C")
                .arg(extract_dir)
                .status()
                .map_err(|e| format!("tar -xJf failed: {e}"))?,
            ArchiveFormat::TarGz => std::process::Command::new("tar")
                .arg("-xzf")
                .arg(archive_path)
                .arg("-C")
                .arg(extract_dir)
                .status()
                .map_err(|e| format!("tar -xzf failed: {e}"))?,
        };
        if !status.success() {
            return Err("failed to extract archive".to_string());
        }
        Ok(())
    }
}

/// Safely replace `dest` with `source` (staging on the same filesystem, backing up to `.bak`,
/// and rolling back automatically if replacement fails).
#[cfg(not(target_os = "android"))]
pub fn install_binary_with_rollback(source: &Path, dest: &Path) -> Result<(), String> {
    let parent = dest.parent().ok_or("invalid destination path")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid destination filename")?;
    let staged = parent.join(format!("{name}.new.{}", std::process::id()));
    let bak = parent.join(format!("{name}.bak"));

    fs::copy(source, &staged).map_err(|e| format!("stage new binary failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
    }

    let had_existing = dest.is_file();
    if had_existing {
        let _ = fs::remove_file(&bak);
        // On Windows, renaming a running .exe out of the way succeeds even while copy/overwrite fails
        if let Err(e) = fs::rename(dest, &bak) {
            let _ = fs::remove_file(&staged);
            return Err(format!("backup existing binary failed: {e}"));
        }
    }

    if let Err(e) = fs::rename(&staged, dest) {
        let _ = fs::remove_file(&staged);
        if had_existing {
            let _ = fs::rename(&bak, dest);
        }
        return Err(format!("install new binary failed (rolled back): {e}"));
    }
    Ok(())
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

#[cfg(target_os = "macos")]
fn find_dir_recursive(dir: &Path, dirname: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if p.file_name().and_then(|n| n.to_str()) == Some(dirname) {
                return Some(p);
            }
            if let Some(found) = find_dir_recursive(&p, dirname) {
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

/// Select the best matching release asset download URL for a given `platform_tag`
/// (e.g., `"android-arm64-v8a"`, `"macos-arm64"`, `"windows-x64"`, `"linux-x64"`).
/// Handles both clean (`...-android-arm64-v8a.apk`) and Gradle-suffixed (`...-android-arm64-v8a-release.apk`) names.
/// On `macos-*`, prefers `.dmg` for browser fallback, falling back to `.tar.gz`.
pub fn select_app_release_asset(assets: &[serde_json::Value], platform_tag: &str) -> Option<String> {
    let pick = |predicate: &dyn Fn(&str) -> bool| -> Option<String> {
        assets.iter().find_map(|a| {
            let name = a.get("name")?.as_str()?;
            if predicate(name) {
                a.get("browser_download_url")?
                    .as_str()
                    .filter(|u| !u.is_empty())
                    .map(|u| u.to_string())
            } else {
                None
            }
        })
    };

    if let Some(abi) = platform_tag.strip_prefix("android-") {
        if let Some(url) = pick(&|name| name.ends_with(".apk") && name.contains(abi)) {
            return Some(url);
        }
        return pick(&|name| name.ends_with(".apk") && name.contains("universal"));
    }

    if platform_tag.starts_with("macos-") {
        if let Some(url) = pick(&|name| name.contains(platform_tag) && name.ends_with(".dmg")) {
            return Some(url);
        }
        if let Some(url) = pick(&|name| name.contains(platform_tag) && name.ends_with(".tar.gz")) {
            return Some(url);
        }
    }

    pick(&|name| name.contains(platform_tag))
}

/// Select the self-update archive `(asset_name, download_url)` for a desktop `platform_tag`:
/// - `macos-arm64` / `macos-x64` -> `.tar.gz` (contains `NaiveProxy-UoT.app/`)
/// - `linux-x64` / `linux-arm64` -> `.tar.gz`
/// - `windows-x64` / `windows-arm64` -> `.zip`
pub fn select_desktop_self_update_asset(
    assets: &[serde_json::Value],
    platform_tag: &str,
) -> Option<(String, String)> {
    let required_ext = match platform_tag {
        "macos-arm64" | "macos-x64" | "linux-x64" | "linux-arm64" => ".tar.gz",
        "windows-x64" | "windows-arm64" => ".zip",
        _ => return None,
    };

    assets.iter().find_map(|a| {
        let name = a.get("name")?.as_str()?;
        if name.contains(platform_tag) && name.ends_with(required_ext) {
            let url = a
                .get("browser_download_url")?
                .as_str()
                .filter(|u| !u.is_empty())?;
            Some((name.to_string(), url.to_string()))
        } else {
            None
        }
    })
}

/// Select the `SHA256SUMS` manifest download URL from a GitHub Release assets array.
pub fn select_sha256sums_asset(assets: &[serde_json::Value]) -> Option<String> {
    assets.iter().find_map(|a| {
        let name = a.get("name")?.as_str()?;
        if name == "SHA256SUMS" {
            a.get("browser_download_url")?
                .as_str()
                .filter(|u| !u.is_empty())
                .map(|u| u.to_string())
        } else {
            None
        }
    })
}

pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (Gregorian calendar, exact for all dates)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} UTC")
}

fn format_utc_timestamp_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc_timestamp(secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DEFAULT_CHNROUTE6_URL, LEGACY_DEAD_CHNROUTE6_URL};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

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

    #[test]
    fn sha256_nist_fips_180_4_vectors() {
        // Empty input
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // "abc"
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 448-bit (56-byte) two-block padding boundary
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 896-bit (112-byte) multi-block vector
        assert_eq!(
            sha256_hex(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        // 1,000,000 repetitions of 'a'
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&million_a),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        // 55-byte (single padded block), 64-byte (exact block + extra pad block), 65-byte boundaries
        assert_eq!(
            sha256_hex(&[b'x'; 55]),
            "d5e285683cd4efc02d021a5c62014694958901005d6f71e89e0989fac77e4072"
        );
        assert_eq!(
            sha256_hex(&[b'x'; 64]),
            "7ce100971f64e7001e8fe5a51973ecdfe1ced42befe7ee8d5fd6219506b5393c"
        );
        assert_eq!(
            sha256_hex(&[b'x'; 65]),
            "9537c5fdf120482f7d58d25e9ed583f52c02b4e304ea814db1633ad565aed7e9"
        );
    }

    #[test]
    fn verify_sha256sums_handles_formats_and_rejects_tampering() {
        let payload = b"release-archive-bytes-v1.0.9";
        let digest = sha256_hex(payload);
        let sums = format!(
            "\u{feff}# SHA256SUMS\r\n\
             {digest}  naive-uot-client-v1.0.9-macos-arm64.tar.gz\r\n\
             {} *./naive-uot-client-v1.0.9-windows-x64.zip\r\n\
             0000000000000000000000000000000000000000000000000000000000000000  other.tar.gz\n",
            digest.to_ascii_uppercase()
        );

        assert!(verify_sha256sums(&sums, "naive-uot-client-v1.0.9-macos-arm64.tar.gz", payload).is_ok());
        assert!(verify_sha256sums(&sums, "./naive-uot-client-v1.0.9-macos-arm64.tar.gz", payload).is_ok());
        assert!(verify_sha256sums(&sums, "naive-uot-client-v1.0.9-windows-x64.zip", payload).is_ok());

        // Reject tampered byte
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0x01;
        let err = verify_sha256sums(&sums, "naive-uot-client-v1.0.9-macos-arm64.tar.gz", &tampered)
            .unwrap_err();
        assert!(err.contains("SHA256 mismatch"), "unexpected error: {err}");

        // Reject missing filename
        let missing = verify_sha256sums(&sums, "nonexistent.tar.gz", payload).unwrap_err();
        assert!(missing.contains("missing entry"), "unexpected error: {missing}");

        // Reject malformed short hash
        let bad_line = "deadbeef  naive-uot-client-v1.0.9-linux-x64.tar.gz\n";
        assert!(verify_sha256sums(bad_line, "naive-uot-client-v1.0.9-linux-x64.tar.gz", payload).is_err());

        // Reject conflicting duplicate entries
        let conflict = format!(
            "{digest}  dup.tar.gz\n\
             ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  dup.tar.gz\n"
        );
        assert!(verify_sha256sums(&conflict, "dup.tar.gz", payload).is_err());
    }

    #[test]
    fn is_newer_semver_compares_numerically() {
        assert!(is_newer_semver("v1.0.8", "v1.0.9"));
        assert!(is_newer_semver("1.0.8", "v1.0.9"));
        assert!(is_newer_semver("v1.0.9", "v1.0.10"));
        assert!(is_newer_semver("v1.0.10", "v1.1.0"));
        assert!(is_newer_semver("v1.9.9", "v2.0.0"));
        assert!(is_newer_semver("v1.0.9-rc.1", "v1.0.9"));

        assert!(!is_newer_semver("v1.0.9", "v1.0.9"));
        assert!(!is_newer_semver("1.0.9", "v1.0.9"));
        assert!(!is_newer_semver("v1.0.10", "v1.0.9"));
        assert!(!is_newer_semver("v1.0.9", "v1.0.9-rc.1"));
        assert!(!is_newer_semver("v1.0.9", "unknown"));
        assert!(!is_newer_semver("unknown", "v1.0.9"));
    }

    #[test]
    fn select_release_self_update_and_sha256sums_assets() {
        let assets = vec![
            serde_json::json!({
                "name": "naive-uot-client-v1.0.9-macos-arm64.tar.gz",
                "browser_download_url": "https://example.invalid/macos-arm64.tar.gz"
            }),
            serde_json::json!({
                "name": "naive-uot-client-v1.0.9-macos-arm64.dmg",
                "browser_download_url": "https://example.invalid/macos-arm64.dmg"
            }),
            serde_json::json!({
                "name": "naive-uot-client-v1.0.9-macos-x64.tar.gz",
                "browser_download_url": "https://example.invalid/macos-x64.tar.gz"
            }),
            serde_json::json!({
                "name": "naive-uot-client-v1.0.9-linux-x64.tar.gz",
                "browser_download_url": "https://example.invalid/linux-x64.tar.gz"
            }),
            serde_json::json!({
                "name": "naive-uot-client-v1.0.9-windows-x64.zip",
                "browser_download_url": "https://example.invalid/windows-x64.zip"
            }),
            serde_json::json!({
                "name": "naive-uot-client-v1.0.9-android-arm64-v8a.apk",
                "browser_download_url": "https://example.invalid/android-arm64.apk"
            }),
            serde_json::json!({
                "name": "naive-uot-client-v1.0.9-android-universal.apk",
                "browser_download_url": "https://example.invalid/android-universal.apk"
            }),
            serde_json::json!({
                "name": "SHA256SUMS",
                "browser_download_url": "https://example.invalid/SHA256SUMS"
            }),
        ];

        // Browser fallback prefers .dmg on macOS even if .tar.gz appears earlier, and falls back to .tar.gz
        assert_eq!(
            select_app_release_asset(&assets, "macos-arm64").as_deref(),
            Some("https://example.invalid/macos-arm64.dmg")
        );
        assert_eq!(
            select_app_release_asset(&assets, "macos-x64").as_deref(),
            Some("https://example.invalid/macos-x64.tar.gz")
        );
        assert_eq!(
            select_app_release_asset(&assets, "android-arm64-v8a").as_deref(),
            Some("https://example.invalid/android-arm64.apk")
        );
        assert_eq!(
            select_app_release_asset(&assets, "android-x86_64").as_deref(),
            Some("https://example.invalid/android-universal.apk")
        );

        // Desktop self-update prefers .tar.gz on macOS/Linux and .zip on Windows
        assert_eq!(
            select_desktop_self_update_asset(&assets, "macos-arm64"),
            Some((
                "naive-uot-client-v1.0.9-macos-arm64.tar.gz".to_string(),
                "https://example.invalid/macos-arm64.tar.gz".to_string()
            ))
        );
        assert_eq!(
            select_desktop_self_update_asset(&assets, "linux-x64"),
            Some((
                "naive-uot-client-v1.0.9-linux-x64.tar.gz".to_string(),
                "https://example.invalid/linux-x64.tar.gz".to_string()
            ))
        );
        assert_eq!(
            select_desktop_self_update_asset(&assets, "windows-x64"),
            Some((
                "naive-uot-client-v1.0.9-windows-x64.zip".to_string(),
                "https://example.invalid/windows-x64.zip".to_string()
            ))
        );
        assert_eq!(select_desktop_self_update_asset(&assets, "android-arm64-v8a"), None);

        assert_eq!(
            select_sha256sums_asset(&assets).as_deref(),
            Some("https://example.invalid/SHA256SUMS")
        );
    }

    #[test]
    fn detect_macos_app_bundle_paths() {
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Applications/NaiveProxy-UoT.app/Contents/MacOS/naive-uot-client"
            )),
            Some(PathBuf::from("/Applications/NaiveProxy-UoT.app"))
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Users/me/My Apps/Naive 'UoT'.app/Contents/MacOS/naive-uot-client"
            )),
            Some(PathBuf::from("/Users/me/My Apps/Naive 'UoT'.app"))
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Users/leo/Project/naive-uot-client/target/debug/naive-uot-client"
            )),
            None
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new("/tmp/fake.app/bin/naive-uot-client")),
            None
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Applications/.app/Contents/MacOS/naive-uot-client"
            )),
            None
        );
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn dir_writability_probe_works_and_cleans_up() {
        let dir = make_temp_dir("naive_upd_writable");
        assert!(is_dir_writable(&dir));
        // Ensure probe file was removed
        let remaining: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert!(remaining.is_empty(), "probe file was not cleaned up");

        assert!(!is_dir_writable(&dir.join("does_not_exist")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_dir = dir.join("readonly");
            fs::create_dir_all(&ro_dir).unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let is_root = unsafe { libc::geteuid() == 0 };
            if !is_root {
                assert!(!is_dir_writable(&ro_dir));
            }
            let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn tar_gz_extract_and_sha256_verify_dry_run() {
        let dir = make_temp_dir("naive_upd_targz");
        let stage = dir.join("pack");
        let app_macos = stage.join("NaiveProxy-UoT.app/Contents/MacOS");
        fs::create_dir_all(&app_macos).unwrap();
        fs::write(app_macos.join("naive-uot-client"), b"fake-app-binary-v1.0.9").unwrap();
        fs::write(app_macos.join("naive"), b"fake-naive-binary").unwrap();

        let archive_name = "naive-uot-client-v1.0.9-macos-arm64.tar.gz";
        let archive_path = dir.join(archive_name);
        let status = std::process::Command::new("tar")
            .arg("-czf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&stage)
            .arg("NaiveProxy-UoT.app")
            .status()
            .unwrap();
        assert!(status.success());

        let bytes = fs::read(&archive_path).unwrap();
        let sums = format!("{}  {archive_name}\n", sha256_hex(&bytes));
        verify_sha256sums(&sums, archive_name, &bytes).unwrap();

        let extract_dir = dir.join("extracted");
        fs::create_dir_all(&extract_dir).unwrap();
        extract_archive(&archive_path, &extract_dir, ArchiveFormat::TarGz).unwrap();

        assert_eq!(
            fs::read(extract_dir.join("NaiveProxy-UoT.app/Contents/MacOS/naive-uot-client")).unwrap(),
            b"fake-app-binary-v1.0.9"
        );
        assert_eq!(
            fs::read(extract_dir.join("NaiveProxy-UoT.app/Contents/MacOS/naive")).unwrap(),
            b"fake-naive-binary"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn macos_and_linux_swap_scripts_dry_run_and_rollback() {
        let dir = make_temp_dir("naive_upd_swap");

        // 1. macOS swap script dry-run (with spaces & single quotes in path to prove zero injection)
        let install_root = dir.join("My 'Apps' Dir");
        let dst_app = install_root.join("NaiveProxy-UoT.app");
        let tmp_dir = dir.join("tmp_app_upd_test");
        let src_app = tmp_dir.join("extracted/NaiveProxy-UoT.app");
        fs::create_dir_all(dst_app.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(src_app.join("Contents/MacOS")).unwrap();
        fs::write(dst_app.join("Contents/MacOS/naive-uot-client"), b"old-v1.0.8").unwrap();
        fs::write(src_app.join("Contents/MacOS/naive-uot-client"), b"new-v1.0.9").unwrap();

        let status = std::process::Command::new("/bin/sh")
            .args(["-c", MACOS_SWAP_SCRIPT, "--"])
            .arg("0")
            .arg(&src_app)
            .arg(&dst_app)
            .arg(&tmp_dir)
            .arg("0") // relaunch=0 (dry-run: never invoke `open`)
            .status()
            .unwrap();
        assert!(status.success(), "macOS swap dry-run failed");
        assert_eq!(
            fs::read(dst_app.join("Contents/MacOS/naive-uot-client")).unwrap(),
            b"new-v1.0.9"
        );
        assert!(!tmp_dir.exists(), "tmp_dir should be cleaned after macOS swap");
        let leftover_baks: Vec<_> = fs::read_dir(&install_root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak."))
            .collect();
        assert!(leftover_baks.is_empty(), "stale .bak left behind after swap");

        // 2. macOS swap script rollback when source is missing
        let tmp_dir_fail = dir.join("tmp_app_upd_fail");
        fs::create_dir_all(&tmp_dir_fail).unwrap();
        let missing_src = tmp_dir_fail.join("extracted/Missing.app");
        let fail_status = std::process::Command::new("/bin/sh")
            .args(["-c", MACOS_SWAP_SCRIPT, "--"])
            .arg("0")
            .arg(&missing_src)
            .arg(&dst_app)
            .arg(&tmp_dir_fail)
            .arg("0")
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!fail_status.success(), "expected non-zero exit on missing src");
        assert_eq!(
            fs::read(dst_app.join("Contents/MacOS/naive-uot-client")).unwrap(),
            b"new-v1.0.9",
            "original bundle must be rolled back intact"
        );
        assert!(!tmp_dir_fail.exists(), "tmp_dir must be cleaned on rollback");

        // 3. Linux swap script dry-run (binary + optional sibling naive) & rollback
        let linux_dir = dir.join("linux install");
        let linux_tmp = dir.join("tmp_linux_upd");
        fs::create_dir_all(&linux_dir).unwrap();
        fs::create_dir_all(&linux_tmp).unwrap();
        let dst_bin = linux_dir.join("naive-uot-client");
        let dst_naive = linux_dir.join("naive");
        let src_bin = linux_tmp.join("naive-uot-client");
        let src_naive = linux_tmp.join("naive");
        fs::write(&dst_bin, b"linux-app-old").unwrap();
        fs::write(&dst_naive, b"linux-naive-old").unwrap();
        fs::write(&src_bin, b"linux-app-new").unwrap();
        fs::write(&src_naive, b"linux-naive-new").unwrap();

        let l_status = std::process::Command::new("/bin/sh")
            .args(["-c", LINUX_SWAP_SCRIPT, "--"])
            .arg("0")
            .arg(&src_bin)
            .arg(&dst_bin)
            .arg(&linux_tmp)
            .arg(&src_naive)
            .arg(&dst_naive)
            .arg("0")
            .status()
            .unwrap();
        assert!(l_status.success(), "Linux swap dry-run failed");
        assert_eq!(fs::read(&dst_bin).unwrap(), b"linux-app-new");
        assert_eq!(fs::read(&dst_naive).unwrap(), b"linux-naive-new");
        assert!(!linux_tmp.exists(), "linux tmp_dir must be cleaned");

        // Linux rollback on missing source
        let linux_tmp_fail = dir.join("tmp_linux_fail");
        fs::create_dir_all(&linux_tmp_fail).unwrap();
        let l_fail = std::process::Command::new("/bin/sh")
            .args(["-c", LINUX_SWAP_SCRIPT, "--"])
            .arg("0")
            .arg(linux_tmp_fail.join("missing-bin"))
            .arg(&dst_bin)
            .arg(&linux_tmp_fail)
            .arg("")
            .arg("")
            .arg("0")
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!l_fail.success());
        assert_eq!(fs::read(&dst_bin).unwrap(), b"linux-app-new");
        assert!(!linux_tmp_fail.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_swap_script_swaps_wintun_dll_via_env_vars_with_rollback() {
        assert!(WINDOWS_SWAP_SCRIPT.contains("$wsrc = $env:UPD_WINTUN_SRC"));
        assert!(WINDOWS_SWAP_SCRIPT.contains("$wdst = $env:UPD_WINTUN_DST"));
        assert!(WINDOWS_SWAP_SCRIPT.contains("Move-Item -LiteralPath $wsrc -Destination $wdst -Force"));
        assert!(WINDOWS_SWAP_SCRIPT.contains("Move-Item -LiteralPath $wbak -Destination $wdst -Force"));
    }
}
