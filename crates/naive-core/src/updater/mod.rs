//! Async updater for all 8 whitelist/blacklist rule sets, GitHub Release version checks,
//! desktop `klzgrad/naiveproxy` core updates with anti-HTML validation & rollback,
//! and SHA-256 verified desktop in-app self-update with atomic swap & auto-relaunch.

#[cfg(not(target_os = "android"))]
mod core_bin;
mod http;
mod rules;
mod self_update;
mod sha256;

#[cfg(not(target_os = "android"))]
pub use core_bin::{install_binary_with_rollback, update_desktop_naive_binary};
pub use rules::{
    list_rule_metas, rollback_single_rule, update_all_enabled_rules, update_single_rule,
    url_for_rule, validate_rule_payload, RuleSpec, RULE_SPECS,
};
pub use self_update::detect_macos_app_bundle;
#[cfg(not(target_os = "android"))]
pub use self_update::{
    download_and_stage_desktop_app_update, spawn_self_update_and_relaunch, DesktopUpdateOutcome,
    StagedAppUpdate,
};
pub use sha256::{sha256_hex, verify_sha256sums};

use crate::config::AppConfig;
use http::fetch_bytes;
use serde::{Deserialize, Serialize};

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

pub(super) fn format_utc_timestamp_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc_timestamp(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            select_desktop_self_update_asset(&assets, "android-arm64-v8a"),
            None
        );

        assert_eq!(
            select_sha256sums_asset(&assets).as_deref(),
            Some("https://example.invalid/SHA256SUMS")
        );
    }
}
