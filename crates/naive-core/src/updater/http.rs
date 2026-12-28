//! HTTP fetch helpers with local SOCKS5 proxy preference and GitHub mirror fallback.

use crate::config::AppConfig;
use std::time::Duration;

const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(45);
#[cfg(not(target_os = "android"))]
pub(super) const ARCHIVE_FETCH_TIMEOUT: Duration = Duration::from_secs(180);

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

pub(super) async fn fetch_bytes(
    url: &str,
    cfg: &AppConfig,
    local_socks_available: bool,
) -> Result<Vec<u8>, String> {
    fetch_bytes_with_timeout(url, cfg, local_socks_available, DEFAULT_FETCH_TIMEOUT).await
}

pub(super) async fn fetch_bytes_with_timeout(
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

    // 2. Try configured GitHub mirror first (if set), then fall back to direct URL (explicitly
    // bypassing any OS/env HTTP_PROXY so fallback never loops through a broken local proxy).
    let mirror_url = apply_github_mirror(url, &cfg.update.github_proxy);
    let client = reqwest::Client::builder()
        .no_proxy()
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
