use naive_core::config::{PerAppMode, RoutingMode};
use naive_core::log_buf::{LogCategory, LogStore};
use std::fs;
use std::path::Path;

pub(crate) fn load_theme_mode(data_dir: &Path) -> i32 {
    let raw = fs::read_to_string(data_dir.join("ui_theme.txt")).unwrap_or_default();
    match raw.trim() {
        "light" => 1,
        "dark" => 2,
        _ => 0,
    }
}

pub(crate) fn save_theme_mode(data_dir: &Path, mode: i32) {
    let label = match mode {
        1 => "light",
        2 => "dark",
        _ => "auto",
    };
    let _ = fs::create_dir_all(data_dir);
    let _ = fs::write(data_dir.join("ui_theme.txt"), label);
}

pub(crate) fn routing_mode_zh(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::BypassCn => "绕过大陆",
        RoutingMode::Global => "全局上网",
        RoutingMode::ProxyForeign => "仅代理外网",
        RoutingMode::BypassCnIp => "仅绕过大陆IP",
        RoutingMode::Custom => "纯自定义",
        RoutingMode::Direct => "仅本地端口",
    }
}

pub(crate) fn routing_mode_to_index(mode: RoutingMode) -> i32 {
    match mode {
        RoutingMode::BypassCn => 0,
        RoutingMode::Global => 1,
        RoutingMode::ProxyForeign => 2,
        RoutingMode::BypassCnIp => 3,
        RoutingMode::Custom => 4,
        RoutingMode::Direct => 5,
    }
}

pub(crate) fn per_app_mode_to_index(mode: PerAppMode) -> i32 {
    match mode {
        PerAppMode::AllApps => 0,
        PerAppMode::BypassSelected => 1,
        PerAppMode::ProxyOnlySelected => 2,
    }
}

pub(crate) fn concurrency_to_index(concurrency: u16) -> i32 {
    i32::from(concurrency.clamp(1, 4) - 1)
}

pub(crate) fn concurrency_from_index(idx: i32) -> u16 {
    (idx.clamp(0, 3) + 1) as u16
}

pub(crate) fn format_concurrency_badge(concurrency: u16) -> String {
    if concurrency > 1 {
        format!("×{concurrency}")
    } else {
        String::new()
    }
}

pub(crate) fn latency_level_for(ok: bool, latency_ms: u64) -> i32 {
    if !ok {
        4
    } else if latency_ms < 150 {
        2
    } else if latency_ms < 350 {
        3
    } else {
        4
    }
}

fn extract_ts_prefix(line: &str) -> Option<&str> {
    let prefix = line.get(..10)?;
    let b = prefix.as_bytes();
    if b[0] == b'['
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3] == b':'
        && b[4].is_ascii_digit()
        && b[5].is_ascii_digit()
        && b[6] == b':'
        && b[7].is_ascii_digit()
        && b[8].is_ascii_digit()
        && b[9] == b']'
    {
        Some(prefix)
    } else {
        None
    }
}

fn tag_log_line(tag: &str, line: &str) -> String {
    if let Some(ts) = extract_ts_prefix(line) {
        if let Some(rest) = line.get(10..) {
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            return format!("{ts} [{tag}] {rest}");
        }
    }
    format!("[{tag}] {line}")
}

pub(crate) fn format_logs_for_tab(logs: &LogStore, tab: i32) -> String {
    match tab {
        1 => logs.get_text(LogCategory::Router),
        2 => {
            let raw = logs.get_text(LogCategory::Router);
            raw.lines()
                .filter(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower.contains("dns")
                        || lower.contains("fakeip")
                        || lower.contains("aaaa")
                        || lower.contains("adblock")
                        || line.contains("解析")
                        || line.contains("域名")
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        3 => logs.get_text(LogCategory::Naive),
        4 => logs.get_text(LogCategory::Updater),
        _ => {
            // 0 = 全部 (merge Router, Naive, Updater chronologically by [HH:MM:SS] prefix)
            let mut entries: Vec<(String, usize, String)> = Vec::new();
            let mut seq = 0usize;
            for (cat, tag) in [
                (LogCategory::Router, "路由"),
                (LogCategory::Naive, "Naive"),
                (LogCategory::Updater, "系统"),
            ] {
                let text = logs.get_text(cat);
                let mut last_ts = String::new();
                for line in text.lines() {
                    if line.is_empty() {
                        continue;
                    }
                    if let Some(ts) = extract_ts_prefix(line) {
                        last_ts = ts.to_string();
                    }
                    entries.push((last_ts.clone(), seq, tag_log_line(tag, line)));
                    seq += 1;
                }
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            entries
                .into_iter()
                .map(|(_, _, line)| line)
                .collect::<Vec<_>>()
                .join("\n")
        }
    }
}

pub(crate) fn fmt_bytes(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", units[i])
    }
}

pub(crate) fn fmt_speed_parts(bytes_per_sec: f64) -> (String, &'static str) {
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return ("0".to_string(), "B/s");
    }
    let units = ["B/s", "KB/s", "MB/s", "GB/s"];
    let mut v = bytes_per_sec;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        (format!("{v:.0}"), units[i])
    } else {
        (format!("{v:.2}"), units[i])
    }
}

pub(crate) fn fmt_uptime(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_latency_level_thresholds() {
        assert_eq!(latency_level_for(false, 20), 4);
        assert_eq!(latency_level_for(true, 42), 2);
        assert_eq!(latency_level_for(true, 149), 2);
        assert_eq!(latency_level_for(true, 150), 3);
        assert_eq!(latency_level_for(true, 349), 3);
        assert_eq!(latency_level_for(true, 350), 4);
    }

    #[test]
    fn test_fmt_uptime_and_bytes() {
        assert_eq!(fmt_uptime(0), "0s");
        assert_eq!(fmt_uptime(59), "59s");
        assert_eq!(fmt_uptime(125), "2m 5s");
        assert_eq!(fmt_uptime(3665), "1h 1m");
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(2048), "2.00 KiB");
    }

    #[test]
    fn test_fmt_speed_parts() {
        assert_eq!(fmt_speed_parts(0.0), ("0".to_string(), "B/s"));
        assert_eq!(fmt_speed_parts(-12.5), ("0".to_string(), "B/s"));
        assert_eq!(fmt_speed_parts(f64::NAN), ("0".to_string(), "B/s"));
        assert_eq!(fmt_speed_parts(512.0), ("512".to_string(), "B/s"));
        assert_eq!(fmt_speed_parts(2048.0), ("2.00".to_string(), "KB/s"));
        assert_eq!(
            fmt_speed_parts(83.4 * 1024.0 * 1024.0),
            ("83.40".to_string(), "MB/s")
        );
        assert_eq!(
            fmt_speed_parts(1.5 * 1024.0 * 1024.0 * 1024.0),
            ("1.50".to_string(), "GB/s")
        );
    }

    #[test]
    fn test_format_logs_five_segments() {
        let store = LogStore::new(64);
        store.push(LogCategory::Router, "分流模式已热切换为: bypass-cn");
        store.push(
            LogCategory::Router,
            "DNS FakeIP 查询 google.com -> 198.18.0.1",
        );
        store.push(LogCategory::Naive, "Listening on socks://127.0.0.1:10808");
        store.push(LogCategory::Naive, "第一行\n[a中文日志] 续行");
        store.push(
            LogCategory::Updater,
            "更新成功 [chinalist]：1234 条有效规则",
        );

        let all = format_logs_for_tab(&store, 0);
        assert!(all.contains("[路由]"));
        assert!(all.contains("[Naive]"));
        assert!(all.contains("[Naive] [a中文日志] 续行"));
        assert!(all.contains("[系统]"));

        let router = format_logs_for_tab(&store, 1);
        assert!(router.contains("bypass-cn"));
        assert!(router.contains("DNS FakeIP"));

        let dns = format_logs_for_tab(&store, 2);
        assert!(dns.contains("DNS FakeIP"));
        assert!(!dns.contains("bypass-cn"));

        let naive = format_logs_for_tab(&store, 3);
        assert!(naive.contains("10808"));
        assert!(naive.contains("[a中文日志] 续行"));

        let sys = format_logs_for_tab(&store, 4);
        assert!(sys.contains("chinalist"));
    }
}
