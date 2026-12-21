//! Supervisor for official `klzgrad/naiveproxy` binary (`naive` / `naive.exe` / `libnaive.so`).
//! Supports single-process multi-listen mapping for primary + backup node failover.

use crate::config::{AppConfig, NodeConfig};
use crate::log_buf::{LogCategory, LogStore};
use crate::uri::format_core_proxy_url;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

pub struct NaiveProcess {
    child: Child,
    config_path: PathBuf,
}

impl NaiveProcess {
    pub async fn start(
        bin_path: &Path,
        cfg: &AppConfig,
        primary: &NodeConfig,
        backup: Option<&NodeConfig>,
        run_dir: &Path,
        logs: LogStore,
    ) -> Result<Self, String> {
        fs::create_dir_all(run_dir).map_err(|e| format!("create run dir: {e}"))?;
        let config_path = run_dir.join("naive.json");
        let json_val = build_naive_json(cfg, primary, backup);
        let text = serde_json::to_string_pretty(&json_val).map_err(|e| e.to_string())?;
        fs::write(&config_path, text).map_err(|e| format!("write naive.json: {e}"))?;

        let mut cmd = Command::new(bin_path);
        cmd.arg(&config_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn naive binary ({}): {e}", bin_path.display()))?;

        logs.push(
            LogCategory::Naive,
            format!(
                "Spawned {} (primary={} -> :{}{})",
                bin_path.display(),
                primary.display_label(),
                cfg.primary_socks_port,
                backup
                    .map(|b| format!(", backup={} -> :{}", b.display_label(), cfg.backup_socks_port))
                    .unwrap_or_default()
            ),
        );

        if let Some(stderr) = child.stderr.take() {
            let l = logs.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    l.push(LogCategory::Naive, line);
                }
            });
        }
        if let Some(stdout) = child.stdout.take() {
            let l = logs.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    l.push(LogCategory::Naive, line);
                }
            });
        }

        Ok(Self { child, config_path })
    }

    pub async fn stop(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        let _ = fs::remove_file(&self.config_path);
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

pub fn build_naive_json(cfg: &AppConfig, primary: &NodeConfig, backup: Option<&NodeConfig>) -> Value {
    let primary_uri = format_core_proxy_url(primary);
    let mut map = serde_json::Map::new();

    if let Some(bak) = backup {
        let backup_uri = format_core_proxy_url(bak);
        map.insert(
            "listen".to_string(),
            json!([
                format!("socks://127.0.0.1:{}", cfg.primary_socks_port),
                format!("socks://127.0.0.1:{}", cfg.backup_socks_port)
            ]),
        );
        map.insert("proxy".to_string(), json!([primary_uri, backup_uri]));
    } else {
        map.insert(
            "listen".to_string(),
            json!(format!("socks://127.0.0.1:{}", cfg.primary_socks_port)),
        );
        map.insert("proxy".to_string(), json!(primary_uri));
    }

    if primary.insecure_concurrency > 1 {
        map.insert(
            "insecure-concurrency".to_string(),
            json!(primary.insecure_concurrency),
        );
    }
    if !primary.extra_headers.trim().is_empty() {
        map.insert("extra-headers".to_string(), json!(primary.extra_headers));
    }

    let mut host_rules = Vec::new();
    if !primary.host_resolver_ip.trim().is_empty() {
        host_rules.push(format!("MAP {} {}", primary.server, primary.host_resolver_ip));
    }
    if let Some(bak) = backup {
        if !bak.host_resolver_ip.trim().is_empty() {
            host_rules.push(format!("MAP {} {}", bak.server, bak.host_resolver_ip));
        }
    }
    if !host_rules.is_empty() {
        map.insert("host-resolver-rules".to_string(), json!(host_rules.join(", ")));
    }
    if primary.no_post_quantum {
        map.insert("no-post-quantum".to_string(), json!(true));
    }
    map.insert("log".to_string(), json!(""));
    Value::Object(map)
}

/// Locate the `naive` binary across custom config path, bundled exe directory, data_dir/bin, or PATH.
pub fn locate_naive_binary(configured: &str, data_dir: &Path) -> Option<PathBuf> {
    if !configured.trim().is_empty() {
        let p = PathBuf::from(configured.trim());
        if p.is_file() {
            return Some(p);
        }
    }

    #[cfg(target_os = "windows")]
    let bin_names = ["naive.exe"];
    #[cfg(target_os = "android")]
    let bin_names = ["libnaive.so", "naive"];
    #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
    let bin_names = ["naive"];

    // 1. Next to our executable (bundled inside macOS .app, Windows zip, Linux AppImage)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in &bin_names {
                let c = dir.join(name);
                if c.is_file() {
                    return Some(c);
                }
            }
        }
    }

    // 2. Inside data_dir/bin/ (auto-updated binary on desktop)
    for name in &bin_names {
        let c = data_dir.join("bin").join(name);
        if c.is_file() {
            return Some(c);
        }
    }

    // 3. System PATH
    if let Ok(path_var) = std::env::var("PATH") {
        let sep = if cfg!(windows) { ';' } else { ':' };
        for dir in path_var.split(sep) {
            for name in &bin_names {
                let c = Path::new(dir).join(name);
                if c.is_file() {
                    return Some(c);
                }
            }
        }
    }
    None
}

pub fn query_naive_version(bin_path: &Path) -> String {
    let mut cmd = std::process::Command::new(bin_path);
    cmd.arg("--version");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    match cmd.output() {
        Ok(out) => {
            let s = String::from_utf8_lossy(&out.stdout);
            let line = s.lines().next().unwrap_or("").trim();
            if !line.is_empty() {
                line.to_string()
            } else {
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .next()
                    .unwrap_or("unknown")
                    .trim()
                    .to_string()
            }
        }
        Err(_) => "not installed".to_string(),
    }
}
