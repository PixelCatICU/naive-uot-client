//! Supervisor for official `klzgrad/naiveproxy` binary (`naive` / `naive.exe` / `libnaive.so`).
//! Supports single-process multi-listen mapping for primary + backup node failover.

use crate::config::{AppConfig, NodeConfig};
use crate::log_buf::{LogCategory, LogStore};
use crate::uri::format_core_proxy_url;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

pub struct NaiveProcess {
    child: Child,
    config_path: PathBuf,
    log_tasks: Vec<JoinHandle<()>>,
}

impl Drop for NaiveProcess {
    fn drop(&mut self) {
        for t in self.log_tasks.drain(..) {
            t.abort();
        }
        let _ = self.child.start_kill();
        let _ = self.child.try_wait();
        let _ = fs::remove_file(&self.config_path);
    }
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(run_dir, fs::Permissions::from_mode(0o700));
        }

        let config_path = run_dir.join("naive.json");
        let json_val = build_naive_json(cfg, primary, backup);
        let text = serde_json::to_string_pretty(&json_val).map_err(|e| e.to_string())?;
        write_secret_config(&config_path, text.as_bytes())?;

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

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = fs::remove_file(&config_path);
                return Err(format!(
                    "failed to spawn naive binary ({}): {e}",
                    bin_path.display()
                ));
            }
        };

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

        let mut log_tasks = Vec::new();
        if let Some(stderr) = child.stderr.take() {
            let l = logs.clone();
            log_tasks.push(tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    l.push(LogCategory::Naive, line);
                }
            }));
        }
        if let Some(stdout) = child.stdout.take() {
            let l = logs.clone();
            log_tasks.push(tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    l.push(LogCategory::Naive, line);
                }
            }));
        }

        Ok(Self {
            child,
            config_path,
            log_tasks,
        })
    }

    pub async fn stop(mut self) {
        let _ = self.child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await;
        for t in self.log_tasks.drain(..) {
            t.abort();
        }
        let _ = fs::remove_file(&self.config_path);
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

fn write_secret_config(path: &Path, data: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("write naive.json: {e}"))?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        f.write_all(data)
            .map_err(|e| format!("write naive.json: {e}"))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data).map_err(|e| format!("write naive.json: {e}"))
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
        host_rules.push(format!(
            "MAP {} {}",
            primary.server.trim(),
            primary.host_resolver_ip.trim()
        ));
    }
    if let Some(bak) = backup {
        if !bak.host_resolver_ip.trim().is_empty() {
            host_rules.push(format!(
                "MAP {} {}",
                bak.server.trim(),
                bak.host_resolver_ip.trim()
            ));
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

/// Locate the `naive` binary across custom config path, `data_dir/bin` (auto-updated),
/// bundled exe directory, or system PATH.
pub fn locate_naive_binary(configured: &str, data_dir: &Path) -> Option<PathBuf> {
    if !configured.trim().is_empty() {
        let p = PathBuf::from(configured.trim());
        if is_executable_file(&p) {
            return Some(p);
        }
    }

    #[cfg(target_os = "windows")]
    let bin_names = ["naive.exe"];
    #[cfg(target_os = "android")]
    let bin_names = ["libnaive.so", "naive"];
    #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
    let bin_names = ["naive"];

    // 1. Inside data_dir/bin/ (auto-updated binary takes precedence over read-only bundled binary)
    for name in &bin_names {
        let c = data_dir.join("bin").join(name);
        if is_executable_file(&c) {
            return Some(c);
        }
    }

    // 2. Next to our executable (bundled inside macOS .app, Windows zip, Linux AppImage)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in &bin_names {
                let c = dir.join(name);
                if is_executable_file(&c) {
                    return Some(c);
                }
            }
        }
    }

    // 3. System PATH
    if let Ok(path_var) = std::env::var("PATH") {
        let sep = if cfg!(windows) { ';' } else { ':' };
        for dir in path_var.split(sep) {
            if dir.is_empty() {
                continue;
            }
            for name in &bin_names {
                let c = Path::new(dir).join(name);
                if is_executable_file(&c) {
                    return Some(c);
                }
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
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
        Ok(out) if out.status.success() => {
            let s = String::from_utf8_lossy(&out.stdout);
            let line = s.lines().next().unwrap_or("").trim();
            if !line.is_empty() {
                line.to_string()
            } else {
                let err_s = String::from_utf8_lossy(&out.stderr);
                let err_line = err_s.lines().next().unwrap_or("").trim();
                if !err_line.is_empty() {
                    err_line.to_string()
                } else {
                    "not installed".to_string()
                }
            }
        }
        _ => "not installed".to_string(),
    }
}
