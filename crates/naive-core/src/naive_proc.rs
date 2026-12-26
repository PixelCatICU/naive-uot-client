//! Supervisor for official `klzgrad/naiveproxy` binary (`naive` / `naive.exe` / `libnaive.so`).
//! Supports single-process multi-listen mapping for primary + backup node failover.

use crate::config::{AppConfig, NodeConfig};
use crate::log_buf::{LogCategory, LogStore};
use crate::uri::format_core_proxy_url;
use serde_json::{json, Value};
use std::fs;
use std::net::IpAddr;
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
    #[cfg(target_os = "windows")]
    _job: Option<win_job::ChildJobHandle>,
}

#[cfg(target_os = "windows")]
mod win_job {
    use std::ffi::c_void;

    #[allow(dead_code)]
    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    pub(super) struct ChildJobHandle(*mut c_void);

    unsafe impl Send for ChildJobHandle {}
    unsafe impl Sync for ChildJobHandle {}

    impl Drop for ChildJobHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    pub(super) fn attach_kill_on_close_job(child: &tokio::process::Child) -> Option<ChildJobHandle> {
        let raw_handle = child.raw_handle()?;
        unsafe {
            let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JobObjectExtendedLimitInformation = std::mem::zeroed();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &info as *const JobObjectExtendedLimitInformation as *const c_void,
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok == 0 || AssignProcessToJobObject(job, raw_handle as *mut c_void) == 0 {
                let _ = CloseHandle(job);
                return None;
            }
            Some(ChildJobHandle(job))
        }
    }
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
        Self::start_with_ips(bin_path, cfg, primary, backup, None, None, run_dir, logs).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_ips(
        bin_path: &Path,
        cfg: &AppConfig,
        primary: &NodeConfig,
        backup: Option<&NodeConfig>,
        primary_resolved_ip: Option<IpAddr>,
        backup_resolved_ip: Option<IpAddr>,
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
        let json_val =
            build_naive_json_with_ips(cfg, primary, backup, primary_resolved_ip, backup_resolved_ip);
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

        #[cfg(target_os = "windows")]
        let _job = win_job::attach_kill_on_close_job(&child);

        Ok(Self {
            child,
            config_path,
            log_tasks,
            #[cfg(target_os = "windows")]
            _job,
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
    build_naive_json_with_ips(cfg, primary, backup, None, None)
}

pub fn build_naive_json_with_ips(
    cfg: &AppConfig,
    primary: &NodeConfig,
    backup: Option<&NodeConfig>,
    primary_resolved_ip: Option<IpAddr>,
    backup_resolved_ip: Option<IpAddr>,
) -> Value {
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
    let mut mapped_hosts: Vec<String> = Vec::new();
    let mut push_host_rule = |node: &NodeConfig, resolved_ip: Option<IpAddr>| {
        let host = node.server.trim();
        if host.is_empty() {
            return;
        }
        let key = host.to_ascii_lowercase();
        if mapped_hosts.contains(&key) {
            return;
        }
        if !node.host_resolver_ip.trim().is_empty() {
            host_rules.push(format!("MAP {} {}", host, node.host_resolver_ip.trim()));
            mapped_hosts.push(key);
        } else if host.parse::<IpAddr>().is_err() {
            if let Some(ip) = resolved_ip {
                host_rules.push(format!("MAP {} {}", host, ip));
                mapped_hosts.push(key);
            }
        }
    };

    push_host_rule(primary, primary_resolved_ip);
    if let Some(bak) = backup {
        push_host_rule(bak, backup_resolved_ip);
    }
    if !host_rules.is_empty() {
        map.insert("host-resolver-rules".to_string(), json!(host_rules.join(", ")));
    }
    if primary.no_post_quantum {
        map.insert("no-post-quantum".to_string(), json!(true));
    }
    // Omit `"log": ""` by default so Chromium `naive` does not synchronously format & pipe
    // every tunnel stream to stderr/LogStore; fatal startup errors still arrive via stderr pipe.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_node(server: &str, host_resolver_ip: &str) -> NodeConfig {
        NodeConfig {
            id: "n1".into(),
            remark: "Node".into(),
            protocol: "https".into(),
            server: server.into(),
            port: 443,
            username: "u".into(),
            password: "p".into(),
            padding: true,
            uot_version: 2,
            insecure_concurrency: 1,
            extra_headers: String::new(),
            host_resolver_ip: host_resolver_ip.into(),
            no_post_quantum: false,
        }
    }

    #[test]
    fn build_naive_json_omits_log_and_auto_injects_resolved_domain_ips() {
        let cfg = AppConfig::default();
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

        // 1. Domain node without explicit host_resolver_ip gets auto MAP rule, and no "log" key
        let primary = sample_node("edge.example.com", "");
        let v = build_naive_json_with_ips(&cfg, &primary, None, Some(ip1), None);
        assert!(v.get("log").is_none());
        assert_eq!(v["host-resolver-rules"], "MAP edge.example.com 198.51.100.10");

        // 2. Explicit host_resolver_ip takes precedence over auto-resolved IP
        let explicit = sample_node("edge.example.com", "203.0.113.5");
        let v2 = build_naive_json_with_ips(&cfg, &explicit, None, Some(ip1), None);
        assert_eq!(v2["host-resolver-rules"], "MAP edge.example.com 203.0.113.5");

        // 3. IP-literal server does NOT inject redundant MAP rule
        let ip_node = sample_node("198.51.100.10", "");
        let v3 = build_naive_json_with_ips(&cfg, &ip_node, None, Some(ip1), None);
        assert!(v3.get("host-resolver-rules").is_none());

        // 4. Primary + backup both inject resolved domain IPs
        let backup = sample_node("bak.example.com", "");
        let v4 = build_naive_json_with_ips(&cfg, &primary, Some(&backup), Some(ip1), Some(ip2));
        assert_eq!(
            v4["host-resolver-rules"],
            "MAP edge.example.com 198.51.100.10, MAP bak.example.com 198.51.100.20"
        );
    }
}
