//! Optional Desktop TUN adapter (macOS utun / Linux /dev/net/tun / Windows Wintun).
//! Runs only when user opts into TUN mode; default System Proxy mode requires zero elevation.
//!
//! Privilege separation on macOS & Linux:
//! - If already running as root (`geteuid() == 0`), opens the TUN interface and configures
//!   routes/DNS directly in-process (restoring on `Drop`).
//! - If running as a normal user, spawns a tiny `--tun-helper` child process via native OS
//!   elevation (`osascript` Touch ID / admin prompt on macOS, `pkexec` on Linux). The helper
//!   configures TUN + anti-loop bypass routes + DNS, passes the open TUN FD back over a
//!   `0600` Unix domain socket via `SCM_RIGHTS`, closes its own copy, and blocks on the
//!   control socket until the parent requests clean teardown (`"Q"` -> `"OK"`) or exits/crashes
//!   (EOF), deterministically restoring original routes and DNS on exit or signal.

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(unix)]
mod scm_rights;
#[cfg(any(target_os = "windows", test))]
mod windows;

use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::mpsc;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::fd::{AsRawFd, RawFd};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::unix::net::UnixStream;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::{Duration, Instant};

const TUN_MTU_MIN: usize = 576;
const TUN_MTU_MAX: usize = 9000;

pub struct DesktopTunGuard {
    stop_flag: Arc<AtomicBool>,
    reader_join: Option<JoinHandle<()>>,
    writer_join: Option<JoinHandle<()>>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    helper_ctrl: Mutex<Option<UnixStream>>,
    #[cfg(target_os = "macos")]
    direct_cleanup: Option<Arc<Mutex<macos::MacosRouteCleanupGuard>>>,
    #[cfg(target_os = "linux")]
    direct_cleanup: Option<Arc<Mutex<linux::LinuxRouteCleanupGuard>>>,
    #[cfg(target_os = "windows")]
    direct_cleanup: Option<Arc<Mutex<windows::WindowsRouteCleanupGuard>>>,
    #[cfg(target_os = "windows")]
    stop_event: Option<Arc<windows::WinStopEvent>>,
}

impl DesktopTunGuard {
    pub fn signal_stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        #[cfg(target_os = "windows")]
        if let Some(ref ev) = self.stop_event {
            ev.signal();
        }
    }

    pub fn is_helper_disconnected(&self) -> bool {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.direct_cleanup.is_none() && self.helper_ctrl.lock().unwrap().is_none()
        }
        #[cfg(target_os = "windows")]
        {
            false
        }
    }

    /// Incrementally install bypass host routes for newly activated node IPs without
    /// tearing down the active TUN interface or re-prompting for elevation.
    pub fn add_bypass_ips(&self, ips: &[IpAddr]) -> Result<(), String> {
        let mut routable_ips: Vec<IpAddr> = Vec::new();
        for ip in ips {
            let ok = match *ip {
                IpAddr::V4(v4) => is_routable_bypass_v4(v4),
                IpAddr::V6(v6) => is_routable_bypass_v6(v6),
            };
            if ok && !routable_ips.contains(ip) {
                routable_ips.push(*ip);
            }
        }
        if routable_ips.is_empty() {
            return Ok(());
        }

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            if let Some(ref cleanup) = self.direct_cleanup {
                let mut guard = cleanup.lock().unwrap();
                return guard.add_bypass_ips(&routable_ips);
            }
            let mut ctrl_guard = self.helper_ctrl.lock().unwrap();
            let Some(ref mut stream) = *ctrl_guard else {
                return Err("TUN 提权助手控制通道已断开，无法更新绕过路由".to_string());
            };
            use std::io::Write;
            for chunk in routable_ips.chunks(256) {
                let csv = format_bypass_csv(chunk);
                let cmd = format!("B {csv}\n");
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                if let Err(e) = stream.write_all(cmd.as_bytes()).and_then(|_| stream.flush()) {
                    // Drop desynced/broken control stream so it is never reused (EOF triggers helper cleanup).
                    *ctrl_guard = None;
                    return Err(format!("向 TUN 助手发送绕过路由更新失败：{e}"));
                }
                let reply = match read_ctrl_line(stream.as_raw_fd(), Duration::from_secs(5), 1024) {
                    Ok(line) => line,
                    Err(e) => {
                        // Drop timed-out/broken control stream so any delayed reply cannot desync future commands.
                        *ctrl_guard = None;
                        return Err(format!("等待 TUN 助手确认绕过路由更新失败：{e}"));
                    }
                };
                let trimmed = reply.trim_end_matches(['\r', '\n']);
                if trimmed == "OK" {
                    continue;
                }
                if let Some(err_msg) = trimmed.strip_prefix("ERR ") {
                    return Err(format!("TUN 助手更新绕过路由失败：{err_msg}"));
                }
                *ctrl_guard = None;
                return Err(format!("TUN 助手返回异常响应：{trimmed}"));
            }
            Ok(())
        }

        #[cfg(target_os = "windows")]
        {
            if let Some(ref cleanup) = self.direct_cleanup {
                let mut guard = cleanup.lock().unwrap();
                return guard.add_bypass_ips(&routable_ips);
            }
            Ok(())
        }
    }

    pub fn stop_and_join(mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(h) = self.reader_join.take() {
            let _ = h.join();
        }
        if let Some(h) = self.writer_join.take() {
            let _ = h.join();
        }
        self.shutdown_elevation_and_cleanup();
    }

    fn shutdown_elevation_and_cleanup(&mut self) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(mut stream) = self.helper_ctrl.lock().unwrap().take() {
            use std::io::{Read, Write};
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = stream.write_all(b"Q\n");
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut ack = [0u8; 16];
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                match stream.read(&mut ack) {
                    Ok(0) => break,
                    Ok(n) if ack[..n].windows(2).any(|w| w == b"OK") => break,
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        if let Some(cleanup) = self.direct_cleanup.take() {
            cleanup.lock().unwrap().cleanup();
        }
    }
}

impl Drop for DesktopTunGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.shutdown_elevation_and_cleanup();
    }
}

pub struct DesktopTunHandle {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub guard: DesktopTunGuard,
    pub outbound_ifindex: u32,
    pub so_mark: u32,
}

pub enum DesktopTunOpen {
    Opened(DesktopTunHandle),
    #[cfg(target_os = "windows")]
    ElevatedRelaunched,
}

impl DesktopTunHandle {
    pub fn split(
        self,
    ) -> (
        mpsc::Receiver<Vec<u8>>,
        mpsc::Sender<Vec<u8>>,
        DesktopTunGuard,
        u32,
        u32,
    ) {
        (
            self.rx,
            self.tx,
            self.guard,
            self.outbound_ifindex,
            self.so_mark,
        )
    }
}

pub fn open_desktop_tun(
    mtu: usize,
    bypass_ips: &[IpAddr],
    data_dir: &Path,
) -> Result<DesktopTunOpen, String> {
    #[cfg(target_os = "macos")]
    {
        macos::open_desktop_tun(mtu, bypass_ips, data_dir)
    }
    #[cfg(target_os = "linux")]
    {
        linux::open_desktop_tun(mtu, bypass_ips, data_dir)
    }
    #[cfg(target_os = "windows")]
    {
        windows::open_desktop_tun(mtu, bypass_ips, data_dir)
    }
}

pub fn run_tun_helper_cli(args: &[String]) -> i32 {
    #[cfg(target_os = "macos")]
    {
        macos::run_tun_helper_cli(args)
    }
    #[cfg(target_os = "linux")]
    {
        linux::run_tun_helper_cli(args)
    }
    #[cfg(target_os = "windows")]
    {
        windows::run_tun_helper_cli(args)
    }
}

// =============================================================================
// Shared Helper Argument Validation & Bypass Helpers
// =============================================================================

#[cfg(any(target_os = "macos", target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct TunHelperArgs {
    sock_path: String,
    mtu: usize,
    bypass_ips: Vec<IpAddr>,
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn parse_bypass_csv(csv: &str) -> Result<Vec<IpAddr>, String> {
    let mut bypass_ips = Vec::new();
    if csv.is_empty() {
        return Ok(bypass_ips);
    }
    let parts: Vec<&str> = csv.split(',').collect();
    if parts.len() > 256 {
        return Err("invalid bypass_csv: too many entries (max 256)".to_string());
    }
    for part in parts {
        if part.is_empty() || part.trim() != part {
            return Err(format!("invalid bypass IP token '{part}'"));
        }
        let ip: IpAddr = part
            .parse()
            .map_err(|_| format!("invalid bypass IP '{part}'"))?;
        if !bypass_ips.contains(&ip) {
            bypass_ips.push(ip);
        }
    }
    Ok(bypass_ips)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn strip_single_line_ending(line: &str) -> Result<&str, String> {
    let trimmed = line
        .strip_suffix('\n')
        .unwrap_or(line)
        .strip_suffix('\r')
        .unwrap_or_else(|| line.strip_suffix('\n').unwrap_or(line));
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("control line contains disallowed control characters".to_string());
    }
    Ok(trimmed)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn parse_helper_bypass_line(line: &str) -> Result<Vec<IpAddr>, String> {
    let body = strip_single_line_ending(line)?;
    if body == "B" {
        return Ok(Vec::new());
    }
    let Some(rest) = body.strip_prefix("B ") else {
        return Err("invalid bypass command: expected 'B <csv>'".to_string());
    };
    if rest.contains(' ') {
        return Err("invalid bypass command: unexpected whitespace in CSV".to_string());
    }
    parse_bypass_csv(rest)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn validate_tun_helper_args(args: &[String]) -> Result<TunHelperArgs, String> {
    if args.len() != 4 && args.len() != 5 {
        return Err(
            "usage: naive-uot-client --tun-helper <sock_path> <mtu> [bypass_csv]".to_string(),
        );
    }
    if args[1] != "--tun-helper" {
        return Err("missing --tun-helper flag".to_string());
    }

    let sock_path = &args[2];
    if !(sock_path.starts_with("/tmp/") || sock_path.starts_with("/var/folders/")) {
        return Err("invalid sock_path: must reside under /tmp/ or /var/folders/".to_string());
    }
    if sock_path.contains("..")
        || sock_path.ends_with('/')
        || sock_path.len() > 103
        || sock_path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid sock_path: disallowed traversal, control chars, or length".to_string());
    }
    if !sock_path.ends_with(".sock") {
        return Err("invalid sock_path: must end with .sock".to_string());
    }

    let mtu: usize = args[3]
        .parse()
        .map_err(|_| format!("invalid mtu '{}': expected integer", args[3]))?;
    if !(TUN_MTU_MIN..=TUN_MTU_MAX).contains(&mtu) {
        return Err(format!(
            "invalid mtu {mtu}: must be in {TUN_MTU_MIN}..={TUN_MTU_MAX}"
        ));
    }

    let csv = args.get(4).map(String::as_str).unwrap_or("");
    let bypass_ips = parse_bypass_csv(csv)?;

    Ok(TunHelperArgs {
        sock_path: sock_path.clone(),
        mtu,
        bypass_ips,
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn format_bypass_csv(bypass_ips: &[IpAddr]) -> String {
    let mut unique = Vec::new();
    for ip in bypass_ips {
        if !unique.contains(ip) {
            unique.push(*ip);
        }
    }
    unique
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows", test))]
fn is_routable_bypass_v4(ip: std::net::Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_link_local()
        && !ip.is_broadcast()
}

/// Returns true for IANA Global Unicast IPv6 addresses (`2000::/3`), excluding loopback (`::1`),
/// unspecified (`::`), link-local (`fe80::/10`), ULA/FakeIPv6 (`fc00::/7`), and multicast (`ff00::/8`).
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows", test))]
fn is_routable_bypass_v6(ip: std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xe000) == 0x2000
}

// =============================================================================
// Unix Low-Level FD, Nonblocking, Poll, and Helper Signal Helpers
// =============================================================================

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct OwnedTunFd {
    fd: libc::c_int,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl OwnedTunFd {
    fn raw(&self) -> libc::c_int {
        self.fd
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for OwnedTunFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(unix)]
fn set_cloexec(fd: libc::c_int) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

#[cfg(unix)]
fn set_nonblocking(fd: libc::c_int) -> Result<(), String> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!(
            "fcntl(F_GETFL) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(format!(
            "fcntl(F_SETFL) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn poll_fd(fd: libc::c_int, events: libc::c_short, timeout_ms: libc::c_int) -> libc::c_int {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    unsafe { libc::poll(&mut pfd, 1, timeout_ms) }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_nonblocking(fd: libc::c_int, data: &[u8], stop: &AtomicBool) {
    let mut attempts = 0u8;
    while !stop.load(Ordering::Acquire) && attempts < 4 {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n >= 0 {
            return;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == std::io::ErrorKind::WouldBlock {
            attempts += 1;
            let _ = poll_fd(fd, libc::POLLOUT, 20);
            continue;
        }
        return;
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
static HELPER_STOP_SIGNAL: AtomicBool = AtomicBool::new(false);

#[cfg(any(target_os = "macos", target_os = "linux"))]
extern "C" fn helper_signal_handler(_sig: libc::c_int) {
    HELPER_STOP_SIGNAL.store(true, Ordering::SeqCst);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn install_helper_signal_handlers() {
    HELPER_STOP_SIGNAL.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = helper_signal_handler as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0; // Ensure poll() wakes immediately on SIGTERM/SIGINT.
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_ctrl_line(fd: RawFd, timeout: Duration, max_len: usize) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("control socket read timeout".to_string());
        }
        let rem_ms = (deadline - now).as_millis().clamp(1, 200) as libc::c_int;
        let ready = poll_fd(fd, libc::POLLIN, rem_ms);
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("control socket poll failed: {err}"));
        }
        if ready == 0 {
            continue;
        }
        let n = unsafe { libc::read(fd, byte.as_mut_ptr() as *mut libc::c_void, 1) };
        if n == 1 {
            if byte[0] == b'\n' {
                return String::from_utf8(buf)
                    .map_err(|_| "control line is not valid UTF-8".to_string());
            }
            if buf.len() >= max_len {
                return Err("control line exceeds maximum allowed length".to_string());
            }
            buf.push(byte[0]);
        } else if n == 0 {
            return Err("control socket closed (EOF)".to_string());
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted
                || err.kind() == std::io::ErrorKind::WouldBlock
            {
                continue;
            }
            return Err(format!("control socket read failed: {err}"));
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_helper_reply(stream: &mut UnixStream, reply: &[u8]) {
    use std::io::Write;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = stream.write_all(reply);
    let _ = stream.flush();
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn format_helper_err_reply(msg: &str) -> Vec<u8> {
    let clean: String = msg
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .take(256)
        .collect();
    format!("ERR {clean}\n").into_bytes()
}

/// Line-oriented helper control loop:
/// - `B <csv>\n`: parse & strictly validate IPs, invoke `on_bypass(&ips)`, reply `OK\n` or `ERR <msg>\n`.
/// - `Q\n` / EOF / `SIGTERM` / `SIGINT`: exit loop so caller runs deterministic cleanup and replies `OK\n`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_helper_control_loop<F>(stream: &mut UnixStream, mut on_bypass: F)
where
    F: FnMut(&[IpAddr]) -> Result<(), String>,
{
    const MAX_LINE_LEN: usize = 16 * 1024;
    let ctrl_fd = stream.as_raw_fd();
    let mut pending: Vec<u8> = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];

    while !HELPER_STOP_SIGNAL.load(Ordering::Acquire) {
        while let Some(nl_pos) = pending.iter().position(|&b| b == b'\n') {
            let raw_line: Vec<u8> = pending.drain(..=nl_pos).collect();
            let line = match std::str::from_utf8(&raw_line) {
                Ok(s) => s,
                Err(_) => {
                    write_helper_reply(stream, b"ERR invalid UTF-8 command\n");
                    continue;
                }
            };
            let trimmed = match strip_single_line_ending(line) {
                Ok(s) => s,
                Err(e) => {
                    write_helper_reply(stream, &format_helper_err_reply(&e));
                    continue;
                }
            };
            if trimmed == "Q" {
                return;
            }
            if trimmed == "B" || trimmed.starts_with("B ") {
                match parse_helper_bypass_line(trimmed) {
                    Ok(ips) => match on_bypass(&ips) {
                        Ok(()) => write_helper_reply(stream, b"OK\n"),
                        Err(e) => write_helper_reply(stream, &format_helper_err_reply(&e)),
                    },
                    Err(e) => write_helper_reply(stream, &format_helper_err_reply(&e)),
                }
            } else if !trimmed.is_empty() {
                write_helper_reply(stream, b"ERR unknown command\n");
            }
        }

        let ready = poll_fd(ctrl_fd, libc::POLLIN, 250);
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            continue;
        }
        let n = unsafe {
            libc::read(
                ctrl_fd,
                chunk.as_mut_ptr() as *mut libc::c_void,
                chunk.len(),
            )
        };
        if n <= 0 {
            // Parent closed socket or crashed (EOF) -> trigger deterministic cleanup.
            break;
        }
        pending.extend_from_slice(&chunk[..n as usize]);
        if pending.len() > MAX_LINE_LEN && !pending.contains(&b'\n') {
            write_helper_reply(stream, b"ERR control line too long\n");
            pending.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn validate_tun_helper_args_accepts_valid_and_rejects_malicious_inputs() {
        let ok = validate_tun_helper_args(&[
            "naive-uot-client".into(),
            "--tun-helper".into(),
            "/tmp/naive-tun-123-0.sock".into(),
            "1500".into(),
            "1.2.3.4,223.5.5.5,2400:3200::1".into(),
        ])
        .expect("valid args");
        assert_eq!(ok.sock_path, "/tmp/naive-tun-123-0.sock");
        assert_eq!(ok.mtu, 1500);
        assert_eq!(
            ok.bypass_ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                IpAddr::V6("2400:3200::1".parse::<Ipv6Addr>().unwrap()),
            ]
        );

        // Empty bypass CSV is valid.
        let ok_empty = validate_tun_helper_args(&[
            "naive-uot-client".into(),
            "--tun-helper".into(),
            "/var/folders/ab/naive-tun-1.sock".into(),
            "1400".into(),
            "".into(),
        ])
        .expect("empty bypass_csv should be accepted");
        assert!(ok_empty.bypass_ips.is_empty());

        // Reject path traversal.
        assert!(validate_tun_helper_args(&[
            "naive-uot-client".into(),
            "--tun-helper".into(),
            "/tmp/../etc/evil.sock".into(),
            "1500".into(),
            "".into(),
        ])
        .is_err());

        // Reject disallowed prefix.
        assert!(validate_tun_helper_args(&[
            "naive-uot-client".into(),
            "--tun-helper".into(),
            "/etc/naive-tun.sock".into(),
            "1500".into(),
            "".into(),
        ])
        .is_err());

        // Reject out-of-range MTU.
        assert!(validate_tun_helper_args(&[
            "naive-uot-client".into(),
            "--tun-helper".into(),
            "/tmp/naive-tun-1.sock".into(),
            "100".into(),
            "".into(),
        ])
        .is_err());
        assert!(validate_tun_helper_args(&[
            "naive-uot-client".into(),
            "--tun-helper".into(),
            "/tmp/naive-tun-1.sock".into(),
            "9001".into(),
            "".into(),
        ])
        .is_err());

        // Reject non-IP / shell-injection bypass token.
        assert!(validate_tun_helper_args(&[
            "naive-uot-client".into(),
            "--tun-helper".into(),
            "/tmp/naive-tun-1.sock".into(),
            "1500".into(),
            "1.2.3.4;rm -rf /".into(),
        ])
        .is_err());
        assert!(validate_tun_helper_args(&[
            "naive-uot-client".into(),
            "--tun-helper".into(),
            "/tmp/naive-tun-1.sock".into(),
            "1500".into(),
            "not-an-ip".into(),
        ])
        .is_err());
    }

    #[test]
    fn parse_helper_bypass_line_validates_csv() {
        let ips = parse_helper_bypass_line("B 1.2.3.4,8.8.8.8,1.2.3.4,2400:3200::1\r\n")
            .expect("valid B line");
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V6("2400:3200::1".parse::<Ipv6Addr>().unwrap()),
            ]
        );
        assert!(parse_helper_bypass_line("B\n").unwrap().is_empty());
        assert!(parse_helper_bypass_line("B \n").unwrap().is_empty());

        assert!(parse_helper_bypass_line("X 1.2.3.4\n").is_err());
        assert!(parse_helper_bypass_line("B 1.2.3.4 extra\n").is_err());
        assert!(parse_helper_bypass_line("B 1.2.3.4;id\n").is_err());
        assert!(parse_helper_bypass_line("B not-an-ip\n").is_err());
        assert!(parse_helper_bypass_line("B 1.2.3.4\0\n").is_err());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn helper_control_loop_handles_bypass_and_quit_roundtrip() {
        let (client_sock, mut server_sock) = UnixStream::pair().expect("UnixStream::pair");
        let received = Arc::new(Mutex::new(Vec::<Vec<IpAddr>>::new()));
        let rec_clone = received.clone();

        HELPER_STOP_SIGNAL.store(false, Ordering::SeqCst);
        let server_thread = std::thread::spawn(move || {
            run_helper_control_loop(&mut server_sock, |ips| {
                rec_clone.lock().unwrap().push(ips.to_vec());
                Ok(())
            });
            write_helper_reply(&mut server_sock, b"OK\n");
        });

        let guard = DesktopTunGuard {
            stop_flag: Arc::new(AtomicBool::new(false)),
            reader_join: None,
            writer_join: None,
            helper_ctrl: Mutex::new(Some(client_sock)),
            direct_cleanup: None,
        };

        // Non-routable loopback / link-local / ULA should be a clean no-op without contacting helper.
        guard
            .add_bypass_ips(&[
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
                IpAddr::V6("fc00::1234".parse::<Ipv6Addr>().unwrap()),
            ])
            .expect("non-routable bypass is no-op");

        // Routable IPv4 and Global Unicast IPv6 (`2000::/3`) should be sent over the control socket.
        guard
            .add_bypass_ips(&[
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
                IpAddr::V6("2400:3200::1".parse::<Ipv6Addr>().unwrap()),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            ])
            .expect("add_bypass_ips over helper socket");

        // Clean shutdown sends Q\n and waits for OK\n.
        guard.stop_and_join();
        server_thread.join().expect("helper loop exited cleanly");

        let batches = received.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(
            batches[0],
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
                IpAddr::V6("2400:3200::1".parse::<Ipv6Addr>().unwrap()),
            ]
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn add_bypass_ips_drops_desynced_stream_and_keeps_stream_on_clean_err() {
        // 1. Clean ERR reply keeps control stream synchronized and alive.
        let (client_sock, mut server_sock) = UnixStream::pair().expect("UnixStream::pair");
        HELPER_STOP_SIGNAL.store(false, Ordering::SeqCst);
        let server_thread = std::thread::spawn(move || {
            run_helper_control_loop(&mut server_sock, |_ips| {
                Err("route add failed".to_string())
            });
            write_helper_reply(&mut server_sock, b"OK\n");
        });
        let guard = DesktopTunGuard {
            stop_flag: Arc::new(AtomicBool::new(false)),
            reader_join: None,
            writer_join: None,
            helper_ctrl: Mutex::new(Some(client_sock)),
            direct_cleanup: None,
        };
        let err = guard
            .add_bypass_ips(&[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))])
            .unwrap_err();
        assert!(err.contains("route add failed"));
        assert!(!guard.is_helper_disconnected());
        guard.stop_and_join();
        server_thread.join().expect("helper exited cleanly");

        // 2. Closed/broken stream drops helper_ctrl so it is never reused.
        let (client_sock2, server_sock2) = UnixStream::pair().expect("UnixStream::pair");
        drop(server_sock2);
        let guard2 = DesktopTunGuard {
            stop_flag: Arc::new(AtomicBool::new(false)),
            reader_join: None,
            writer_join: None,
            helper_ctrl: Mutex::new(Some(client_sock2)),
            direct_cleanup: None,
        };
        assert!(guard2
            .add_bypass_ips(&[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))])
            .is_err());
        assert!(guard2.is_helper_disconnected());
        let err2 = guard2
            .add_bypass_ips(&[IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))])
            .unwrap_err();
        assert!(err2.contains("已断开"));
    }
}
