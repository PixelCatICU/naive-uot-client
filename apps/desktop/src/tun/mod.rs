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
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio::sync::mpsc;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::fd::RawFd;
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
    helper_ctrl: Option<UnixStream>,
    #[cfg(target_os = "macos")]
    direct_cleanup: Option<macos::MacosRouteCleanupGuard>,
    #[cfg(target_os = "linux")]
    direct_cleanup: Option<linux::LinuxRouteCleanupGuard>,
    #[cfg(target_os = "windows")]
    direct_cleanup: Option<windows::WindowsRouteCleanupGuard>,
}

impl DesktopTunGuard {
    pub fn signal_stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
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
        if let Some(mut stream) = self.helper_ctrl.take() {
            use std::io::{Read, Write};
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = stream.write_all(b"Q");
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
        if let Some(mut cleanup) = self.direct_cleanup.take() {
            cleanup.cleanup();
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

    let mut bypass_ips = Vec::new();
    let csv = args.get(4).map(String::as_str).unwrap_or("");
    if !csv.is_empty() {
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
    }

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

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn is_routable_bypass_v4(ip: std::net::Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_link_local()
        && !ip.is_broadcast()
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
fn wait_for_helper_shutdown(ctrl_fd: RawFd) {
    let mut buf = [0u8; 32];
    while !HELPER_STOP_SIGNAL.load(Ordering::Acquire) {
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
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n <= 0 {
            // Parent closed socket or crashed (EOF) -> trigger deterministic cleanup.
            break;
        }
        if buf[..n as usize].contains(&b'Q') {
            break;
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
}
