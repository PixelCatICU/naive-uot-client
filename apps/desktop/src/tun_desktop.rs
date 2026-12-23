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

use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio::sync::mpsc;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::fd::{AsRawFd, RawFd};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::path::PathBuf;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", test))]
#[allow(dead_code)]
const LINUX_TUN_SO_MARK: u32 = 0x100;

#[cfg(target_os = "linux")]
const LINUX_TUN_TABLE: &str = "100";

const TUN_MTU_MIN: usize = 576;
const TUN_MTU_MAX: usize = 9000;

pub struct DesktopTunGuard {
    stop_flag: Arc<AtomicBool>,
    reader_join: Option<JoinHandle<()>>,
    writer_join: Option<JoinHandle<()>>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    helper_ctrl: Option<UnixStream>,
    #[cfg(target_os = "macos")]
    direct_cleanup: Option<MacosRouteCleanupGuard>,
    #[cfg(target_os = "linux")]
    direct_cleanup: Option<LinuxRouteCleanupGuard>,
    #[cfg(target_os = "windows")]
    direct_cleanup: Option<WindowsRouteCleanupGuard>,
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

// =============================================================================
// Shared Helper Argument Validation & Parsers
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

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct MacosDefaultRoute {
    gateway: Option<String>,
    interface: String,
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_default_route(output: &str) -> Option<MacosDefaultRoute> {
    let mut gateway: Option<String> = None;
    let mut interface: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let val = rest.trim();
            if !val.is_empty() {
                gateway = Some(val.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            let val = rest.trim();
            if !val.is_empty() {
                interface = Some(val.to_string());
            }
        }
    }
    interface.map(|iface| MacosDefaultRoute {
        gateway,
        interface: iface,
    })
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum MacosSavedDns {
    Empty,
    Servers(Vec<String>),
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_dns_servers(output: &str) -> MacosSavedDns {
    let trimmed = output.trim();
    if trimmed.is_empty() || trimmed.contains("There aren't any DNS Servers") {
        return MacosSavedDns::Empty;
    }
    let servers: Vec<String> = trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && line.parse::<IpAddr>().is_ok())
        .map(ToString::to_string)
        .collect();
    // Guard against restoring our own stale TUN DNS IP after a sudden crash/power loss.
    if servers.is_empty() || servers.iter().all(|s| s == "172.19.0.2") {
        MacosSavedDns::Empty
    } else {
        MacosSavedDns::Servers(servers)
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_service_for_device(output: &str, device: &str) -> Option<String> {
    let mut current_service: Option<String> = None;
    let needle = format!("Device: {device})");
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('(') && !trimmed.starts_with("(Hardware") {
            if let Some((_, rest)) = trimmed.split_once(')') {
                let name = rest.trim();
                if !name.is_empty() && !trimmed.starts_with("(*)") {
                    current_service = Some(name.to_string());
                } else {
                    current_service = None;
                }
            }
        } else if trimmed.contains(&needle) {
            if let Some(ref svc) = current_service {
                return Some(svc.clone());
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct LinuxDefaultRoute {
    gateway: Option<String>,
    interface: String,
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_default_route(output: &str) -> Option<LinuxDefaultRoute> {
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first().copied() != Some("default") {
            continue;
        }
        let mut gateway = None;
        let mut interface = None;
        let mut i = 1;
        while i + 1 < tokens.len() {
            match tokens[i] {
                "via" => {
                    gateway = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "dev" => {
                    interface = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if let Some(iface) = interface {
            return Some(LinuxDefaultRoute {
                gateway,
                interface: iface,
            });
        }
    }
    None
}

// =============================================================================
// Unix Low-Level FD, Poll, SCM_RIGHTS, Peer Cred, and Signal Helpers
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

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn set_cloexec(fd: libc::c_int) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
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

#[cfg(any(target_os = "macos", target_os = "linux"))]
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

/// Control message buffer guaranteed to be aligned to `libc::cmsghdr` on all Unix ABIs
/// (macOS arm64/x86_64 and Linux x86_64/aarch64) with zero uninitialized padding.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[repr(C)]
struct AlignedCmsgBuf {
    _align: [libc::cmsghdr; 0],
    buf: [u8; 64],
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn send_fd_with_payload(
    sock_fd: RawFd,
    fd_to_send: Option<RawFd>,
    payload: &[u8],
) -> Result<(), String> {
    if payload.is_empty() {
        return Err("SCM_RIGHTS payload must be non-empty".to_string());
    }

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf {
        _align: [],
        buf: [0u8; 64],
    };

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;

    if let Some(fd) = fd_to_send {
        let fd_size = std::mem::size_of::<libc::c_int>() as libc::c_uint;
        let cmsg_space = unsafe { libc::CMSG_SPACE(fd_size) } as usize;
        if cmsg_space > cmsg_buf.buf.len() {
            return Err("CMSG_SPACE exceeds aligned buffer".to_string());
        }
        msg.msg_control = cmsg_buf.buf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cmsg_space as _;

        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if cmsg.is_null() {
            return Err("CMSG_FIRSTHDR returned null".to_string());
        }
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fd_size) as _;
            std::ptr::copy_nonoverlapping(
                &fd as *const libc::c_int as *const u8,
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<libc::c_int>(),
            );
        }
    }

    loop {
        let sent = unsafe { libc::sendmsg(sock_fd, &msg, 0) };
        if sent < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("sendmsg failed: {err}"));
        }
        if sent as usize != payload.len() {
            return Err(format!(
                "sendmsg short write: sent {sent} of {} bytes",
                payload.len()
            ));
        }
        return Ok(());
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn recv_fd_with_payload(sock_fd: RawFd) -> Result<(Option<RawFd>, Vec<u8>), String> {
    let mut data = [0u8; 512];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf {
        _align: [],
        buf: [0u8; 64],
    };
    let fd_size = std::mem::size_of::<libc::c_int>() as libc::c_uint;
    let cmsg_space = unsafe { libc::CMSG_SPACE(fd_size) } as usize;
    if cmsg_space > cmsg_buf.buf.len() {
        return Err("CMSG_SPACE exceeds aligned buffer".to_string());
    }

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = cmsg_buf.buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;

    #[cfg(target_os = "linux")]
    let recv_flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(target_os = "macos")]
    let recv_flags = 0;

    let n = loop {
        let r = unsafe { libc::recvmsg(sock_fd, &mut msg, recv_flags) };
        if r < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("recvmsg failed: {err}"));
        }
        break r;
    };

    if n == 0 {
        return Err("提权助手意外关闭了控制通道".to_string());
    }

    let mut received_fd: Option<libc::c_int> = None;
    let min_len = unsafe { libc::CMSG_LEN(fd_size) as usize };
    let hdr_len = unsafe { libc::CMSG_LEN(0) as usize };
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        unsafe {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                && ((*cmsg).cmsg_len as usize) >= min_len
            {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let fd_bytes = (*cmsg).cmsg_len as usize - hdr_len;
                let fd_count = fd_bytes / std::mem::size_of::<libc::c_int>();
                for i in 0..fd_count {
                    let mut fd: libc::c_int = -1;
                    std::ptr::copy_nonoverlapping(
                        data_ptr.add(i * std::mem::size_of::<libc::c_int>()),
                        &mut fd as *mut libc::c_int as *mut u8,
                        std::mem::size_of::<libc::c_int>(),
                    );
                    if fd >= 0 {
                        set_cloexec(fd);
                        if received_fd.is_none() {
                            received_fd = Some(fd);
                        } else {
                            // Close any unexpected extra FDs to prevent leaks.
                            libc::close(fd);
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 && received_fd.is_none() {
        return Err("SCM_RIGHTS ancillary control message truncated".to_string());
    }

    Ok((received_fd, data[..n as usize].to_vec()))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn send_helper_error(sock_fd: RawFd, err_msg: &str) {
    let mut payload = Vec::with_capacity(1 + err_msg.len().min(480));
    payload.push(1u8);
    let mut end = err_msg.len().min(480);
    while end > 0 && !err_msg.is_char_boundary(end) {
        end -= 1;
    }
    payload.extend_from_slice(&err_msg.as_bytes()[..end]);
    let _ = send_fd_with_payload(sock_fd, None, &payload);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn send_helper_success(sock_fd: RawFd, tun_fd: RawFd, orig_iface: &str) -> Result<(), String> {
    let iface_bytes = orig_iface.as_bytes();
    let iface_len = iface_bytes.len().min(255);
    let mut payload = Vec::with_capacity(2 + iface_len);
    payload.push(0u8);
    payload.push(iface_len as u8);
    payload.extend_from_slice(&iface_bytes[..iface_len]);
    send_fd_with_payload(sock_fd, Some(tun_fd), &payload)
}

#[cfg(target_os = "macos")]
fn verify_peer_is_root(stream: &UnixStream) -> Result<(), String> {
    let mut euid: libc::uid_t = u32::MAX;
    let mut egid: libc::gid_t = u32::MAX;
    let ret = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if ret != 0 {
        return Err(format!(
            "校验提权助手身份失败 (getpeereid): {}",
            std::io::Error::last_os_error()
        ));
    }
    if euid != 0 {
        return Err(format!(
            "拒绝非 root 进程连接 TUN 控制通道 (euid={euid})"
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_peer_is_root(stream: &UnixStream) -> Result<(), String> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if ret != 0 {
        return Err(format!(
            "校验提权助手身份失败 (SO_PEERCRED): {}",
            std::io::Error::last_os_error()
        ));
    }
    if cred.uid != 0 {
        return Err(format!(
            "拒绝非 root 进程连接 TUN 控制通道 (uid={})",
            cred.uid
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct TempSocketCleanupGuard {
    path: PathBuf,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for TempSocketCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
static SOCK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn bind_private_helper_listener() -> Result<(UnixListener, TempSocketCleanupGuard), String> {
    use std::os::unix::fs::PermissionsExt;

    let pid = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);

    for attempt in 0..8u64 {
        let seq = SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/naive-tun-{pid}-{ts:09x}-{seq}-{attempt}.sock"));
        match UnixListener::bind(&path) {
            Ok(listener) => {
                let guard = TempSocketCleanupGuard { path: path.clone() };
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("设置控制 socket 权限 0600 失败：{e}"))?;
                return Ok((listener, guard));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(format!("创建 TUN 控制 socket 失败：{e}")),
        }
    }
    Err("创建唯一 TUN 控制 socket 失败".to_string())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn accept_helper_and_recv_tun(
    listener: &UnixListener,
    timeout: Duration,
) -> Result<(RawFd, String, UnixStream), String> {
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking on listener failed: {e}"))?;

    let deadline = Instant::now() + timeout;
    let stream = loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("等待提权助手连接超时（10s），TUN 启动失败".to_string());
        }
        let rem_ms = (deadline - now).as_millis().clamp(1, 200) as libc::c_int;
        let ready = poll_fd(listener.as_raw_fd(), libc::POLLIN, rem_ms);
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("等待提权助手 poll 失败：{err}"));
        }
        if ready == 0 {
            continue;
        }
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => return Err(format!("接受提权助手连接失败：{e}")),
        }
    };

    stream
        .set_nonblocking(false)
        .map_err(|e| format!("set_nonblocking(false) on helper stream failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));

    verify_peer_is_root(&stream)?;

    let (received_fd, payload) = recv_fd_with_payload(stream.as_raw_fd())?;
    if payload.is_empty() {
        if let Some(fd) = received_fd {
            unsafe { libc::close(fd) };
        }
        return Err("提权助手返回了空响应".to_string());
    }

    match payload[0] {
        0 => {
            let Some(tun_fd) = received_fd else {
                return Err("提权助手未返回 TUN 文件描述符".to_string());
            };
            if payload.len() < 2 {
                unsafe { libc::close(tun_fd) };
                return Err("提权助手成功响应格式无效".to_string());
            }
            let iface_len = payload[1] as usize;
            if payload.len() < 2 + iface_len {
                unsafe { libc::close(tun_fd) };
                return Err("提权助手接口名字段截断".to_string());
            }
            let orig_iface = String::from_utf8_lossy(&payload[2..2 + iface_len]).to_string();
            if let Err(e) = set_nonblocking(tun_fd) {
                unsafe { libc::close(tun_fd) };
                return Err(e);
            }
            Ok((tun_fd, orig_iface, stream))
        }
        1 => {
            if let Some(fd) = received_fd {
                unsafe { libc::close(fd) };
            }
            let msg = String::from_utf8_lossy(&payload[1..]).trim().to_string();
            if msg.is_empty() {
                Err("提权助手配置 TUN 失败".to_string())
            } else {
                Err(msg)
            }
        }
        other => {
            if let Some(fd) = received_fd {
                unsafe { libc::close(fd) };
            }
            Err(format!("提权助手返回未知状态码：{other}"))
        }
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
// macOS TUN Setup, Route/DNS Cleanup Guard, Native osascript Elevation & Helper
// =============================================================================

#[cfg(target_os = "macos")]
enum MacosAddedRoute {
    HostV4(String),
    NetV4(String),
    NetV6(String),
}

#[cfg(target_os = "macos")]
struct MacosRouteCleanupGuard {
    utun_ifname: String,
    added_routes: Vec<MacosAddedRoute>,
    service_name: Option<String>,
    saved_dns: MacosSavedDns,
    dns_modified: bool,
    cleaned: bool,
}

#[cfg(target_os = "macos")]
impl MacosRouteCleanupGuard {
    fn new(
        utun_ifname: String,
        service_name: Option<String>,
        saved_dns: MacosSavedDns,
    ) -> Self {
        Self {
            utun_ifname,
            added_routes: Vec::new(),
            service_name,
            saved_dns,
            dns_modified: false,
            cleaned: false,
        }
    }

    fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;

        // 1. Restore original macOS DNS servers first so system resolution recovers immediately.
        if self.dns_modified {
            if let Some(ref svc) = self.service_name {
                let mut cmd = std::process::Command::new("networksetup");
                cmd.arg("-setdnsservers").arg(svc);
                match &self.saved_dns {
                    MacosSavedDns::Empty => {
                        cmd.arg("empty");
                    }
                    MacosSavedDns::Servers(servers) => {
                        cmd.args(servers);
                    }
                }
                let _ = cmd.status();
            }
        }

        // 2. Delete every route we added in reverse order.
        for route in self.added_routes.iter().rev() {
            match route {
                MacosAddedRoute::NetV6(cidr) => {
                    let _ = std::process::Command::new("route")
                        .args([
                            "-n",
                            "delete",
                            "-inet6",
                            "-net",
                            cidr,
                            "-interface",
                            &self.utun_ifname,
                        ])
                        .status();
                }
                MacosAddedRoute::NetV4(cidr) => {
                    let _ = std::process::Command::new("route")
                        .args([
                            "-n",
                            "delete",
                            "-net",
                            cidr,
                            "-interface",
                            &self.utun_ifname,
                        ])
                        .status();
                }
                MacosAddedRoute::HostV4(ip) => {
                    let _ = std::process::Command::new("route")
                        .args(["-n", "delete", "-host", ip])
                        .status();
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacosRouteCleanupGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_default_route() -> Result<MacosDefaultRoute, String> {
    let out = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .map_err(|e| format!("执行 route -n get default 失败：{e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_macos_default_route(&text)
        .ok_or_else(|| "未检测到 macOS 默认路由（请确认网络已连接）".to_string())
}

#[cfg(target_os = "macos")]
fn detect_macos_service_for_device(device: &str) -> Option<String> {
    let out = std::process::Command::new("networksetup")
        .arg("-listnetworkserviceorder")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_macos_service_for_device(&text, device)
}

#[cfg(target_os = "macos")]
fn query_macos_dns_servers(service: &str) -> MacosSavedDns {
    let Ok(out) = std::process::Command::new("networksetup")
        .args(["-getdnsservers", service])
        .output()
    else {
        return MacosSavedDns::Empty;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_macos_dns_servers(&text)
}

#[cfg(target_os = "macos")]
fn iface_name_to_index(iface: &str) -> u32 {
    let Ok(c_iface) = std::ffi::CString::new(iface) else {
        return 0;
    };
    unsafe { libc::if_nametoindex(c_iface.as_ptr()) }
}

#[cfg(target_os = "macos")]
struct MacosTunSetup {
    raw_fd: libc::c_int,
    orig_iface: String,
    cleanup: MacosRouteCleanupGuard,
}

#[cfg(target_os = "macos")]
fn setup_macos_tun_and_routes(
    mtu: usize,
    bypass_ips: &[IpAddr],
) -> Result<MacosTunSetup, String> {
    const AF_SYSTEM: libc::c_int = 32;
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
    const UTUN_OPT_IFNAME: libc::c_int = 2;

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [libc::c_char; 96],
    }
    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    // 1. Capture current default route, network service, and DNS before modifying anything.
    let default_route = detect_macos_default_route()?;
    let service_name = detect_macos_service_for_device(&default_route.interface);
    let saved_dns = service_name
        .as_deref()
        .map(query_macos_dns_servers)
        .unwrap_or(MacosSavedDns::Empty);

    // 2. Open utunN kernel control socket.
    let raw_fd = unsafe { libc::socket(AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if raw_fd < 0 {
        return Err(format!(
            "utun socket failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    set_cloexec(raw_fd);

    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    for (i, b) in b"com.apple.net.utun_control".iter().enumerate() {
        info.ctl_name[i] = *b as libc::c_char;
    }
    if unsafe { libc::ioctl(raw_fd, CTLIOCGINFO, &mut info) } < 0 {
        unsafe { libc::close(raw_fd) };
        return Err(format!(
            "utun CTLIOCGINFO failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let addr = SockaddrCtl {
        sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
        sc_family: AF_SYSTEM as u8,
        ss_sysaddr: AF_SYS_CONTROL,
        sc_id: info.ctl_id,
        sc_unit: 0, // kernel assigns next free utunN
        sc_reserved: [0; 5],
    };
    if unsafe {
        libc::connect(
            raw_fd,
            &addr as *const SockaddrCtl as *const libc::sockaddr,
            std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    } < 0
    {
        unsafe { libc::close(raw_fd) };
        return Err(format!(
            "utun connect failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // 3. Query kernel-assigned utunN name.
    let mut ifname_buf = [0u8; 32];
    let mut len: libc::socklen_t = ifname_buf.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            raw_fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname_buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    } < 0
    {
        unsafe { libc::close(raw_fd) };
        return Err(format!(
            "utun getsockopt(IFNAME) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let ifname = std::ffi::CStr::from_bytes_until_nul(&ifname_buf)
        .ok()
        .and_then(|c| c.to_str().ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            unsafe { libc::close(raw_fd) };
            "utun interface name unavailable".to_string()
        })?
        .to_string();

    // 4. Configure utunN IPv4/IPv6 + MTU.
    let ifconfig_ok = std::process::Command::new("ifconfig")
        .args([
            &ifname,
            "inet",
            "172.19.0.1",
            "172.19.0.2",
            "mtu",
            &mtu.to_string(),
            "up",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ifconfig_ok {
        unsafe { libc::close(raw_fd) };
        return Err(format!("ifconfig 配置 {ifname} 失败"));
    }
    let _ = std::process::Command::new("ifconfig")
        .args([&ifname, "inet6", "fdfe:dcba:9876::1", "prefixlen", "126"])
        .status();

    // 5. Install cleanup guard BEFORE adding routes/DNS so any error rolls back deterministically.
    let mut cleanup = MacosRouteCleanupGuard::new(ifname.clone(), service_name.clone(), saved_dns);

    // 5a. IPv4 host bypass routes FIRST (strict anti-loop ordering).
    // Note: Global IPv6 is NOT hijacked into utunN (only FakeIP `fc00::/18` is routed to utunN),
    // so we intentionally do NOT install `-inet6 -host ... -interface` routes that would mark
    // remote IPv6 endpoints on-link and blackhole them via NDP.
    let gw_v4 = default_route
        .gateway
        .as_deref()
        .filter(|g| g.parse::<std::net::Ipv4Addr>().is_ok());
    for ip in bypass_ips {
        if let IpAddr::V4(v4) = *ip {
            if !is_routable_bypass_v4(v4) {
                continue;
            }
            let ip_str = v4.to_string();
            let ok = if let Some(gw) = gw_v4 {
                std::process::Command::new("route")
                    .args(["-n", "add", "-host", &ip_str, gw])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            } else {
                std::process::Command::new("route")
                    .args([
                        "-n",
                        "add",
                        "-host",
                        &ip_str,
                        "-interface",
                        &default_route.interface,
                    ])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            };
            if ok {
                cleanup.added_routes.push(MacosAddedRoute::HostV4(ip_str));
            }
        }
    }

    // 5b. Split-default IPv4 routes + FakeIP route + best-effort IPv6 FakeIP route.
    for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
        let ok = std::process::Command::new("route")
            .args(["-n", "add", "-net", cidr, "-interface", &ifname])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            cleanup
                .added_routes
                .push(MacosAddedRoute::NetV4(cidr.to_string()));
        } else {
            unsafe { libc::close(raw_fd) };
            return Err(format!("添加 macOS TUN 路由 {cidr} -> {ifname} 失败"));
        }
    }
    if std::process::Command::new("route")
        .args(["-n", "add", "-net", "198.18.0.0/15", "-interface", &ifname])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        cleanup
            .added_routes
            .push(MacosAddedRoute::NetV4("198.18.0.0/15".to_string()));
    }
    if std::process::Command::new("route")
        .args([
            "-n",
            "add",
            "-inet6",
            "-net",
            "fc00::/18",
            "-interface",
            &ifname,
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        cleanup
            .added_routes
            .push(MacosAddedRoute::NetV6("fc00::/18".to_string()));
    }

    // 5c. Point macOS system DNS for the active network service to the TUN FakeDNS listener.
    if let Some(ref svc) = service_name {
        let ok = std::process::Command::new("networksetup")
            .args(["-setdnsservers", svc, "172.19.0.2"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            cleanup.dns_modified = true;
        } else {
            unsafe { libc::close(raw_fd) };
            return Err(format!("配置 macOS 网络服务「{svc}」DNS 为 172.19.0.2 失败"));
        }
    }

    Ok(MacosTunSetup {
        raw_fd,
        orig_iface: default_route.interface,
        cleanup,
    })
}

#[cfg(target_os = "macos")]
fn spawn_macos_elevated_helper(
    sock_path: &str,
    mtu: usize,
    bypass_ips: &[IpAddr],
) -> Result<(), String> {
    // Injection-proof AppleScript: arguments are passed strictly through `on run argv`
    // and escaped via `quoted form of`, with ZERO raw string interpolation.
    const APPLESCRIPT: &str = "\
on run argv
    set cmd to \"\"
    repeat with arg in argv
        if cmd is not \"\" then set cmd to cmd & \" \"
        set cmd to cmd & quoted form of (arg as text)
    end repeat
    do shell script (cmd & \" </dev/null >/dev/null 2>&1 &\") with administrator privileges
end run";

    let exe_path = std::env::current_exe()
        .map_err(|e| format!("获取当前可执行文件路径失败：{e}"))?;
    let exe_str = exe_path
        .to_str()
        .ok_or_else(|| "当前可执行文件路径包含非法 UTF-8 字符".to_string())?;
    let mtu_str = mtu.to_string();
    let bypass_csv = format_bypass_csv(bypass_ips);

    let output = std::process::Command::new("osascript")
        .arg("-e")
        .arg(APPLESCRIPT)
        .arg("--")
        .arg(exe_str)
        .arg("--tun-helper")
        .arg(sock_path)
        .arg(&mtu_str)
        .arg(&bypass_csv)
        .output()
        .map_err(|e| format!("调用 macOS 管理员授权弹窗失败：{e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128")
            || stderr.contains("User canceled")
            || stderr.contains("用户已取消")
        {
            return Err("已取消管理员授权，TUN 模式未启动".to_string());
        }
        let detail = stderr.trim();
        if detail.is_empty() {
            return Err("macOS 管理员授权失败，TUN 模式未启动".to_string());
        }
        return Err(format!("macOS 管理员授权失败：{detail}"));
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn spawn_macos_tun_threads(
    raw_fd: libc::c_int,
    mtu: usize,
    outbound_ifindex: u32,
    helper_ctrl: Option<UnixStream>,
    direct_cleanup: Option<MacosRouteCleanupGuard>,
) -> DesktopTunHandle {
    let shared_fd = Arc::new(OwnedTunFd { fd: raw_fd });

    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let stop = Arc::new(AtomicBool::new(false));

    let fd_r = shared_fd.clone();
    let stop_r = stop.clone();
    let reader_join = std::thread::spawn(move || {
        let mut buf = vec![0u8; mtu + 128];
        while !stop_r.load(Ordering::Acquire) {
            let ready = poll_fd(fd_r.raw(), libc::POLLIN, 50);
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
            loop {
                if stop_r.load(Ordering::Acquire) {
                    break;
                }
                let n = unsafe {
                    libc::read(
                        fd_r.raw(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n > 4 {
                    // Strip 4-byte macOS utun AF header.
                    if in_tx.blocking_send(buf[4..n as usize].to_vec()).is_err() {
                        return;
                    }
                } else if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return;
                } else if n == 0 {
                    return;
                }
            }
        }
    });

    let fd_w = shared_fd;
    let stop_w = stop.clone();
    let writer_join = std::thread::spawn(move || {
        while !stop_w.load(Ordering::Acquire) {
            let Some(pkt) = out_rx.blocking_recv() else {
                break;
            };
            if pkt.is_empty() {
                continue;
            }
            let af: u32 = if (pkt[0] >> 4) == 6 {
                libc::AF_INET6 as u32
            } else {
                libc::AF_INET as u32
            };
            let mut framed = Vec::with_capacity(4 + pkt.len());
            framed.extend_from_slice(&af.to_be_bytes());
            framed.extend_from_slice(&pkt);
            write_nonblocking(fd_w.raw(), &framed, &stop_w);
        }
    });

    DesktopTunHandle {
        rx: in_rx,
        tx: out_tx,
        guard: DesktopTunGuard {
            stop_flag: stop,
            reader_join: Some(reader_join),
            writer_join: Some(writer_join),
            helper_ctrl,
            direct_cleanup,
        },
        outbound_ifindex,
        so_mark: 0,
    }
}

#[cfg(target_os = "macos")]
pub fn open_desktop_tun(
    mtu: usize,
    bypass_ips: &[IpAddr],
    _data_dir: &Path,
) -> Result<DesktopTunOpen, String> {
    let mtu = mtu.clamp(TUN_MTU_MIN, TUN_MTU_MAX);

    // Direct-root fast path: already running with root privileges.
    if unsafe { libc::geteuid() } == 0 {
        let setup = setup_macos_tun_and_routes(mtu, bypass_ips)?;
        if let Err(e) = set_nonblocking(setup.raw_fd) {
            unsafe { libc::close(setup.raw_fd) };
            drop(setup.cleanup);
            return Err(e);
        }
        let outbound_ifindex = iface_name_to_index(&setup.orig_iface);
        return Ok(DesktopTunOpen::Opened(spawn_macos_tun_threads(
            setup.raw_fd,
            mtu,
            outbound_ifindex,
            None,
            Some(setup.cleanup),
        )));
    }

    // Non-root macOS native elevation path via osascript + Unix SCM_RIGHTS FD-passing.
    let (listener, sock_guard) = bind_private_helper_listener()?;
    let sock_path_str = sock_guard
        .path
        .to_str()
        .ok_or_else(|| "控制 socket 路径无效".to_string())?
        .to_string();

    spawn_macos_elevated_helper(&sock_path_str, mtu, bypass_ips)?;

    let (raw_fd, orig_iface, helper_stream) =
        accept_helper_and_recv_tun(&listener, Duration::from_secs(10))?;
    drop(listener);
    drop(sock_guard);

    let outbound_ifindex = iface_name_to_index(&orig_iface);
    Ok(DesktopTunOpen::Opened(spawn_macos_tun_threads(
        raw_fd,
        mtu,
        outbound_ifindex,
        Some(helper_stream),
        None,
    )))
}

#[cfg(target_os = "macos")]
pub fn run_tun_helper_cli(args: &[String]) -> i32 {
    let parsed = match validate_tun_helper_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("naive-uot-client --tun-helper error: {e}");
            return 2;
        }
    };

    install_helper_signal_handlers();

    let mut stream = match UnixStream::connect(&parsed.sock_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to connect helper control socket: {e}");
            return 1;
        }
    };

    if unsafe { libc::geteuid() } != 0 {
        send_helper_error(
            stream.as_raw_fd(),
            "提权助手未获得 root 权限，无法创建 macOS TUN 设备",
        );
        return 1;
    }

    let mut setup = match setup_macos_tun_and_routes(parsed.mtu, &parsed.bypass_ips) {
        Ok(s) => s,
        Err(e) => {
            send_helper_error(stream.as_raw_fd(), &e);
            return 1;
        }
    };

    let send_res = send_helper_success(stream.as_raw_fd(), setup.raw_fd, &setup.orig_iface);
    // Parent now owns its duplicate of the utun FD; close ours immediately so teardown
    // destroys utunN cleanly when parent closes its copy.
    unsafe {
        libc::close(setup.raw_fd);
    }
    if let Err(e) = send_res {
        eprintln!("failed to pass utun FD to parent: {e}");
        setup.cleanup.cleanup();
        return 1;
    }

    wait_for_helper_shutdown(stream.as_raw_fd());

    // Deterministically restore original DNS & delete all added routes BEFORE sending "OK".
    setup.cleanup.cleanup();
    {
        use std::io::Write;
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let _ = stream.write_all(b"OK");
        let _ = stream.flush();
    }
    0
}

// =============================================================================
// Linux TUN Setup, Route/Rule Cleanup Guard, Native pkexec Elevation & Helper
// =============================================================================

#[cfg(target_os = "linux")]
struct LinuxBypassRoute {
    cidr: String,
    gateway: Option<String>,
    interface: String,
}

#[cfg(target_os = "linux")]
struct LinuxRouteCleanupGuard {
    tun_ifname: String,
    bypass_routes: Vec<LinuxBypassRoute>,
    fakeip_route_added: bool,
    table_default_added: bool,
    suppress_rule_added: bool,
    fwmark_rule_added: bool,
    cleaned: bool,
}

#[cfg(target_os = "linux")]
impl LinuxRouteCleanupGuard {
    fn new(tun_ifname: String) -> Self {
        Self {
            tun_ifname,
            bypass_routes: Vec::new(),
            fakeip_route_added: false,
            table_default_added: false,
            suppress_rule_added: false,
            fwmark_rule_added: false,
            cleaned: false,
        }
    }

    fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;

        if self.fwmark_rule_added {
            let _ = std::process::Command::new("ip")
                .args([
                    "rule",
                    "del",
                    "not",
                    "fwmark",
                    "0x100/0x100",
                    "table",
                    LINUX_TUN_TABLE,
                    "pref",
                    "1010",
                ])
                .status();
        }
        if self.suppress_rule_added {
            let _ = std::process::Command::new("ip")
                .args([
                    "rule",
                    "del",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                    "pref",
                    "1000",
                ])
                .status();
        }
        if self.table_default_added {
            let _ = std::process::Command::new("ip")
                .args([
                    "route",
                    "del",
                    "default",
                    "dev",
                    &self.tun_ifname,
                    "table",
                    LINUX_TUN_TABLE,
                ])
                .status();
        }
        if self.fakeip_route_added {
            let _ = std::process::Command::new("ip")
                .args(["route", "del", "198.18.0.0/15", "dev", &self.tun_ifname])
                .status();
        }
        for r in self.bypass_routes.iter().rev() {
            let mut cmd = std::process::Command::new("ip");
            cmd.args(["route", "del", &r.cidr]);
            if let Some(ref gw) = r.gateway {
                cmd.args(["via", gw]);
            }
            cmd.args(["dev", &r.interface, "table", LINUX_TUN_TABLE]);
            let _ = cmd.status();
        }
        let _ = std::process::Command::new("ip")
            .args(["link", "set", "dev", &self.tun_ifname, "down"])
            .status();
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxRouteCleanupGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_default_route() -> Option<LinuxDefaultRoute> {
    let out = std::process::Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_linux_default_route(&text)
}

#[cfg(target_os = "linux")]
struct LinuxTunSetup {
    raw_fd: libc::c_int,
    orig_iface: String,
    cleanup: LinuxRouteCleanupGuard,
}

#[cfg(target_os = "linux")]
fn setup_linux_tun_and_routes(
    mtu: usize,
    bypass_ips: &[IpAddr],
) -> Result<LinuxTunSetup, String> {
    use std::fs::OpenOptions;
    use std::os::fd::IntoRawFd;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    let default_route = detect_linux_default_route();
    let orig_iface = default_route
        .as_ref()
        .map(|r| r.interface.clone())
        .unwrap_or_default();

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| {
            format!("打开 /dev/net/tun 失败（TUN 模式需要 root / CAP_NET_ADMIN 权限）：{e}")
        })?;
    let raw_fd = file.into_raw_fd();
    set_cloexec(raw_fd);

    let mut req = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; 22],
    };
    for (i, b) in b"naive0".iter().enumerate() {
        req.ifr_name[i] = *b as libc::c_char;
    }
    let ret = unsafe { libc::ioctl(raw_fd, TUNSETIFF as _, &mut req) };
    if ret < 0 {
        unsafe { libc::close(raw_fd) };
        return Err(format!(
            "TUNSETIFF 失败（请使用 sudo 或赋权 CAP_NET_ADMIN）：{}",
            std::io::Error::last_os_error()
        ));
    }

    let ifname = "naive0".to_string();
    let up_ok = std::process::Command::new("ip")
        .args(["link", "set", "dev", &ifname, "mtu", &mtu.to_string(), "up"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let addr_ok = std::process::Command::new("ip")
        .args(["addr", "replace", "172.19.0.1/30", "dev", &ifname])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !up_ok || !addr_ok {
        unsafe { libc::close(raw_fd) };
        return Err(
            "配置 Linux TUN 接口 naive0 地址失败（请确认具备 CAP_NET_ADMIN 权限）".to_string(),
        );
    }
    let _ = std::process::Command::new("ip")
        .args(["-6", "addr", "replace", "fdfe:dcba:9876::1/126", "dev", &ifname])
        .status();

    let mut cleanup = LinuxRouteCleanupGuard::new(ifname.clone());

    // 1. Bypass host routes FIRST directly inside table 100 (so processes like `naive`
    //    without SO_MARK=0x100 match specific /32 physical routes before `default dev naive0`).
    if let Some(ref def) = default_route {
        for ip in bypass_ips {
            if let IpAddr::V4(v4) = *ip {
                if !is_routable_bypass_v4(v4) {
                    continue;
                }
                let cidr = format!("{v4}/32");
                let mut cmd = std::process::Command::new("ip");
                cmd.args(["route", "replace", &cidr]);
                if let Some(ref gw) = def.gateway {
                    cmd.args(["via", gw]);
                }
                cmd.args(["dev", &def.interface, "table", LINUX_TUN_TABLE]);
                if cmd.status().map(|s| s.success()).unwrap_or(false) {
                    cleanup.bypass_routes.push(LinuxBypassRoute {
                        cidr,
                        gateway: def.gateway.clone(),
                        interface: def.interface.clone(),
                    });
                }
            }
        }
    }

    // 2. Policy routing table 100 + FakeIP route + LAN suppress rule + fwmark anti-loop rule.
    if std::process::Command::new("ip")
        .args(["route", "replace", "198.18.0.0/15", "dev", &ifname])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        cleanup.fakeip_route_added = true;
    }

    let table_ok = std::process::Command::new("ip")
        .args([
            "route",
            "replace",
            "default",
            "dev",
            &ifname,
            "table",
            LINUX_TUN_TABLE,
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !table_ok {
        unsafe { libc::close(raw_fd) };
        return Err("配置 Linux TUN 策略路由表 100 失败".to_string());
    }
    cleanup.table_default_added = true;

    // Higher priority (pref 1000): honor all non-default LAN/link routes in `main`.
    if std::process::Command::new("ip")
        .args([
            "rule",
            "add",
            "lookup",
            "main",
            "suppress_prefixlength",
            "0",
            "pref",
            "1000",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        cleanup.suppress_rule_added = true;
    }

    let rule_ok = std::process::Command::new("ip")
        .args([
            "rule",
            "add",
            "not",
            "fwmark",
            "0x100/0x100",
            "table",
            LINUX_TUN_TABLE,
            "pref",
            "1010",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !rule_ok {
        unsafe { libc::close(raw_fd) };
        return Err("添加 Linux fwmark 0x100 防环路策略规则失败".to_string());
    }
    cleanup.fwmark_rule_added = true;

    Ok(LinuxTunSetup {
        raw_fd,
        orig_iface,
        cleanup,
    })
}

#[cfg(target_os = "linux")]
fn spawn_linux_elevated_helper(
    sock_path: &str,
    mtu: usize,
    bypass_ips: &[IpAddr],
) -> Result<(), String> {
    let has_pkexec = std::process::Command::new("pkexec")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !has_pkexec {
        return Err(
            "未检测到 pkexec，Linux TUN 模式需要 root / CAP_NET_ADMIN 权限或安装 polkit"
                .to_string(),
        );
    }

    let exe_path = std::env::current_exe()
        .map_err(|e| format!("获取当前可执行文件路径失败：{e}"))?;
    let exe_str = exe_path
        .to_str()
        .ok_or_else(|| "当前可执行文件路径包含非法 UTF-8 字符".to_string())?;
    let mtu_str = mtu.to_string();
    let bypass_csv = format_bypass_csv(bypass_ips);

    let output = std::process::Command::new("pkexec")
        .args([
            "sh",
            "-c",
            r#""$1" --tun-helper "$2" "$3" "$4" </dev/null >/dev/null 2>&1 &"#,
            "--",
            exe_str,
            sock_path,
            &mtu_str,
            &bypass_csv,
        ])
        .output()
        .map_err(|e| format!("调用 pkexec 管理员授权失败：{e}"))?;

    if !output.status.success() {
        let code = output.status.code().unwrap_or(1);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if code == 126 || stderr.contains("dismissed") || stderr.contains("canceled") {
            return Err("已取消管理员授权，TUN 模式未启动".to_string());
        }
        let detail = stderr.trim();
        if detail.is_empty() {
            return Err(format!("pkexec 管理员授权失败（退出码 {code}）"));
        }
        return Err(format!("pkexec 管理员授权失败：{detail}"));
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn spawn_linux_tun_threads(
    raw_fd: libc::c_int,
    mtu: usize,
    helper_ctrl: Option<UnixStream>,
    direct_cleanup: Option<LinuxRouteCleanupGuard>,
) -> DesktopTunHandle {
    let shared_fd = Arc::new(OwnedTunFd { fd: raw_fd });

    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let stop = Arc::new(AtomicBool::new(false));

    let fd_r = shared_fd.clone();
    let stop_r = stop.clone();
    let reader_join = std::thread::spawn(move || {
        let mut buf = vec![0u8; mtu + 128];
        while !stop_r.load(Ordering::Acquire) {
            let ready = poll_fd(fd_r.raw(), libc::POLLIN, 50);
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
            loop {
                if stop_r.load(Ordering::Acquire) {
                    break;
                }
                let n = unsafe {
                    libc::read(
                        fd_r.raw(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n > 0 {
                    if in_tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                        return;
                    }
                } else if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return;
                } else {
                    return;
                }
            }
        }
    });

    let fd_w = shared_fd;
    let stop_w = stop.clone();
    let writer_join = std::thread::spawn(move || {
        while !stop_w.load(Ordering::Acquire) {
            let Some(pkt) = out_rx.blocking_recv() else {
                break;
            };
            if !pkt.is_empty() {
                write_nonblocking(fd_w.raw(), &pkt, &stop_w);
            }
        }
    });

    DesktopTunHandle {
        rx: in_rx,
        tx: out_tx,
        guard: DesktopTunGuard {
            stop_flag: stop,
            reader_join: Some(reader_join),
            writer_join: Some(writer_join),
            helper_ctrl,
            direct_cleanup,
        },
        outbound_ifindex: 0,
        so_mark: LINUX_TUN_SO_MARK,
    }
}

#[cfg(target_os = "linux")]
pub fn open_desktop_tun(
    mtu: usize,
    bypass_ips: &[IpAddr],
    _data_dir: &Path,
) -> Result<DesktopTunOpen, String> {
    let mtu = mtu.clamp(TUN_MTU_MIN, TUN_MTU_MAX);

    // Direct-root fast path.
    if unsafe { libc::geteuid() } == 0 {
        let setup = setup_linux_tun_and_routes(mtu, bypass_ips)?;
        if let Err(e) = set_nonblocking(setup.raw_fd) {
            unsafe { libc::close(setup.raw_fd) };
            drop(setup.cleanup);
            return Err(e);
        }
        return Ok(DesktopTunOpen::Opened(spawn_linux_tun_threads(
            setup.raw_fd,
            mtu,
            None,
            Some(setup.cleanup),
        )));
    }

    // Non-root Linux native elevation path via pkexec + Unix SCM_RIGHTS FD-passing.
    let (listener, sock_guard) = bind_private_helper_listener()?;
    let sock_path_str = sock_guard
        .path
        .to_str()
        .ok_or_else(|| "控制 socket 路径无效".to_string())?
        .to_string();

    spawn_linux_elevated_helper(&sock_path_str, mtu, bypass_ips)?;

    let (raw_fd, _orig_iface, helper_stream) =
        accept_helper_and_recv_tun(&listener, Duration::from_secs(10))?;
    drop(listener);
    drop(sock_guard);

    Ok(DesktopTunOpen::Opened(spawn_linux_tun_threads(
        raw_fd,
        mtu,
        Some(helper_stream),
        None,
    )))
}

#[cfg(target_os = "linux")]
pub fn run_tun_helper_cli(args: &[String]) -> i32 {
    let parsed = match validate_tun_helper_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("naive-uot-client --tun-helper error: {e}");
            return 2;
        }
    };

    install_helper_signal_handlers();

    let mut stream = match UnixStream::connect(&parsed.sock_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to connect helper control socket: {e}");
            return 1;
        }
    };

    if unsafe { libc::geteuid() } != 0 {
        send_helper_error(
            stream.as_raw_fd(),
            "提权助手未获得 root 权限，无法创建 Linux TUN 设备",
        );
        return 1;
    }

    let mut setup = match setup_linux_tun_and_routes(parsed.mtu, &parsed.bypass_ips) {
        Ok(s) => s,
        Err(e) => {
            send_helper_error(stream.as_raw_fd(), &e);
            return 1;
        }
    };

    let send_res = send_helper_success(stream.as_raw_fd(), setup.raw_fd, &setup.orig_iface);
    unsafe {
        libc::close(setup.raw_fd);
    }
    if let Err(e) = send_res {
        eprintln!("failed to pass tun FD to parent: {e}");
        setup.cleanup.cleanup();
        return 1;
    }

    wait_for_helper_shutdown(stream.as_raw_fd());

    setup.cleanup.cleanup();
    {
        use std::io::Write;
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let _ = stream.write_all(b"OK");
        let _ = stream.flush();
    }
    0
}

// =============================================================================
// Windows UAC Elevation + Wintun Native TUN Adapter
// =============================================================================

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsDefaultRoute {
    gateway: String,
    ifindex: u32,
}

#[cfg(any(target_os = "windows", test))]
fn encode_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Escape a single argument for Win32 `CommandLineToArgvW` / CRT command-line parsing.
#[cfg(any(target_os = "windows", test))]
fn quote_windows_cmdline_arg(arg: &str) -> Result<String, String> {
    if arg.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("data_dir 路径包含非法控制字符".to_string());
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    // Double any trailing backslashes so they do not escape the closing quote.
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}

#[cfg(any(target_os = "windows", test))]
fn format_windows_relaunch_args(data_dir: &Path) -> Result<String, String> {
    let dir_str = data_dir
        .to_str()
        .ok_or_else(|| "数据目录路径包含非法 UTF-8 字符".to_string())?;
    let quoted_dir = quote_windows_cmdline_arg(dir_str)?;
    Ok(format!("--data-dir {quoted_dir} --auto-start"))
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_ps_default_route(output: &str) -> Option<WindowsDefaultRoute> {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(gw) = parts.next() else { continue };
        let Some(idx_str) = parts.next() else { continue };
        if gw.parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        let Ok(ifindex) = idx_str.parse::<u32>() else {
            continue;
        };
        if ifindex != 0 {
            return Some(WindowsDefaultRoute {
                gateway: gw.to_string(),
                ifindex,
            });
        }
    }
    None
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_route_print_default(output: &str) -> Option<WindowsDefaultRoute> {
    let mut best: Option<(u32, String)> = None;
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() >= 5
            && tokens[0] == "0.0.0.0"
            && tokens[1] == "0.0.0.0"
            && tokens[2].parse::<std::net::Ipv4Addr>().is_ok()
        {
            let metric = tokens[4].parse::<u32>().unwrap_or(u32::MAX);
            if best.as_ref().is_none_or(|(m, _)| metric < *m) {
                best = Some((metric, tokens[2].to_string()));
            }
        }
    }
    best.map(|(_, gateway)| WindowsDefaultRoute {
        gateway,
        ifindex: 0,
    })
}

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(target_os = "windows")]
const WINTUN_ADAPTER_NAME: &str = "NaiveProxyUoT";

#[cfg(target_os = "windows")]
const WINTUN_RING_CAPACITY: u32 = 0x40_0000; // 4 MiB

#[cfg(target_os = "windows")]
#[repr(C)]
struct WintunGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[cfg(target_os = "windows")]
const NAIVE_WINTUN_GUID: WintunGuid = WintunGuid {
    data1: 0x4e61_6976,
    data2: 0x6555,
    data3: 0x6f54,
    data4: [0x90, 0x11, 0x01, 0x10, 0xde, 0xad, 0xbe, 0xef],
};

#[cfg(target_os = "windows")]
#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
    fn GetLastError() -> u32;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut std::ffi::c_void;
    fn GetProcAddress(
        h_module: *mut std::ffi::c_void,
        lp_proc_name: *const u8,
    ) -> *const std::ffi::c_void;
    fn FreeLibrary(h_lib_module: *mut std::ffi::c_void) -> i32;
    fn WaitForSingleObject(h_handle: *mut std::ffi::c_void, dw_milliseconds: u32) -> u32;
}

#[cfg(target_os = "windows")]
#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        process_handle: *mut std::ffi::c_void,
        desired_access: u32,
        token_handle: *mut *mut std::ffi::c_void,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: *mut std::ffi::c_void,
        token_information_class: u32,
        token_information: *mut std::ffi::c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(target_os = "windows")]
#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut std::ffi::c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

#[cfg(target_os = "windows")]
fn is_windows_elevated() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    unsafe {
        let mut token: *mut std::ffi::c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elev as *mut TokenElevation as *mut std::ffi::c_void,
            std::mem::size_of::<TokenElevation>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elev.token_is_elevated != 0
    }
}

#[cfg(target_os = "windows")]
fn relaunch_windows_elevated(data_dir: &Path) -> Result<(), String> {
    const SW_SHOWNORMAL: i32 = 1;
    const SE_ERR_ACCESSDENIED: isize = 5;
    const ERROR_CANCELLED: u32 = 1223;

    let exe_path = std::env::current_exe()
        .map_err(|e| format!("获取当前可执行文件路径失败：{e}"))?;
    let exe_str = exe_path
        .to_str()
        .ok_or_else(|| "当前可执行文件路径包含非法 UTF-8 字符".to_string())?;
    let params_str = format_windows_relaunch_args(data_dir)?;

    let op_w = encode_wide_null("runas");
    let exe_w = encode_wide_null(exe_str);
    let params_w = encode_wide_null(&params_str);

    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op_w.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if ret > 32 {
        return Ok(());
    }
    let last_err = unsafe { GetLastError() };
    if ret == SE_ERR_ACCESSDENIED || last_err == ERROR_CANCELLED {
        return Err("已取消 Windows 管理员 (UAC) 授权，TUN 模式未启动".to_string());
    }
    Err(format!(
        "调用 Windows UAC 管理员提权失败 (code={ret}, err={last_err})"
    ))
}

#[cfg(target_os = "windows")]
struct WintunApi {
    create_adapter: unsafe extern "system" fn(
        *const u16,
        *const u16,
        *const WintunGuid,
    ) -> *mut std::ffi::c_void,
    close_adapter: unsafe extern "system" fn(*mut std::ffi::c_void),
    start_session: unsafe extern "system" fn(*mut std::ffi::c_void, u32) -> *mut std::ffi::c_void,
    end_session: unsafe extern "system" fn(*mut std::ffi::c_void),
    get_read_wait_event: unsafe extern "system" fn(*mut std::ffi::c_void) -> *mut std::ffi::c_void,
    receive_packet: unsafe extern "system" fn(*mut std::ffi::c_void, *mut u32) -> *const u8,
    release_receive_packet: unsafe extern "system" fn(*mut std::ffi::c_void, *const u8),
    allocate_send_packet: unsafe extern "system" fn(*mut std::ffi::c_void, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(*mut std::ffi::c_void, *const u8),
}

#[cfg(target_os = "windows")]
unsafe fn load_wintun_sym<T>(
    lib: *mut std::ffi::c_void,
    name: &[u8],
) -> Result<T, String> {
    debug_assert_eq!(
        std::mem::size_of::<T>(),
        std::mem::size_of::<*const std::ffi::c_void>()
    );
    let ptr = GetProcAddress(lib, name.as_ptr());
    if ptr.is_null() {
        let sym = std::str::from_utf8(&name[..name.len().saturating_sub(1)]).unwrap_or("?");
        return Err(format!("wintun.dll 缺少必要导出符号 {sym}"));
    }
    Ok(std::mem::transmute_copy(&ptr))
}

#[cfg(target_os = "windows")]
struct WintunRuntime {
    lib: *mut std::ffi::c_void,
    adapter: *mut std::ffi::c_void,
    session: *mut std::ffi::c_void,
    api: WintunApi,
}

// SAFETY: Wintun explicitly supports concurrent calls to Receive/Release on the reader thread
// and Allocate/Send on the writer thread. EndSession/CloseAdapter/FreeLibrary only execute in
// `Drop`, which runs strictly after both threads have joined.
#[cfg(target_os = "windows")]
unsafe impl Send for WintunRuntime {}
#[cfg(target_os = "windows")]
unsafe impl Sync for WintunRuntime {}

#[cfg(target_os = "windows")]
impl WintunRuntime {
    fn open() -> Result<Self, String> {
        let exe_dll = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("wintun.dll")));

        let mut lib: *mut std::ffi::c_void = std::ptr::null_mut();
        if let Some(ref p) = exe_dll {
            if let Some(s) = p.to_str() {
                let w = encode_wide_null(s);
                lib = unsafe { LoadLibraryW(w.as_ptr()) };
            }
        }
        if lib.is_null() {
            let w = encode_wide_null("wintun.dll");
            lib = unsafe { LoadLibraryW(w.as_ptr()) };
        }
        if lib.is_null() {
            return Err(
                "未找到 wintun.dll（请确保 wintun.dll 位于 naive-uot-client.exe 同目录）"
                    .to_string(),
            );
        }

        let api = match (|| -> Result<WintunApi, String> {
            unsafe {
                Ok(WintunApi {
                    create_adapter: load_wintun_sym(lib, b"WintunCreateAdapter\0")?,
                    close_adapter: load_wintun_sym(lib, b"WintunCloseAdapter\0")?,
                    start_session: load_wintun_sym(lib, b"WintunStartSession\0")?,
                    end_session: load_wintun_sym(lib, b"WintunEndSession\0")?,
                    get_read_wait_event: load_wintun_sym(lib, b"WintunGetReadWaitEvent\0")?,
                    receive_packet: load_wintun_sym(lib, b"WintunReceivePacket\0")?,
                    release_receive_packet: load_wintun_sym(lib, b"WintunReleaseReceivePacket\0")?,
                    allocate_send_packet: load_wintun_sym(lib, b"WintunAllocateSendPacket\0")?,
                    send_packet: load_wintun_sym(lib, b"WintunSendPacket\0")?,
                })
            }
        })() {
            Ok(a) => a,
            Err(e) => {
                unsafe {
                    let _ = FreeLibrary(lib);
                }
                return Err(e);
            }
        };

        let name_w = encode_wide_null(WINTUN_ADAPTER_NAME);
        let type_w = encode_wide_null("NaiveProxy");
        let adapter =
            unsafe { (api.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), &NAIVE_WINTUN_GUID) };
        if adapter.is_null() {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = FreeLibrary(lib);
            }
            return Err(format!("WintunCreateAdapter 失败 (Win32 err={err})"));
        }

        let session = unsafe { (api.start_session)(adapter, WINTUN_RING_CAPACITY) };
        if session.is_null() {
            let err = unsafe { GetLastError() };
            unsafe {
                (api.close_adapter)(adapter);
                let _ = FreeLibrary(lib);
            }
            return Err(format!("WintunStartSession 失败 (Win32 err={err})"));
        }

        Ok(Self {
            lib,
            adapter,
            session,
            api,
        })
    }
}

#[cfg(target_os = "windows")]
impl Drop for WintunRuntime {
    fn drop(&mut self) {
        unsafe {
            (self.api.end_session)(self.session);
            (self.api.close_adapter)(self.adapter);
            let _ = FreeLibrary(self.lib);
        }
    }
}

#[cfg(target_os = "windows")]
struct WindowsAddedRoute {
    dest: String,
    mask: String,
    gateway: String,
}

#[cfg(target_os = "windows")]
struct WindowsRouteCleanupGuard {
    added_routes: Vec<WindowsAddedRoute>,
    cleaned: bool,
}

#[cfg(target_os = "windows")]
impl WindowsRouteCleanupGuard {
    fn new() -> Self {
        Self {
            added_routes: Vec::new(),
            cleaned: false,
        }
    }

    fn cleanup(&mut self) {
        use std::os::windows::process::CommandExt;

        if self.cleaned {
            return;
        }
        self.cleaned = true;
        for r in self.added_routes.iter().rev() {
            let _ = std::process::Command::new("route")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["delete", &r.dest, "mask", &r.mask, &r.gateway])
                .status();
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for WindowsRouteCleanupGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(target_os = "windows")]
fn detect_windows_default_route() -> Result<WindowsDefaultRoute, String> {
    use std::os::windows::process::CommandExt;

    if let Ok(out) = std::process::Command::new("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | Sort-Object -Property RouteMetric,InterfaceMetric | Select-Object -First 1 | ForEach-Object { \"$($_.NextHop) $($_.InterfaceIndex)\" }",
        ])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(route) = parse_windows_ps_default_route(&text) {
                return Ok(route);
            }
        }
    }

    let out = std::process::Command::new("route")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["print", "-4", "0.0.0.0"])
        .output()
        .map_err(|e| format!("检测 Windows 默认路由失败：{e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_windows_route_print_default(&text)
        .ok_or_else(|| "未检测到 Windows 默认网关，无法启动 TUN 模式".to_string())
}

#[cfg(target_os = "windows")]
fn detect_windows_wintun_ifindex() -> Option<u32> {
    use std::os::windows::process::CommandExt;

    let out = std::process::Command::new("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-NetAdapter -Name 'NaiveProxyUoT' -ErrorAction SilentlyContinue).ifIndex",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|&i| i != 0)
}

#[cfg(target_os = "windows")]
pub fn open_desktop_tun(
    mtu: usize,
    bypass_ips: &[IpAddr],
    data_dir: &Path,
) -> Result<DesktopTunOpen, String> {
    use std::os::windows::process::CommandExt;

    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const ERROR_NO_MORE_ITEMS: u32 = 259;

    let mtu = mtu.clamp(TUN_MTU_MIN, TUN_MTU_MAX);

    // 1. If not elevated, trigger native Windows UAC prompt and relaunch with --data-dir & --auto-start.
    if !is_windows_elevated() {
        relaunch_windows_elevated(data_dir)?;
        return Ok(DesktopTunOpen::ElevatedRelaunched);
    }

    // 2. Detect physical default gateway & NIC interface index BEFORE opening Wintun routes.
    let default_route = detect_windows_default_route()?;

    // 3. Load wintun.dll, create NaiveProxyUoT adapter, and start packet ring session.
    let runtime = Arc::new(WintunRuntime::open()?);

    // 4. Configure NaiveProxyUoT IPv4/IPv6, MTU, and DNS via netsh (hidden console window).
    let addr_ok = std::process::Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv4",
            "set",
            "address",
            "name=NaiveProxyUoT",
            "source=static",
            "address=172.19.0.1",
            "mask=255.255.255.252",
            "gateway=none",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !addr_ok {
        return Err("配置 Wintun 虚拟网卡 IP (172.19.0.1/30) 失败".to_string());
    }
    let _ = std::process::Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv4",
            "set",
            "subinterface",
            WINTUN_ADAPTER_NAME,
            &format!("mtu={mtu}"),
            "store=active",
        ])
        .status();
    let _ = std::process::Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            "name=NaiveProxyUoT",
            "source=static",
            "address=172.19.0.2",
            "register=none",
            "validate=no",
        ])
        .status();
    let _ = std::process::Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv6",
            "set",
            "address",
            "interface=NaiveProxyUoT",
            "address=fdfe:dcba:9876::1/126",
            "store=active",
        ])
        .status();

    let tun_ifindex = detect_windows_wintun_ifindex();
    let mut cleanup = WindowsRouteCleanupGuard::new();

    // 5a. Host bypass routes FIRST (strict anti-loop ordering).
    let mut seen_v4 = Vec::new();
    for ip in bypass_ips {
        if let IpAddr::V4(v4) = *ip {
            if !is_routable_bypass_v4(v4) || seen_v4.contains(&v4) {
                continue;
            }
            seen_v4.push(v4);
            let ip_str = v4.to_string();
            let mut cmd = std::process::Command::new("route");
            cmd.creation_flags(CREATE_NO_WINDOW);
            cmd.args([
                "add",
                &ip_str,
                "mask",
                "255.255.255.255",
                &default_route.gateway,
                "metric",
                "1",
            ]);
            if default_route.ifindex != 0 {
                cmd.args(["IF", &default_route.ifindex.to_string()]);
            }
            if cmd.status().map(|s| s.success()).unwrap_or(false) {
                cleanup.added_routes.push(WindowsAddedRoute {
                    dest: ip_str,
                    mask: "255.255.255.255".to_string(),
                    gateway: default_route.gateway.clone(),
                });
            }
        }
    }

    // 5b. Split-default IPv4 routes + FakeIP route via 172.19.0.2 metric 5.
    for (dest, mask, required) in [
        ("0.0.0.0", "128.0.0.0", true),
        ("128.0.0.0", "128.0.0.0", true),
        ("198.18.0.0", "255.254.0.0", false),
    ] {
        let mut cmd = std::process::Command::new("route");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.args(["add", dest, "mask", mask, "172.19.0.2", "metric", "5"]);
        if let Some(idx) = tun_ifindex {
            cmd.args(["IF", &idx.to_string()]);
        }
        let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
        if ok {
            cleanup.added_routes.push(WindowsAddedRoute {
                dest: dest.to_string(),
                mask: mask.to_string(),
                gateway: "172.19.0.2".to_string(),
            });
        } else if required {
            return Err(format!("添加 Windows Wintun 路由 {dest}/{mask} 失败"));
        }
    }

    // 6. Spawn Wintun packet reader & writer threads.
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let stop = Arc::new(AtomicBool::new(false));

    let rt_r = runtime.clone();
    let stop_r = stop.clone();
    let reader_join = std::thread::spawn(move || {
        let read_event = unsafe { (rt_r.api.get_read_wait_event)(rt_r.session) };
        while !stop_r.load(Ordering::Acquire) {
            let mut pkt_size: u32 = 0;
            let pkt_ptr = unsafe { (rt_r.api.receive_packet)(rt_r.session, &mut pkt_size) };
            if !pkt_ptr.is_null() {
                let pkt =
                    unsafe { std::slice::from_raw_parts(pkt_ptr, pkt_size as usize) }.to_vec();
                unsafe { (rt_r.api.release_receive_packet)(rt_r.session, pkt_ptr) };
                if !pkt.is_empty() && in_tx.blocking_send(pkt).is_err() {
                    break;
                }
                continue;
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_ITEMS {
                if !read_event.is_null() {
                    unsafe {
                        let _ = WaitForSingleObject(read_event, 50);
                    }
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                continue;
            }
            break;
        }
    });

    let rt_w = runtime;
    let stop_w = stop.clone();
    let writer_join = std::thread::spawn(move || {
        while !stop_w.load(Ordering::Acquire) {
            let Some(pkt) = out_rx.blocking_recv() else {
                break;
            };
            if pkt.is_empty() || pkt.len() > u32::MAX as usize {
                continue;
            }
            let len = pkt.len() as u32;
            let mut attempts = 0u8;
            while !stop_w.load(Ordering::Acquire) && attempts < 4 {
                let buf = unsafe { (rt_w.api.allocate_send_packet)(rt_w.session, len) };
                if !buf.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(pkt.as_ptr(), buf, pkt.len());
                        (rt_w.api.send_packet)(rt_w.session, buf as *const u8);
                    }
                    break;
                }
                let err = unsafe { GetLastError() };
                if err == ERROR_BUFFER_OVERFLOW {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                }
                break;
            }
        }
    });

    Ok(DesktopTunOpen::Opened(DesktopTunHandle {
        rx: in_rx,
        tx: out_tx,
        guard: DesktopTunGuard {
            stop_flag: stop,
            reader_join: Some(reader_join),
            writer_join: Some(writer_join),
            direct_cleanup: Some(cleanup),
        },
        outbound_ifindex: default_route.ifindex,
        so_mark: 0,
    }))
}

#[cfg(target_os = "windows")]
pub fn run_tun_helper_cli(_args: &[String]) -> i32 {
    eprintln!("--tun-helper is only supported on macOS and Linux");
    1
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn scm_rights_fd_passing_roundtrip_with_pipe() {
        let (tx_sock, rx_sock) = UnixStream::pair().expect("UnixStream::pair");

        // Create an unprivileged OS pipe; send the read-end FD via SCM_RIGHTS alongside
        // the exact helper success wire payload ([0, iface_len, iface_bytes...]).
        let mut fds = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe() failed");
        let pipe_read_fd = fds[0];
        let pipe_write_fd = fds[1];

        send_helper_success(tx_sock.as_raw_fd(), pipe_read_fd, "en0")
            .expect("send_helper_success");
        // Close sender's copy of pipe_read_fd just like --tun-helper does!
        unsafe { libc::close(pipe_read_fd) };

        let (received_fd, payload) =
            recv_fd_with_payload(rx_sock.as_raw_fd()).expect("recv_fd_with_payload");
        let recv_fd = received_fd.expect("expected transferred FD");
        assert_eq!(payload[0], 0);
        assert_eq!(payload[1] as usize, 3);
        assert_eq!(&payload[2..5], b"en0");

        // Verify FD_CLOEXEC was set on the received FD.
        let fd_flags = unsafe { libc::fcntl(recv_fd, libc::F_GETFD) };
        assert!(fd_flags >= 0 && (fd_flags & libc::FD_CLOEXEC) != 0);

        // Write a sentinel message into the write-end and read it back via the transferred FD!
        let msg = b"naive-scm-rights-ok";
        let wn = unsafe {
            libc::write(
                pipe_write_fd,
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
            )
        };
        assert_eq!(wn as usize, msg.len());

        let mut buf = [0u8; 64];
        let rn = unsafe { libc::read(recv_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        assert_eq!(rn as usize, msg.len());
        assert_eq!(&buf[..rn as usize], msg);

        unsafe {
            libc::close(pipe_write_fd);
            libc::close(recv_fd);
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn scm_rights_error_payload_roundtrip_without_fd() {
        let (tx_sock, rx_sock) = UnixStream::pair().expect("UnixStream::pair");
        send_helper_error(tx_sock.as_raw_fd(), "ifconfig 配置 utun9 失败");

        let (received_fd, payload) =
            recv_fd_with_payload(rx_sock.as_raw_fd()).expect("recv_fd_with_payload");
        assert!(received_fd.is_none());
        assert_eq!(payload[0], 1);
        assert_eq!(
            std::str::from_utf8(&payload[1..]).unwrap(),
            "ifconfig 配置 utun9 失败"
        );
    }

    #[test]
    fn parse_macos_dns_servers_handles_empty_and_multiline_lists() {
        assert_eq!(
            parse_macos_dns_servers("There aren't any DNS Servers set on Wi-Fi.\n"),
            MacosSavedDns::Empty
        );
        assert_eq!(parse_macos_dns_servers("   \n"), MacosSavedDns::Empty);
        assert_eq!(
            parse_macos_dns_servers("172.19.0.2\n"),
            MacosSavedDns::Empty
        );
        assert_eq!(
            parse_macos_dns_servers("223.5.5.5\n119.29.29.29\n2400:3200::1\n"),
            MacosSavedDns::Servers(vec![
                "223.5.5.5".to_string(),
                "119.29.29.29".to_string(),
                "2400:3200::1".to_string(),
            ])
        );
    }

    #[test]
    fn parse_macos_default_route_extracts_gateway_and_interface() {
        let sample = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(
            parse_macos_default_route(sample),
            Some(MacosDefaultRoute {
                gateway: Some("192.168.1.1".to_string()),
                interface: "en0".to_string(),
            })
        );

        let no_gw = "\
destination: default
  interface: ppp0
";
        assert_eq!(
            parse_macos_default_route(no_gw),
            Some(MacosDefaultRoute {
                gateway: None,
                interface: "ppp0".to_string(),
            })
        );
        assert_eq!(parse_macos_default_route("route: writing to routing socket: not in table"), None);
    }

    #[test]
    fn parse_macos_service_order_matches_enabled_device() {
        let sample = "\
An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(*) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)

(2) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en5)
";
        assert_eq!(
            parse_macos_service_for_device(sample, "en0").as_deref(),
            Some("Wi-Fi")
        );
        assert_eq!(
            parse_macos_service_for_device(sample, "en5").as_deref(),
            Some("USB 10/100/1000 LAN")
        );
        assert_eq!(parse_macos_service_for_device(sample, "bridge0"), None);
    }

    #[test]
    fn parse_linux_default_route_extracts_gw_and_dev() {
        let sample = "default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.42 metric 100\n";
        assert_eq!(
            parse_linux_default_route(sample),
            Some(LinuxDefaultRoute {
                gateway: Some("10.0.0.1".to_string()),
                interface: "eth0".to_string(),
            })
        );
        assert_eq!(parse_linux_default_route(""), None);
    }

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
    fn windows_relaunch_quoting_and_route_parsers_work() {
        assert_eq!(
            format_windows_relaunch_args(Path::new(r"C:\Users\Alice Smith\AppData\Roaming\naive-uot\"))
                .unwrap(),
            r#"--data-dir "C:\Users\Alice Smith\AppData\Roaming\naive-uot\\" --auto-start"#
        );
        assert!(quote_windows_cmdline_arg("bad\npath").is_err());
        assert_eq!(encode_wide_null("runas"), vec![114, 117, 110, 97, 115, 0]);

        assert_eq!(
            parse_windows_ps_default_route("192.168.1.1 12\r\n"),
            Some(WindowsDefaultRoute {
                gateway: "192.168.1.1".to_string(),
                ifindex: 12,
            })
        );
        assert_eq!(parse_windows_ps_default_route("0.0.0.0 0\r\n"), None);

        let route_print = "\
===========================================================================
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.42     25
          0.0.0.0          0.0.0.0       10.0.0.1       10.0.0.5        55
";
        assert_eq!(
            parse_windows_route_print_default(route_print),
            Some(WindowsDefaultRoute {
                gateway: "192.168.1.1".to_string(),
                ifindex: 0,
            })
        );
    }
}
