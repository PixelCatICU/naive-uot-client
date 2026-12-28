//! macOS TUN setup (`utun` kernel control socket), `osascript` AppleScript elevation,
//! route/DNS setup & `MacosRouteCleanupGuard`, and macOS route/DNS parsers.

use std::net::IpAddr;

#[cfg(target_os = "macos")]
use super::scm_rights::{
    accept_helper_and_recv_tun, bind_private_helper_listener, send_helper_error,
    send_helper_success,
};
#[cfg(target_os = "macos")]
use super::{
    format_bypass_csv, install_helper_signal_handlers, is_routable_bypass_v4,
    is_routable_bypass_v6, poll_fd, run_helper_control_loop, set_cloexec, set_nonblocking,
    validate_tun_helper_args, write_helper_reply, write_nonblocking, DesktopTunGuard,
    DesktopTunHandle, DesktopTunOpen, OwnedTunFd, TUN_MTU_MAX, TUN_MTU_MIN,
};
#[cfg(target_os = "macos")]
use std::collections::HashSet;
#[cfg(target_os = "macos")]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "macos")]
use std::os::unix::net::UnixStream;
#[cfg(target_os = "macos")]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "macos")]
use std::time::Duration;
#[cfg(target_os = "macos")]
use tokio::sync::mpsc;

// =============================================================================
// macOS Route & DNS Output Parsers (cross-platform testable)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct MacosDefaultRoute {
    gateway: Option<String>,
    interface: String,
}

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

fn is_conflicting_macos_vpn_iface(iface: &str) -> bool {
    iface.starts_with("utun")
        || iface.starts_with("ipsec")
        || iface.starts_with("tun")
        || iface.starts_with("tap")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MacosSavedDns {
    Empty,
    Servers(Vec<String>),
}

fn parse_macos_dns_servers(output: &str) -> MacosSavedDns {
    let trimmed = output.trim();
    if trimmed.is_empty() || trimmed.contains("There aren't any DNS Servers") {
        return MacosSavedDns::Empty;
    }
    let servers: Vec<String> = trimmed
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && line.parse::<IpAddr>().is_ok()
                && *line != "172.19.0.2"
                && !line.eq_ignore_ascii_case("fdfe:dcba:9876::2")
        })
        .map(ToString::to_string)
        .collect();
    // Guard against restoring our own stale TUN DNS IP after a sudden crash/power loss.
    if servers.is_empty() {
        MacosSavedDns::Empty
    } else {
        MacosSavedDns::Servers(servers)
    }
}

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

// =============================================================================
// macOS TUN Setup, Route/DNS Cleanup Guard, Native osascript Elevation & Helper
// =============================================================================

#[cfg(target_os = "macos")]
enum MacosAddedRoute {
    HostV4(String),
    HostV6(String),
    NetV4(String),
    NetV6(String),
}

#[cfg(target_os = "macos")]
pub(super) struct MacosRouteCleanupGuard {
    utun_ifname: String,
    orig_gateway_v4: Option<String>,
    orig_gateway_v6: Option<String>,
    orig_iface: String,
    added_routes: Vec<MacosAddedRoute>,
    added_host_v4: HashSet<Ipv4Addr>,
    added_host_v6: HashSet<Ipv6Addr>,
    service_name: Option<String>,
    saved_dns: MacosSavedDns,
    dns_modified: bool,
    cleaned: bool,
}

#[cfg(target_os = "macos")]
impl MacosRouteCleanupGuard {
    fn new(
        utun_ifname: String,
        orig_gateway_v4: Option<String>,
        orig_gateway_v6: Option<String>,
        orig_iface: String,
        service_name: Option<String>,
        saved_dns: MacosSavedDns,
    ) -> Self {
        Self {
            utun_ifname,
            orig_gateway_v4,
            orig_gateway_v6,
            orig_iface,
            added_routes: Vec::new(),
            added_host_v4: HashSet::new(),
            added_host_v6: HashSet::new(),
            service_name,
            saved_dns,
            dns_modified: false,
            cleaned: false,
        }
    }

    pub(super) fn add_bypass_ips(&mut self, ips: &[IpAddr]) -> Result<(), String> {
        if self.cleaned {
            return Err("macOS TUN 路由已清理，无法增量添加绕过路由".to_string());
        }
        let v6_only = !ips.is_empty() && ips.iter().all(IpAddr::is_ipv6);
        for ip in ips {
            match *ip {
                IpAddr::V4(v4) => {
                    if !is_routable_bypass_v4(v4) || self.added_host_v4.contains(&v4) {
                        continue;
                    }
                    let ip_str = v4.to_string();
                    let output = if let Some(ref gw) = self.orig_gateway_v4 {
                        std::process::Command::new("route")
                            .args(["-n", "add", "-host", &ip_str, gw])
                            .output()
                    } else {
                        std::process::Command::new("route")
                            .args(["-n", "add", "-host", &ip_str, "-interface", &self.orig_iface])
                            .output()
                    }
                    .map_err(|e| format!("执行 route -n add -host {ip_str} 失败：{e}"))?;

                    if output.status.success() {
                        self.added_host_v4.insert(v4);
                        self.added_routes.push(MacosAddedRoute::HostV4(ip_str));
                    } else {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if stderr.contains("File exists") {
                            self.added_host_v4.insert(v4);
                        } else {
                            let detail = stderr.trim();
                            return Err(if detail.is_empty() {
                                format!(
                                    "添加 macOS 绕过路由 {ip_str} 失败（退出码 {:?}）",
                                    output.status.code()
                                )
                            } else {
                                format!("添加 macOS 绕过路由 {ip_str} 失败：{detail}")
                            });
                        }
                    }
                }
                IpAddr::V6(v6) => {
                    if !is_routable_bypass_v6(v6) || self.added_host_v6.contains(&v6) {
                        continue;
                    }
                    let Some(ref gw6) = self.orig_gateway_v6 else {
                        // Host has no physical IPv6 default router; never install on-link `-interface` IPv6 host route.
                        continue;
                    };
                    let ip_str = v6.to_string();
                    if let Ok(output) = std::process::Command::new("route")
                        .args(["-n", "add", "-inet6", "-host", &ip_str, gw6])
                        .output()
                    {
                        if output.status.success() {
                            self.added_host_v6.insert(v6);
                            self.added_routes.push(MacosAddedRoute::HostV6(ip_str));
                        } else if String::from_utf8_lossy(&output.stderr).contains("File exists") {
                            self.added_host_v6.insert(v6);
                        } else if v6_only {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            return Err(format!(
                                "添加 macOS IPv6 绕过路由 {ip_str} 失败：{}",
                                stderr.trim()
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn cleanup(&mut self) {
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
                MacosAddedRoute::HostV6(ip) => {
                    let _ = std::process::Command::new("route")
                        .args(["-n", "delete", "-inet6", "-host", ip])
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
    let route = parse_macos_default_route(&text)
        .ok_or_else(|| "未检测到 macOS 默认路由（请确认网络已连接）".to_string())?;
    if is_conflicting_macos_vpn_iface(&route.interface) {
        return Err(format!(
            "检测到其他 VPN / TUN 虚拟网卡（{}，如 Shadowrocket / Clash）正在接管系统路由；请先关闭其他 VPN 再开启 TUN 模式，或切换为「系统代理 (免提权)」模式",
            route.interface
        ));
    }
    Ok(route)
}

#[cfg(target_os = "macos")]
fn detect_macos_default_gateway_v6() -> Option<String> {
    let out = std::process::Command::new("route")
        .args(["-n", "get", "-inet6", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_macos_default_route(&text)?;
    if is_conflicting_macos_vpn_iface(&parsed.interface) {
        return None;
    }
    parsed.gateway.filter(|g| !g.is_empty() && !g.starts_with("link#"))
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

    // 1. Capture current default IPv4/IPv6 routes, network service, and DNS before modifying anything.
    let default_route = detect_macos_default_route()?;
    let gw_v6 = detect_macos_default_gateway_v6();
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
    let gw_v4 = default_route
        .gateway
        .as_deref()
        .filter(|g| g.parse::<Ipv4Addr>().is_ok())
        .map(ToString::to_string);
    let mut cleanup = MacosRouteCleanupGuard::new(
        ifname.clone(),
        gw_v4,
        gw_v6,
        default_route.interface.clone(),
        service_name.clone(),
        saved_dns,
    );

    // 5a. Host bypass routes FIRST (strict anti-loop ordering for both IPv4 and physical-gateway IPv6).
    if let Err(e) = cleanup.add_bypass_ips(bypass_ips) {
        unsafe { libc::close(raw_fd) };
        return Err(e);
    }

    // 5b. Split-default IPv4 routes + FakeIPv4 route + Global Unicast IPv6 (`2000::/3`) + FakeIPv6 (`fc00::/18`).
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
    for cidr6 in ["2000::/3", "fc00::/18"] {
        if std::process::Command::new("route")
            .args(["-n", "add", "-inet6", "-net", cidr6, "-interface", &ifname])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            cleanup
                .added_routes
                .push(MacosAddedRoute::NetV6(cidr6.to_string()));
        }
    }

    // 5c. Point macOS system DNS (IPv4 + IPv6) for the active network service to the TUN Split-DNS listener.
    if let Some(ref svc) = service_name {
        let ok = std::process::Command::new("networksetup")
            .args(["-setdnsservers", svc, "172.19.0.2", "fdfe:dcba:9876::2"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            || std::process::Command::new("networksetup")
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
            let ready = poll_fd(fd_r.raw(), libc::POLLIN, 250);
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
            helper_ctrl: Mutex::new(helper_ctrl),
            direct_cleanup: direct_cleanup.map(|g| Arc::new(Mutex::new(g))),
        },
        outbound_ifindex,
        so_mark: 0,
    }
}

#[cfg(target_os = "macos")]
pub(super) fn open_desktop_tun(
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
pub(super) fn run_tun_helper_cli(args: &[String]) -> i32 {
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

    run_helper_control_loop(&mut stream, |ips| setup.cleanup.add_bypass_ips(ips));

    // Deterministically restore original DNS & delete all added routes BEFORE sending "OK\n".
    setup.cleanup.cleanup();
    write_helper_reply(&mut stream, b"OK\n");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_macos_dns_servers_handles_empty_and_multiline_lists() {
        assert_eq!(
            parse_macos_dns_servers("There aren't any DNS Servers set on Wi-Fi.\n"),
            MacosSavedDns::Empty
        );
        assert_eq!(parse_macos_dns_servers("   \n"), MacosSavedDns::Empty);
        assert_eq!(
            parse_macos_dns_servers("172.19.0.2\nfdfe:dcba:9876::2\n"),
            MacosSavedDns::Empty
        );
        assert!(is_conflicting_macos_vpn_iface("utun4"));
        assert!(is_conflicting_macos_vpn_iface("ipsec0"));
        assert!(!is_conflicting_macos_vpn_iface("en0"));
        assert!(!is_conflicting_macos_vpn_iface("ppp0"));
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
        assert_eq!(
            parse_macos_default_route("route: writing to routing socket: not in table"),
            None
        );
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
}
