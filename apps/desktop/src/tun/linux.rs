//! Linux TUN setup (`/dev/net/tun`), `pkexec` elevation, `table 100` policy routing
//! & `LinuxRouteCleanupGuard`, and Linux route parser.

#[cfg(target_os = "linux")]
use super::scm_rights::{
    accept_helper_and_recv_tun, bind_private_helper_listener, send_helper_error,
    send_helper_success,
};
#[cfg(target_os = "linux")]
use super::{
    format_bypass_csv, install_helper_signal_handlers, is_routable_bypass_v4,
    is_routable_bypass_v6, poll_fd, run_helper_control_loop, set_cloexec, set_nonblocking,
    validate_tun_helper_args, write_helper_reply, write_nonblocking, DesktopTunGuard,
    DesktopTunHandle, DesktopTunOpen, OwnedTunFd, TUN_MTU_MAX, TUN_MTU_MIN,
};
#[cfg(target_os = "linux")]
use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::sync::mpsc;

#[cfg(target_os = "linux")]
const LINUX_TUN_SO_MARK: u32 = 0x100;

#[cfg(target_os = "linux")]
const LINUX_TUN_TABLE: &str = "100";

// =============================================================================
// Linux Route Output Parser (cross-platform testable)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct LinuxDefaultRoute {
    gateway: Option<String>,
    interface: String,
}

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
// Linux TUN Setup, Route/Rule Cleanup Guard, Native pkexec Elevation & Helper
// =============================================================================

#[cfg(target_os = "linux")]
struct LinuxBypassRoute {
    is_v6: bool,
    cidr: String,
    gateway: Option<String>,
    interface: String,
}

#[cfg(target_os = "linux")]
pub(super) struct LinuxRouteCleanupGuard {
    tun_ifname: String,
    default_route: Option<LinuxDefaultRoute>,
    default_route_v6: Option<LinuxDefaultRoute>,
    bypass_routes: Vec<LinuxBypassRoute>,
    added_host_v4: HashSet<Ipv4Addr>,
    added_host_v6: HashSet<Ipv6Addr>,
    fakeip_route_added: bool,
    table_default_added: bool,
    suppress_rule_added: bool,
    fwmark_rule_added: bool,
    fakeip6_route_added: bool,
    table6_gua_added: bool,
    suppress6_rule_added: bool,
    fwmark6_rule_added: bool,
    cleaned: bool,
}

#[cfg(target_os = "linux")]
impl LinuxRouteCleanupGuard {
    fn new(
        tun_ifname: String,
        default_route: Option<LinuxDefaultRoute>,
        default_route_v6: Option<LinuxDefaultRoute>,
    ) -> Self {
        Self {
            tun_ifname,
            default_route,
            default_route_v6,
            bypass_routes: Vec::new(),
            added_host_v4: HashSet::new(),
            added_host_v6: HashSet::new(),
            fakeip_route_added: false,
            table_default_added: false,
            suppress_rule_added: false,
            fwmark_rule_added: false,
            fakeip6_route_added: false,
            table6_gua_added: false,
            suppress6_rule_added: false,
            fwmark6_rule_added: false,
            cleaned: false,
        }
    }

    pub(super) fn add_bypass_ips(&mut self, ips: &[IpAddr]) -> Result<(), String> {
        if self.cleaned {
            return Err("Linux TUN 路由已清理，无法增量添加绕过路由".to_string());
        }
        let v6_only = !ips.is_empty() && ips.iter().all(IpAddr::is_ipv6);
        for ip in ips {
            match *ip {
                IpAddr::V4(v4) => {
                    let Some(ref def) = self.default_route else {
                        continue;
                    };
                    if !is_routable_bypass_v4(v4) || self.added_host_v4.contains(&v4) {
                        continue;
                    }
                    let cidr = format!("{v4}/32");
                    let mut cmd = std::process::Command::new("ip");
                    cmd.args(["route", "replace", &cidr]);
                    if let Some(ref gw) = def.gateway {
                        cmd.args(["via", gw]);
                    }
                    cmd.args(["dev", &def.interface, "table", LINUX_TUN_TABLE]);
                    let output = cmd
                        .output()
                        .map_err(|e| format!("执行 ip route replace {cidr} 失败：{e}"))?;
                    if output.status.success() {
                        self.added_host_v4.insert(v4);
                        self.bypass_routes.push(LinuxBypassRoute {
                            is_v6: false,
                            cidr,
                            gateway: def.gateway.clone(),
                            interface: def.interface.clone(),
                        });
                    } else {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        let detail = stderr.trim();
                        return Err(if detail.is_empty() {
                            format!(
                                "添加 Linux 绕过路由 {cidr} 失败（退出码 {:?}）",
                                output.status.code()
                            )
                        } else {
                            format!("添加 Linux 绕过路由 {cidr} 失败：{detail}")
                        });
                    }
                }
                IpAddr::V6(v6) => {
                    let Some(ref def6) = self.default_route_v6 else {
                        continue;
                    };
                    if !is_routable_bypass_v6(v6) || self.added_host_v6.contains(&v6) {
                        continue;
                    }
                    let cidr = format!("{v6}/128");
                    let mut cmd = std::process::Command::new("ip");
                    cmd.args(["-6", "route", "replace", &cidr]);
                    if let Some(ref gw) = def6.gateway {
                        cmd.args(["via", gw]);
                    }
                    cmd.args(["dev", &def6.interface, "table", LINUX_TUN_TABLE]);
                    if let Ok(output) = cmd.output() {
                        if output.status.success() {
                            self.added_host_v6.insert(v6);
                            self.bypass_routes.push(LinuxBypassRoute {
                                is_v6: true,
                                cidr,
                                gateway: def6.gateway.clone(),
                                interface: def6.interface.clone(),
                            });
                        } else if v6_only {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            return Err(format!(
                                "添加 Linux IPv6 绕过路由 {cidr} 失败：{}",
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

        if self.fwmark6_rule_added {
            let _ = std::process::Command::new("ip")
                .args([
                    "-6",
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
        if self.suppress6_rule_added {
            let _ = std::process::Command::new("ip")
                .args([
                    "-6",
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
        if self.table6_gua_added {
            let _ = std::process::Command::new("ip")
                .args([
                    "-6",
                    "route",
                    "del",
                    "2000::/3",
                    "dev",
                    &self.tun_ifname,
                    "table",
                    LINUX_TUN_TABLE,
                ])
                .status();
        }
        if self.fakeip6_route_added {
            let _ = std::process::Command::new("ip")
                .args(["-6", "route", "del", "fc00::/18", "dev", &self.tun_ifname])
                .status();
        }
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
            if r.is_v6 {
                cmd.arg("-6");
            }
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
fn detect_linux_default_route_v6() -> Option<LinuxDefaultRoute> {
    let out = std::process::Command::new("ip")
        .args(["-6", "route", "show", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_linux_default_route(&text).filter(|r| r.interface != "naive0")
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
    if let Some(ref def) = default_route {
        if def.interface.starts_with("tun")
            || def.interface.starts_with("tap")
            || def.interface.starts_with("utun")
            || def.interface == "naive0"
        {
            return Err(format!(
                "检测到其他 VPN / TUN 虚拟网卡（{}）正在接管系统路由；请先关闭其他 VPN 再开启 TUN 模式，或改用「系统代理模式」",
                def.interface
            ));
        }
    }
    let default_route_v6 = detect_linux_default_route_v6();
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

    let mut cleanup = LinuxRouteCleanupGuard::new(ifname.clone(), default_route, default_route_v6);

    // 1. Bypass host routes FIRST directly inside table 100 (so processes like `naive`
    //    without SO_MARK=0x100 match specific /32 physical routes before `default dev naive0`).
    if let Err(e) = cleanup.add_bypass_ips(bypass_ips) {
        unsafe { libc::close(raw_fd) };
        return Err(e);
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

    // 3. Best-effort IPv6 Global Unicast (`2000::/3`) + FakeIPv6 (`fc00::/18`) policy routing in table 100
    //    so dual-stack Linux networks never leak real ISP IPv6 while preserving `fe80::/10` LAN NDP.
    if std::process::Command::new("ip")
        .args(["-6", "route", "replace", "fc00::/18", "dev", &ifname])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        cleanup.fakeip6_route_added = true;
    }
    if std::process::Command::new("ip")
        .args([
            "-6",
            "route",
            "replace",
            "2000::/3",
            "dev",
            &ifname,
            "table",
            LINUX_TUN_TABLE,
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        cleanup.table6_gua_added = true;
        if std::process::Command::new("ip")
            .args([
                "-6",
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
            cleanup.suppress6_rule_added = true;
        }
        if std::process::Command::new("ip")
            .args([
                "-6",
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
            .unwrap_or(false)
        {
            cleanup.fwmark6_rule_added = true;
        }
    }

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
            helper_ctrl: Mutex::new(helper_ctrl),
            direct_cleanup: direct_cleanup.map(|g| Arc::new(Mutex::new(g))),
        },
        outbound_ifindex: 0,
        so_mark: LINUX_TUN_SO_MARK,
    }
}

#[cfg(target_os = "linux")]
pub(super) fn open_desktop_tun(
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

    run_helper_control_loop(&mut stream, |ips| setup.cleanup.add_bypass_ips(ips));

    setup.cleanup.cleanup();
    write_helper_reply(&mut stream, b"OK\n");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
