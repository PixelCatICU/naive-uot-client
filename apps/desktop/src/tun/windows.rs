//! Windows UAC elevation, dynamic Wintun 0.14.1 FFI, `netsh`/route setup
//! & `WindowsRouteCleanupGuard`, and cross-platform Windows quoting/route parsers.

use std::path::Path;

#[cfg(target_os = "windows")]
use super::{
    is_routable_bypass_v4, is_routable_bypass_v6, DesktopTunGuard, DesktopTunHandle,
    DesktopTunOpen, TUN_MTU_MAX, TUN_MTU_MIN,
};
#[cfg(target_os = "windows")]
use std::collections::HashSet;
#[cfg(target_os = "windows")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "windows")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "windows")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "windows")]
use tokio::sync::mpsc;

// =============================================================================
// Windows Quoting & Route Parsers (cross-platform testable)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsDefaultRoute {
    gateway: String,
    ifindex: u32,
}

fn encode_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Escape a single argument for Win32 `CommandLineToArgvW` / CRT command-line parsing.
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

fn format_windows_relaunch_args(data_dir: &Path) -> Result<String, String> {
    let dir_str = data_dir
        .to_str()
        .ok_or_else(|| "数据目录路径包含非法 UTF-8 字符".to_string())?;
    let quoted_dir = quote_windows_cmdline_arg(dir_str)?;
    Ok(format!("--data-dir {quoted_dir} --auto-start"))
}

fn parse_windows_ps_default_route(output: &str) -> Option<WindowsDefaultRoute> {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(gw) = parts.next() else { continue };
        let Some(idx_str) = parts.next() else { continue };
        let Ok(gw_ip) = gw.parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        if gw_ip.is_unspecified() || gw_ip.is_loopback() || gw_ip == std::net::Ipv4Addr::new(172, 19, 0, 2) {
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

fn parse_windows_ps_default_route_v6(output: &str) -> Option<WindowsDefaultRoute> {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(gw) = parts.next() else { continue };
        let Some(idx_str) = parts.next() else { continue };
        let gw_clean = gw.split('%').next().unwrap_or(gw);
        let Ok(gw_ip) = gw_clean.parse::<std::net::Ipv6Addr>() else {
            continue;
        };
        if gw_ip.is_unspecified()
            || gw_ip.is_loopback()
            || gw_ip == std::net::Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2)
        {
            continue;
        }
        let Ok(ifindex) = idx_str.parse::<u32>() else {
            continue;
        };
        if ifindex != 0 {
            return Some(WindowsDefaultRoute {
                gateway: gw_clean.to_string(),
                ifindex,
            });
        }
    }
    None
}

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

// =============================================================================
// Windows UAC Elevation + Wintun Native TUN Adapter
// =============================================================================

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
    fn CreateEventW(
        lp_event_attributes: *mut std::ffi::c_void,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> *mut std::ffi::c_void;
    fn SetEvent(h_event: *mut std::ffi::c_void) -> i32;
    fn WaitForMultipleObjects(
        n_count: u32,
        lp_handles: *const *mut std::ffi::c_void,
        b_wait_all: i32,
        dw_milliseconds: u32,
    ) -> u32;
}

#[cfg(target_os = "windows")]
pub(super) struct WinStopEvent(*mut std::ffi::c_void);

#[cfg(target_os = "windows")]
unsafe impl Send for WinStopEvent {}
#[cfg(target_os = "windows")]
unsafe impl Sync for WinStopEvent {}

#[cfg(target_os = "windows")]
impl WinStopEvent {
    fn new() -> Option<Self> {
        let h = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        if h.is_null() {
            None
        } else {
            Some(Self(h))
        }
    }

    pub(super) fn signal(&self) {
        if !self.0.is_null() {
            unsafe {
                let _ = SetEvent(self.0);
            }
        }
    }

    fn raw(&self) -> *mut std::ffi::c_void {
        self.0
    }
}

#[cfg(target_os = "windows")]
impl Drop for WinStopEvent {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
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
            .and_then(|p| p.parent().map(|d| d.join("wintun.dll")))
            .ok_or_else(|| "无法定位当前可执行文件目录以加载 wintun.dll".to_string())?;
        let dll_str = exe_dll
            .to_str()
            .ok_or_else(|| "wintun.dll 路径包含非法 UTF-8 字符".to_string())?;
        let w = encode_wide_null(dll_str);
        let lib = unsafe { LoadLibraryW(w.as_ptr()) };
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
enum WindowsAddedRoute {
    V4 {
        dest: String,
        mask: String,
        gateway: String,
    },
    V6 {
        prefix: String,
        interface: String,
        nexthop: Option<String>,
    },
}

#[cfg(target_os = "windows")]
pub(super) struct WindowsRouteCleanupGuard {
    default_route: WindowsDefaultRoute,
    default_route_v6: Option<Option<WindowsDefaultRoute>>,
    added_routes: Vec<WindowsAddedRoute>,
    added_host_v4: HashSet<Ipv4Addr>,
    added_host_v6: HashSet<Ipv6Addr>,
    cleaned: bool,
}

#[cfg(target_os = "windows")]
impl WindowsRouteCleanupGuard {
    fn new(default_route: WindowsDefaultRoute) -> Self {
        Self {
            default_route,
            default_route_v6: None,
            added_routes: Vec::new(),
            added_host_v4: HashSet::new(),
            added_host_v6: HashSet::new(),
            cleaned: false,
        }
    }

    pub(super) fn add_bypass_ips(&mut self, ips: &[IpAddr]) -> Result<(), String> {
        use std::os::windows::process::CommandExt;

        if self.cleaned {
            return Err("Windows TUN 路由已清理，无法增量添加绕过路由".to_string());
        }
        let v6_only = !ips.is_empty() && ips.iter().all(IpAddr::is_ipv6);
        for ip in ips {
            match *ip {
                IpAddr::V4(v4) => {
                    if !is_routable_bypass_v4(v4) || self.added_host_v4.contains(&v4) {
                        continue;
                    }
                    let ip_str = v4.to_string();
                    let mut cmd = std::process::Command::new("route");
                    cmd.creation_flags(CREATE_NO_WINDOW);
                    cmd.args([
                        "add",
                        &ip_str,
                        "mask",
                        "255.255.255.255",
                        &self.default_route.gateway,
                        "metric",
                        "1",
                    ]);
                    if self.default_route.ifindex != 0 {
                        cmd.args(["IF", &self.default_route.ifindex.to_string()]);
                    }
                    let output = cmd
                        .output()
                        .map_err(|e| format!("执行 route add {ip_str} 失败：{e}"))?;
                    if output.status.success() {
                        self.added_host_v4.insert(v4);
                        self.added_routes.push(WindowsAddedRoute::V4 {
                            dest: ip_str,
                            mask: "255.255.255.255".to_string(),
                            gateway: self.default_route.gateway.clone(),
                        });
                    } else {
                        let mut change_cmd = std::process::Command::new("route");
                        change_cmd.creation_flags(CREATE_NO_WINDOW);
                        change_cmd.args([
                            "change",
                            &ip_str,
                            "mask",
                            "255.255.255.255",
                            &self.default_route.gateway,
                            "metric",
                            "1",
                        ]);
                        if self.default_route.ifindex != 0 {
                            change_cmd.args(["IF", &self.default_route.ifindex.to_string()]);
                        }
                        let change_out = change_cmd
                            .output()
                            .map_err(|e| format!("执行 route change {ip_str} 失败：{e}"))?;
                        if change_out.status.success() {
                            self.added_host_v4.insert(v4);
                        } else {
                            let stderr = String::from_utf8_lossy(&change_out.stderr);
                            let stdout = String::from_utf8_lossy(&change_out.stdout);
                            let detail = if !stderr.trim().is_empty() {
                                stderr.trim()
                            } else {
                                stdout.trim()
                            };
                            return Err(if detail.is_empty() {
                                format!("添加 Windows 绕过路由 {ip_str} 失败")
                            } else {
                                format!("添加 Windows 绕过路由 {ip_str} 失败：{detail}")
                            });
                        }
                    }
                }
                IpAddr::V6(v6) => {
                    if !is_routable_bypass_v6(v6) || self.added_host_v6.contains(&v6) {
                        continue;
                    }
                    let def6 = self
                        .default_route_v6
                        .get_or_insert_with(detect_windows_default_route_v6);
                    let Some(ref route6) = *def6 else {
                        // Host has no physical IPv6 default gateway; nothing to bypass over IPv6.
                        continue;
                    };
                    let prefix = format!("{v6}/128");
                    let iface_arg = route6.ifindex.to_string();
                    let out = std::process::Command::new("netsh")
                        .creation_flags(CREATE_NO_WINDOW)
                        .args([
                            "interface",
                            "ipv6",
                            "add",
                            "route",
                            &format!("prefix={prefix}"),
                            &format!("interface={iface_arg}"),
                            &format!("nexthop={}", route6.gateway),
                            "metric=1",
                            "store=active",
                        ])
                        .output();
                    match out {
                        Ok(o) if o.status.success() => {
                            self.added_host_v6.insert(v6);
                            self.added_routes.push(WindowsAddedRoute::V6 {
                                prefix,
                                interface: iface_arg,
                                nexthop: Some(route6.gateway.clone()),
                            });
                        }
                        _ if v6_only => {
                            return Err(format!("添加 Windows IPv6 绕过路由 {prefix} 失败"));
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn cleanup(&mut self) {
        use std::os::windows::process::CommandExt;

        if self.cleaned {
            return;
        }
        self.cleaned = true;
        for r in self.added_routes.iter().rev() {
            match r {
                WindowsAddedRoute::V4 {
                    dest,
                    mask,
                    gateway,
                } => {
                    let _ = std::process::Command::new("route")
                        .creation_flags(CREATE_NO_WINDOW)
                        .args(["delete", dest, "mask", mask, gateway])
                        .status();
                }
                WindowsAddedRoute::V6 {
                    prefix,
                    interface,
                    nexthop,
                } => {
                    let mut cmd = std::process::Command::new("netsh");
                    cmd.creation_flags(CREATE_NO_WINDOW).args([
                        "interface",
                        "ipv6",
                        "delete",
                        "route",
                        &format!("prefix={prefix}"),
                        &format!("interface={interface}"),
                    ]);
                    if let Some(ref nh) = nexthop {
                        cmd.arg(format!("nexthop={nh}"));
                    }
                    cmd.arg("store=active");
                    let _ = cmd.status();
                }
            }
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
#[allow(dead_code)]
#[repr(C)]
struct MibIpForwardRow {
    dw_forward_dest: u32,
    dw_forward_mask: u32,
    dw_forward_policy: u32,
    dw_forward_next_hop: u32,
    dw_forward_if_index: u32,
    dw_forward_type: u32,
    dw_forward_proto: u32,
    dw_forward_age: u32,
    dw_forward_next_hop_as: u32,
    dw_forward_metric1: u32,
    dw_forward_metric2: u32,
    dw_forward_metric3: u32,
    dw_forward_metric4: u32,
    dw_forward_metric5: u32,
}

#[cfg(target_os = "windows")]
#[link(name = "iphlpapi")]
extern "system" {
    fn GetBestRoute(
        dw_dest_addr: u32,
        dw_source_addr: u32,
        p_best_route: *mut MibIpForwardRow,
    ) -> u32;
}

#[cfg(target_os = "windows")]
fn detect_windows_default_route_iphlpapi() -> Option<WindowsDefaultRoute> {
    // Query the Windows kernel routing table for public IP 1.1.1.1 (exact NIC + NextHop, <0.1ms,
    // zero PowerShell overhead, immune to Docker/WSL on-link virtual routes).
    let dst_be = u32::from_ne_bytes([1, 1, 1, 1]);
    let mut row: MibIpForwardRow = unsafe { std::mem::zeroed() };
    let rc = unsafe { GetBestRoute(dst_be, 0, &mut row) };
    if rc != 0 || row.dw_forward_if_index == 0 {
        return None;
    }
    let gw = Ipv4Addr::from(row.dw_forward_next_hop.to_ne_bytes());
    if gw.is_unspecified() || gw.is_loopback() || gw == Ipv4Addr::new(172, 19, 0, 2) {
        return None;
    }
    Some(WindowsDefaultRoute {
        gateway: gw.to_string(),
        ifindex: row.dw_forward_if_index,
    })
}

#[cfg(target_os = "windows")]
fn detect_windows_default_route() -> Result<WindowsDefaultRoute, String> {
    use std::os::windows::process::CommandExt;

    if let Some(route) = detect_windows_default_route_iphlpapi() {
        return Ok(route);
    }

    if let Ok(out) = std::process::Command::new("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne 'NaiveProxyUoT' } | Sort-Object -Property { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1 | ForEach-Object { \"$($_.NextHop) $($_.InterfaceIndex)\" }",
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
    let fallback = parse_windows_route_print_default(&text)
        .ok_or_else(|| "未检测到 Windows 默认网关，无法启动 TUN 模式".to_string())?;
    if fallback.ifindex == 0 {
        return Err("未能获取物理网卡接口索引 (ifIndex=0)，为防止 TUN 回环已中止启动".to_string());
    }
    Ok(fallback)
}

#[cfg(target_os = "windows")]
fn detect_windows_default_route_v6() -> Option<WindowsDefaultRoute> {
    use std::os::windows::process::CommandExt;

    let out = std::process::Command::new("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetRoute -DestinationPrefix '::/0' -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '::' -and $_.InterfaceAlias -ne 'NaiveProxyUoT' } | Sort-Object -Property { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1 | ForEach-Object { \"$($_.NextHop) $($_.InterfaceIndex)\" }",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_windows_ps_default_route_v6(&text)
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
pub(super) fn open_desktop_tun(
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
            "interface",
            WINTUN_ADAPTER_NAME,
            "metric=1",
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
    let _ = std::process::Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv6",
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
            "ipv6",
            "set",
            "interface",
            WINTUN_ADAPTER_NAME,
            "metric=1",
            "store=active",
        ])
        .status();
    let _ = std::process::Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv6",
            "set",
            "dnsservers",
            "name=NaiveProxyUoT",
            "source=static",
            "address=fdfe:dcba:9876::2",
            "register=none",
            "validate=no",
        ])
        .status();

    let tun_ifindex = detect_windows_wintun_ifindex();
    let mut cleanup = WindowsRouteCleanupGuard::new(default_route.clone());

    // 5a. Host bypass routes FIRST (strict anti-loop ordering).
    cleanup.add_bypass_ips(bypass_ips)?;

    // 5b. Split-default IPv4 routes + FakeIPv4 route via 172.19.0.2 metric 1.
    for (dest, mask, required) in [
        ("0.0.0.0", "128.0.0.0", true),
        ("128.0.0.0", "128.0.0.0", true),
        ("198.18.0.0", "255.254.0.0", false),
    ] {
        let mut cmd = std::process::Command::new("route");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.args(["add", dest, "mask", mask, "172.19.0.2", "metric", "1"]);
        if let Some(idx) = tun_ifindex {
            cmd.args(["IF", &idx.to_string()]);
        }
        let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
        if ok {
            cleanup.added_routes.push(WindowsAddedRoute::V4 {
                dest: dest.to_string(),
                mask: mask.to_string(),
                gateway: "172.19.0.2".to_string(),
            });
        } else if required {
            return Err(format!("添加 Windows Wintun 路由 {dest}/{mask} 失败"));
        }
    }

    // 5c. Global Unicast IPv6 (`2000::/3`) + FakeIPv6 (`fc00::/18`) routes on Wintun so dual-stack
    // ISP networks (e.g. China Telecom/Unicom/Mobile `240e:`/`2408:`/`2409:`) NEVER leak real IPv6
    // outside TUN while preserving LAN `fe80::/10` NDP and `::1/128` loopback untouched.
    let tun_v6_iface = tun_ifindex
        .map(|i| i.to_string())
        .unwrap_or_else(|| WINTUN_ADAPTER_NAME.to_string());
    for prefix in ["2000::/3", "fc00::/18"] {
        let onlink_ok = std::process::Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "interface",
                "ipv6",
                "add",
                "route",
                &format!("prefix={prefix}"),
                &format!("interface={tun_v6_iface}"),
                "metric=1",
                "store=active",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if onlink_ok {
            cleanup.added_routes.push(WindowsAddedRoute::V6 {
                prefix: prefix.to_string(),
                interface: tun_v6_iface.clone(),
                nexthop: None,
            });
        } else {
            let gw_ok = std::process::Command::new("netsh")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "interface",
                    "ipv6",
                    "add",
                    "route",
                    &format!("prefix={prefix}"),
                    &format!("interface={tun_v6_iface}"),
                    "nexthop=fdfe:dcba:9876::2",
                    "metric=1",
                    "store=active",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if gw_ok {
                cleanup.added_routes.push(WindowsAddedRoute::V6 {
                    prefix: prefix.to_string(),
                    interface: tun_v6_iface.clone(),
                    nexthop: Some("fdfe:dcba:9876::2".to_string()),
                });
            }
        }
    }

    // 6. Spawn Wintun packet reader & writer threads.
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_event = WinStopEvent::new().map(Arc::new);

    let rt_r = runtime.clone();
    let stop_r = stop.clone();
    let stop_ev_r = stop_event.clone();
    let reader_join = std::thread::spawn(move || {
        const INFINITE: u32 = 0xFFFF_FFFF;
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
                    if let Some(ref stop_ev) = stop_ev_r {
                        // True 0 Hz idle sleep: kernel wakes immediately on packet arrival OR stop signal.
                        let handles = [read_event, stop_ev.raw()];
                        unsafe {
                            let _ = WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE);
                        }
                    } else {
                        let handles = [read_event];
                        unsafe {
                            let _ = WaitForMultipleObjects(1, handles.as_ptr(), 0, 500);
                        }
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
            direct_cleanup: Some(Arc::new(Mutex::new(cleanup))),
            stop_event,
        },
        outbound_ifindex: default_route.ifindex,
        so_mark: 0,
    }))
}

#[cfg(target_os = "windows")]
pub(super) fn run_tun_helper_cli(_args: &[String]) -> i32 {
    eprintln!("--tun-helper is only supported on macOS and Linux");
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_relaunch_quoting_and_route_parsers_work() {
        assert_eq!(
            format_windows_relaunch_args(Path::new(
                r"C:\Users\Alice Smith\AppData\Roaming\naive-uot\"
            ))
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
        assert_eq!(
            parse_windows_ps_default_route_v6("fe80::1%12 12\r\n"),
            Some(WindowsDefaultRoute {
                gateway: "fe80::1".to_string(),
                ifindex: 12,
            })
        );
        assert_eq!(parse_windows_ps_default_route_v6(":: 0\r\n"), None);
        assert_eq!(
            parse_windows_ps_default_route_v6("fdfe:dcba:9876::2 44\r\n"),
            None
        );
    }
}
