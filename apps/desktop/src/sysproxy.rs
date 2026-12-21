//! Cross-platform OS System Proxy configuration & clean restore (macOS / Windows / Linux).

use std::process::Command;

#[cfg(target_os = "macos")]
static MODIFIED_MAC_SERVICES: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> =
    std::sync::OnceLock::new();

pub fn enable_system_proxy(port: u16) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let services = detect_macos_target_services()?;
        if services.is_empty() {
            return Err("未找到可用的 macOS 网络服务".to_string());
        }
        let p = port.to_string();
        let mut applied = Vec::new();
        for svc in &services {
            let ok_http = Command::new("networksetup")
                .args(["-setwebproxy", svc, "127.0.0.1", &p])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let _ = Command::new("networksetup")
                .args(["-setwebproxystate", svc, "on"])
                .status();
            let ok_https = Command::new("networksetup")
                .args(["-setsecurewebproxy", svc, "127.0.0.1", &p])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxystate", svc, "on"])
                .status();
            let ok_socks = Command::new("networksetup")
                .args(["-setsocksfirewallproxy", svc, "127.0.0.1", &p])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", svc, "on"])
                .status();
            let _ = Command::new("networksetup")
                .args([
                    "-setproxybypassdomains",
                    svc,
                    "127.0.0.1",
                    "localhost",
                    "::1",
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "fe80::/10",
                    "*.local",
                ])
                .status();
            if ok_http || ok_https || ok_socks {
                applied.push(svc.clone());
            }
        }
        if applied.is_empty() {
            return Err("macOS networksetup 设置系统代理失败".to_string());
        }
        let store = MODIFIED_MAC_SERVICES.get_or_init(|| std::sync::Mutex::new(Vec::new()));
        if let Ok(mut guard) = store.lock() {
            for svc in applied {
                if !guard.contains(&svc) {
                    guard.push(svc);
                }
            }
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const NO_WIN: u32 = 0x0800_0000;
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let server = format!("127.0.0.1:{port}");
        let bypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";
        let s1 = Command::new("reg")
            .creation_flags(NO_WIN)
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
            .status()
            .map_err(|e| format!("reg add ProxyEnable failed: {e}"))?;
        let s2 = Command::new("reg")
            .creation_flags(NO_WIN)
            .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"])
            .status()
            .map_err(|e| format!("reg add ProxyServer failed: {e}"))?;
        let _ = Command::new("reg")
            .creation_flags(NO_WIN)
            .args(["add", key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", bypass, "/f"])
            .status();
        if !s1.success() || !s2.success() {
            return Err("Windows 注册表写入系统代理失败".to_string());
        }
        notify_wininet_change();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let p = port.to_string();
        let mut any_ok = false;

        // 1. GNOME / GTK desktop environments
        let gnome_ok = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "manual"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if gnome_ok {
            any_ok = true;
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "port", &p])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "host", "127.0.0.1"])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "port", &p])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "port", &p])
                .status();
            let _ = Command::new("gsettings")
                .args([
                    "set",
                    "org.gnome.system.proxy",
                    "ignore-hosts",
                    "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']",
                ])
                .status();
        }

        // 2. KDE Plasma 6 / 5 (`kwriteconfig6` / `kwriteconfig5`)
        if configure_kde_proxy(Some(port)) {
            any_ok = true;
        }

        if !any_ok {
            return Err("未检测到可用的 GNOME (gsettings) 或 KDE (kwriteconfig) 桌面代理接口".to_string());
        }
        Ok(())
    }
}

pub fn disable_system_proxy() {
    #[cfg(target_os = "macos")]
    {
        let mut services = Vec::new();
        if let Some(store) = MODIFIED_MAC_SERVICES.get() {
            if let Ok(mut guard) = store.lock() {
                services.extend(guard.drain(..));
            }
        }
        if let Ok(active) = detect_macos_target_services() {
            for svc in active {
                if !services.contains(&svc) {
                    services.push(svc);
                }
            }
        }
        if services.is_empty() {
            if let Ok(all) = list_all_enabled_macos_services() {
                services = all;
            }
        }
        for svc in &services {
            let _ = Command::new("networksetup")
                .args(["-setwebproxystate", svc, "off"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxystate", svc, "off"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", svc, "off"])
                .status();
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const NO_WIN: u32 = 0x0800_0000;
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let _ = Command::new("reg")
            .creation_flags(NO_WIN)
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
            .status();
        notify_wininet_change();
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "none"])
            .status();
        let _ = configure_kde_proxy(None);
    }
}

pub fn open_browser_url(url: &str) -> Result<(), String> {
    let u = url.trim();
    if !(u.starts_with("https://") || u.starts_with("http://"))
        || u.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("仅允许打开有效的 http(s):// 链接".to_string());
    }

    #[cfg(target_os = "macos")]
    let res = Command::new("open").arg(u).status();

    #[cfg(target_os = "windows")]
    let res = {
        use std::os::windows::process::CommandExt;
        const NO_WIN: u32 = 0x0800_0000;
        // Use rundll32 url.dll,FileProtocolHandler to avoid cmd.exe shell metacharacter parsing
        Command::new("rundll32")
            .creation_flags(NO_WIN)
            .args(["url.dll,FileProtocolHandler", u])
            .status()
    };

    #[cfg(target_os = "linux")]
    let res = Command::new("xdg-open").arg(u).status();

    res.map(|_| ()).map_err(|e| format!("failed to open URL: {e}"))
}

#[cfg(target_os = "windows")]
fn notify_wininet_change() {
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;
    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut std::ffi::c_void,
            dw_option: u32,
            lp_buffer: *mut std::ffi::c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_target_services() -> Result<Vec<String>, String> {
    // 1. Try finding the exact service backing the default route interface (e.g. en0 -> Wi-Fi)
    if let Some(iface) = detect_macos_default_iface() {
        if let Some(svc) = find_macos_service_for_device(&iface) {
            return Ok(vec![svc]);
        }
    }
    // 2. Fallback: all enabled network services
    list_all_enabled_macos_services()
}

#[cfg(target_os = "macos")]
fn detect_macos_default_iface() -> Option<String> {
    let out = Command::new("route").args(["-n", "get", "default"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let dev = rest.trim();
            if !dev.is_empty() {
                return Some(dev.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn find_macos_service_for_device(device: &str) -> Option<String> {
    let out = Command::new("networksetup")
        .arg("-listnetworkserviceorder")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut current_service: Option<String> = None;
    let needle = format!("Device: {device})");
    for line in text.lines() {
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

#[cfg(target_os = "macos")]
fn list_all_enabled_macos_services() -> Result<Vec<String>, String> {
    let out = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
        .map_err(|e| format!("networksetup failed: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut res = Vec::new();
    for line in text.lines().skip(1) {
        let svc = line.trim();
        if svc.is_empty() || svc.starts_with('*') {
            continue;
        }
        res.push(svc.to_string());
    }
    Ok(res)
}

#[cfg(target_os = "linux")]
fn configure_kde_proxy(port: Option<u16>) -> bool {
    let tool = ["kwriteconfig6", "kwriteconfig5"].into_iter().find(|bin| {
        Command::new(bin)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    });
    let Some(kwrite) = tool else {
        return false;
    };

    let run = |key: &str, val: &str| {
        Command::new(kwrite)
            .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, val])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };

    let ok = match port {
        Some(p) => {
            let http = format!("http://127.0.0.1:{p}");
            let socks = format!("socks://127.0.0.1:{p}");
            let a = run("ProxyType", "1");
            let _ = run("httpProxy", &http);
            let _ = run("httpsProxy", &http);
            let _ = run("socksProxy", &socks);
            let _ = run(
                "NoProxyFor",
                "localhost,127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
            );
            a
        }
        None => run("ProxyType", "0"),
    };

    if ok {
        let _ = Command::new("dbus-send")
            .args([
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                "string:",
            ])
            .status();
    }
    ok
}
