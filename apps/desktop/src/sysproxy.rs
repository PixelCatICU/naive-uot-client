//! Cross-platform OS System Proxy configuration & clean restore (macOS / Windows / Linux).

use std::process::Command;

pub fn enable_system_proxy(port: u16) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
            .map_err(|e| format!("networksetup failed: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let p = port.to_string();
        for line in text.lines().skip(1) {
            let svc = line.trim();
            if svc.is_empty() || svc.starts_with('*') {
                continue;
            }
            let _ = Command::new("networksetup")
                .args(["-setwebproxy", svc, "127.0.0.1", &p])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxy", svc, "127.0.0.1", &p])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxy", svc, "127.0.0.1", &p])
                .status();
            let _ = Command::new("networksetup")
                .args([
                    "-setproxybypassdomains",
                    svc,
                    "127.0.0.1",
                    "localhost",
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "*.local",
                ])
                .status();
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const NO_WIN: u32 = 0x0800_0000;
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let server = format!("127.0.0.1:{port}");
        let bypass = "localhost;127.*;10.*;172.16.*;192.168.*;<local>";
        let _ = Command::new("reg")
            .creation_flags(NO_WIN)
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
            .status();
        let _ = Command::new("reg")
            .creation_flags(NO_WIN)
            .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"])
            .status();
        let _ = Command::new("reg")
            .creation_flags(NO_WIN)
            .args(["add", key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", bypass, "/f"])
            .status();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let p = port.to_string();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "manual"])
            .status();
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
        Ok(())
    }
}

pub fn disable_system_proxy() {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines().skip(1) {
                let svc = line.trim();
                if svc.is_empty() || svc.starts_with('*') {
                    continue;
                }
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
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "none"])
            .status();
    }
}

pub fn open_browser_url(url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let res = Command::new("open").arg(url).status();
    #[cfg(target_os = "windows")]
    let res = Command::new("cmd").args(["/C", "start", "", url]).status();
    #[cfg(target_os = "linux")]
    let res = Command::new("xdg-open").arg(url).status();

    res.map(|_| ()).map_err(|e| format!("failed to open URL: {e}"))
}
