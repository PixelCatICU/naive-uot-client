//! Optional Desktop TUN adapter (macOS utun / Linux /dev/net/tun / Windows Wintun).
//! Runs only when user opts into TUN mode; default System Proxy mode requires zero elevation.

use tokio::sync::mpsc;

pub struct DesktopTunHandle {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl DesktopTunHandle {
    pub fn split(self) -> (mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        (self.rx, self.tx, self.stop_flag)
    }
}

#[cfg(target_os = "linux")]
pub fn open_desktop_tun(mtu: usize) -> Result<DesktopTunHandle, String> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| format!("打开 /dev/net/tun 失败（TUN 模式需要 root / CAP_NET_ADMIN 权限）：{e}"))?;
    let mut req = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; 22],
    };
    for (i, b) in b"naive0".iter().enumerate() {
        req.ifr_name[i] = *b as libc::c_char;
    }
    let ret = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
    if ret < 0 {
        return Err(format!(
            "TUNSETIFF 失败（请使用 sudo 或赋权 CAP_NET_ADMIN）：{}",
            std::io::Error::last_os_error()
        ));
    }

    let _ = std::process::Command::new("ip")
        .args(["link", "set", "dev", "naive0", "mtu", &mtu.to_string(), "up"])
        .status();
    let _ = std::process::Command::new("ip")
        .args(["addr", "replace", "172.19.0.1/30", "dev", "naive0"])
        .status();

    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let stop = Arc::new(AtomicBool::new(false));
    let fd = file.as_raw_fd();

    let stop_r = stop.clone();
    std::thread::spawn(move || {
        let _keep = file;
        let mut buf = vec![0u8; mtu + 128];
        while !stop_r.load(Ordering::Relaxed) {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                if in_tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                    break;
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    });

    let stop_w = stop.clone();
    std::thread::spawn(move || {
        while !stop_w.load(Ordering::Relaxed) {
            let Some(pkt) = out_rx.blocking_recv() else {
                break;
            };
            let _ = unsafe { libc::write(fd, pkt.as_ptr() as *const libc::c_void, pkt.len()) };
        }
    });

    Ok(DesktopTunHandle {
        rx: in_rx,
        tx: out_tx,
        stop_flag: stop,
    })
}

#[cfg(target_os = "macos")]
pub fn open_desktop_tun(mtu: usize) -> Result<DesktopTunHandle, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    // macOS utun requires root privileges; guide cleanly if non-root
    if unsafe { libc::geteuid() } != 0 {
        return Err("macOS TUN 虚拟网卡模式需要管理员权限（请使用 sudo 运行或切换回免提权「系统代理模式」）".to_string());
    }

    const AF_SYSTEM: libc::c_int = 32;
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;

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

    let fd = unsafe { libc::socket(AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(format!("utun socket failed: {}", std::io::Error::last_os_error()));
    }

    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    for (i, b) in b"com.apple.net.utun_control".iter().enumerate() {
        info.ctl_name[i] = *b as libc::c_char;
    }
    if unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info) } < 0 {
        unsafe { libc::close(fd) };
        return Err(format!("utun CTLIOCGINFO failed: {}", std::io::Error::last_os_error()));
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
            fd,
            &addr as *const SockaddrCtl as *const libc::sockaddr,
            std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    } < 0
    {
        unsafe { libc::close(fd) };
        return Err(format!("utun connect failed: {}", std::io::Error::last_os_error()));
    }

    // Query assigned interface name (e.g. utun5)
    let mut ifname = [0u8; 32];
    let mut len: libc::socklen_t = ifname.len() as libc::socklen_t;
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    let _ = unsafe {
        libc::getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    let name = std::ffi::CStr::from_bytes_until_nul(&ifname)
        .ok()
        .and_then(|c| c.to_str().ok())
        .unwrap_or("utun9");

    let _ = std::process::Command::new("ifconfig")
        .args([name, "inet", "172.19.0.1", "172.19.0.2", "mtu", &mtu.to_string(), "up"])
        .status();

    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let stop = Arc::new(AtomicBool::new(false));

    let stop_r = stop.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; mtu + 128];
        while !stop_r.load(Ordering::Relaxed) {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 4 {
                // Strip 4-byte macOS utun AF header
                if in_tx.blocking_send(buf[4..n as usize].to_vec()).is_err() {
                    break;
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        unsafe { libc::close(fd) };
    });

    let stop_w = stop.clone();
    std::thread::spawn(move || {
        while !stop_w.load(Ordering::Relaxed) {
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
            let _ = unsafe { libc::write(fd, framed.as_ptr() as *const libc::c_void, framed.len()) };
        }
    });

    Ok(DesktopTunHandle {
        rx: in_rx,
        tx: out_tx,
        stop_flag: stop,
    })
}

#[cfg(target_os = "windows")]
pub fn open_desktop_tun(_mtu: usize) -> Result<DesktopTunHandle, String> {
    Err("Windows TUN 模式需管理员权限并放置 wintun.dll 于程序目录；建议日常优先使用免提权「系统代理模式」。".to_string())
}
