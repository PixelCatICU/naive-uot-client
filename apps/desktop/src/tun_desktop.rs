//! Optional Desktop TUN adapter (macOS utun / Linux /dev/net/tun / Windows Wintun).
//! Runs only when user opts into TUN mode; default System Proxy mode requires zero elevation.
//! Uses `O_NONBLOCK` + `poll(2)` + shared `Arc<OwnedTunFd>` so teardown exits cleanly without hanging
//! or closing an FD still in use by the writer thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio::sync::mpsc;

pub struct DesktopTunGuard {
    stop_flag: Arc<AtomicBool>,
    reader_join: Option<JoinHandle<()>>,
    writer_join: Option<JoinHandle<()>>,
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
    }
}

impl Drop for DesktopTunGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
    }
}

pub struct DesktopTunHandle {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub guard: DesktopTunGuard,
}

impl DesktopTunHandle {
    pub fn split(self) -> (mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>, DesktopTunGuard) {
        (self.rx, self.tx, self.guard)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct OwnedTunFd {
    fd: libc::c_int,
    ifname: String,
    route_added: bool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl OwnedTunFd {
    fn raw(&self) -> libc::c_int {
        self.fd
    }
}

#[cfg(target_os = "linux")]
impl Drop for OwnedTunFd {
    fn drop(&mut self) {
        if self.route_added {
            let _ = std::process::Command::new("ip")
                .args(["route", "del", "198.18.0.0/15", "dev", &self.ifname])
                .status();
        }
        let _ = std::process::Command::new("ip")
            .args(["link", "set", "dev", &self.ifname, "down"])
            .status();
        unsafe {
            libc::close(self.fd);
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for OwnedTunFd {
    fn drop(&mut self) {
        if self.route_added {
            let _ = std::process::Command::new("route")
                .args(["-n", "delete", "-net", "198.18.0.0/15", "-interface", &self.ifname])
                .status();
        }
        unsafe {
            libc::close(self.fd);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn set_nonblocking(fd: libc::c_int) -> Result<(), String> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!("fcntl(F_GETFL) failed: {}", std::io::Error::last_os_error()));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(format!("fcntl(F_SETFL) failed: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn poll_fd(fd: libc::c_int, events: libc::c_short, timeout_ms: libc::c_int) -> libc::c_int {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    unsafe { libc::poll(&mut pfd, 1, timeout_ms) }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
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

#[cfg(target_os = "linux")]
pub fn open_desktop_tun(mtu: usize) -> Result<DesktopTunHandle, String> {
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

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| format!("打开 /dev/net/tun 失败（TUN 模式需要 root / CAP_NET_ADMIN 权限）：{e}"))?;
    let raw_fd = file.into_raw_fd();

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

    if let Err(e) = set_nonblocking(raw_fd) {
        unsafe { libc::close(raw_fd) };
        return Err(e);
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
        return Err("配置 Linux TUN 接口 naive0 地址失败（请确认具备 CAP_NET_ADMIN 权限）".to_string());
    }
    let _ = std::process::Command::new("ip")
        .args(["-6", "addr", "replace", "fdfe:dcba:9876::1/126", "dev", &ifname])
        .status();
    let route_added = std::process::Command::new("ip")
        .args(["route", "replace", "198.18.0.0/15", "dev", &ifname])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let shared_fd = Arc::new(OwnedTunFd {
        fd: raw_fd,
        ifname,
        route_added,
    });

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

    Ok(DesktopTunHandle {
        rx: in_rx,
        tx: out_tx,
        guard: DesktopTunGuard {
            stop_flag: stop,
            reader_join: Some(reader_join),
            writer_join: Some(writer_join),
        },
    })
}

#[cfg(target_os = "macos")]
pub fn open_desktop_tun(mtu: usize) -> Result<DesktopTunHandle, String> {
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

    let raw_fd = unsafe { libc::socket(AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if raw_fd < 0 {
        return Err(format!("utun socket failed: {}", std::io::Error::last_os_error()));
    }

    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    for (i, b) in b"com.apple.net.utun_control".iter().enumerate() {
        info.ctl_name[i] = *b as libc::c_char;
    }
    if unsafe { libc::ioctl(raw_fd, CTLIOCGINFO, &mut info) } < 0 {
        unsafe { libc::close(raw_fd) };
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
            raw_fd,
            &addr as *const SockaddrCtl as *const libc::sockaddr,
            std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    } < 0
    {
        unsafe { libc::close(raw_fd) };
        return Err(format!("utun connect failed: {}", std::io::Error::last_os_error()));
    }

    if let Err(e) = set_nonblocking(raw_fd) {
        unsafe { libc::close(raw_fd) };
        return Err(e);
    }

    // Query assigned interface name (e.g. utun5)
    let mut ifname_buf = [0u8; 32];
    let mut len: libc::socklen_t = ifname_buf.len() as libc::socklen_t;
    const UTUN_OPT_IFNAME: libc::c_int = 2;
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
        return Err(format!("utun getsockopt(IFNAME) failed: {}", std::io::Error::last_os_error()));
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
    let route_added = std::process::Command::new("route")
        .args(["-n", "add", "-net", "198.18.0.0/15", "-interface", &ifname])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let shared_fd = Arc::new(OwnedTunFd {
        fd: raw_fd,
        ifname,
        route_added,
    });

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
                    // Strip 4-byte macOS utun AF header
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

    Ok(DesktopTunHandle {
        rx: in_rx,
        tx: out_tx,
        guard: DesktopTunGuard {
            stop_flag: stop,
            reader_join: Some(reader_join),
            writer_join: Some(writer_join),
        },
    })
}

#[cfg(target_os = "windows")]
pub fn open_desktop_tun(_mtu: usize) -> Result<DesktopTunHandle, String> {
    Err("Windows TUN 模式需管理员权限并放置 wintun.dll 于程序目录；建议日常优先使用免提权「系统代理模式」。".to_string())
}
