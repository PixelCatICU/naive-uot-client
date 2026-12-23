//! Unix domain socket `SCM_RIGHTS` FD passing, root peer UID verification,
//! and private `0600` control socket helpers for privileged TUN helper IPC.

use super::{poll_fd, set_cloexec, set_nonblocking};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Control message buffer guaranteed to be aligned to `libc::cmsghdr` on all Unix ABIs
/// (macOS arm64/x86_64 and Linux x86_64/aarch64) with zero uninitialized padding.
#[repr(C)]
struct AlignedCmsgBuf {
    _align: [libc::cmsghdr; 0],
    buf: [u8; 64],
}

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
    #[cfg(not(target_os = "linux"))]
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

pub(super) fn send_helper_error(sock_fd: RawFd, err_msg: &str) {
    let mut payload = Vec::with_capacity(1 + err_msg.len().min(480));
    payload.push(1u8);
    let mut end = err_msg.len().min(480);
    while end > 0 && !err_msg.is_char_boundary(end) {
        end -= 1;
    }
    payload.extend_from_slice(&err_msg.as_bytes()[..end]);
    let _ = send_fd_with_payload(sock_fd, None, &payload);
}

pub(super) fn send_helper_success(
    sock_fd: RawFd,
    tun_fd: RawFd,
    orig_iface: &str,
) -> Result<(), String> {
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

pub(super) struct TempSocketCleanupGuard {
    pub(super) path: PathBuf,
}

impl Drop for TempSocketCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

static SOCK_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) fn bind_private_helper_listener() -> Result<(UnixListener, TempSocketCleanupGuard), String> {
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

pub(super) fn accept_helper_and_recv_tun(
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
