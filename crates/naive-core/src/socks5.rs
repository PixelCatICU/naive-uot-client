use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinSet;

const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(150);
const MAX_HAPPY_EYEBALLS_CANDIDATES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(sa) => sa.port(),
            TargetAddr::Domain(_, p) => *p,
        }
    }
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetAddr::Ip(sa) => write!(f, "{sa}"),
            TargetAddr::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

#[cfg(target_os = "linux")]
pub fn set_socket_mark(socket: &Socket, mark: u32) -> io::Result<()> {
    if mark == 0 {
        return Ok(());
    }
    socket.set_mark(mark)
}

#[cfg(not(target_os = "linux"))]
pub fn set_socket_mark(_socket: &Socket, _mark: u32) -> io::Result<()> {
    Ok(())
}

/// Bind a direct outbound socket so it bypasses TUN/TProxy routing loops:
/// - On Linux: applies `SO_MARK` when `so_mark != 0`.
/// - On macOS: applies `IP_BOUND_IF` (25) / `IPV6_BOUND_IF` (125) when `outbound_ifindex != 0`.
/// - On Windows: applies `IP_UNICAST_IF` (31, network byte order) / `IPV6_UNICAST_IF` (31, host
///   byte order) via Winsock `setsockopt` when `outbound_ifindex != 0`.
/// - On other OSes: no-op `Ok(())`.
#[cfg(target_os = "linux")]
pub fn bind_socket_outbound(
    socket: &Socket,
    _is_v6: bool,
    so_mark: u32,
    _outbound_ifindex: u32,
) -> io::Result<()> {
    set_socket_mark(socket, so_mark)
}

#[cfg(target_os = "macos")]
pub fn bind_socket_outbound(
    socket: &Socket,
    is_v6: bool,
    _so_mark: u32,
    outbound_ifindex: u32,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    if outbound_ifindex == 0 {
        return Ok(());
    }
    const IP_BOUND_IF: libc::c_int = 25;
    const IPV6_BOUND_IF: libc::c_int = 125;

    let (level, optname) = if is_v6 {
        (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, IP_BOUND_IF)
    };
    let idx: libc::c_uint = outbound_ifindex;
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            optname,
            (&idx as *const libc::c_uint).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn bind_socket_outbound(
    socket: &Socket,
    is_v6: bool,
    _so_mark: u32,
    outbound_ifindex: u32,
) -> io::Result<()> {
    use std::os::windows::io::{AsRawSocket, RawSocket};

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(
            s: RawSocket,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
        fn WSAGetLastError() -> i32;
    }

    if outbound_ifindex == 0 {
        return Ok(());
    }

    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_UNICAST_IF: i32 = 31;

    // Winsock spec: IP_UNICAST_IF expects network byte order (big-endian u32),
    // whereas IPV6_UNICAST_IF expects host byte order (native u32).
    let (level, optname, val): (i32, i32, u32) = if is_v6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, outbound_ifindex)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, outbound_ifindex.to_be())
    };
    let ret = unsafe {
        setsockopt(
            socket.as_raw_socket(),
            level,
            optname,
            (&val as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if ret != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn bind_socket_outbound(
    _socket: &Socket,
    _is_v6: bool,
    _so_mark: u32,
    _outbound_ifindex: u32,
) -> io::Result<()> {
    Ok(())
}

/// Dial a direct TCP connection with anti-loop socket binding (`SO_MARK` on Linux,
/// `IP_BOUND_IF`/`IPV6_BOUND_IF` on macOS, `IP_UNICAST_IF`/`IPV6_UNICAST_IF` on Windows)
/// applied before connecting via Tokio's native `TcpSocket::connect` state machine.
pub async fn dial_direct_tcp(
    addr: SocketAddr,
    so_mark: u32,
    outbound_ifindex: u32,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
    // Do not pin loopback connections to a physical NIC (en0) on macOS, or connect(127.0.0.1) fails.
    let eff_ifindex = if addr.ip().is_loopback() {
        0
    } else {
        outbound_ifindex
    };
    bind_socket_outbound(&sock, addr.is_ipv6(), so_mark, eff_ifindex)?;

    let std_stream: std::net::TcpStream = sock.into();
    let tcp_sock = TcpSocket::from_std_stream(std_stream);
    let stream = tokio::time::timeout(timeout, tcp_sock.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct TCP connect timeout"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Interleave IPv4 and IPv6 socket addresses (RFC 8305) while deduplicating and preserving
/// the initial address family preference.
fn interleave_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for &sa in addrs {
        match sa {
            SocketAddr::V4(_) if !v4.contains(&sa) => v4.push(sa),
            SocketAddr::V6(_) if !v6.contains(&sa) => v6.push(sa),
            _ => {}
        }
    }
    let prefer_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (mut primary, mut secondary) = if prefer_v6 {
        (v6.into_iter(), v4.into_iter())
    } else {
        (v4.into_iter(), v6.into_iter())
    };
    let mut ordered = Vec::with_capacity(addrs.len().min(MAX_HAPPY_EYEBALLS_CANDIDATES));
    while ordered.len() < MAX_HAPPY_EYEBALLS_CANDIDATES {
        let a = primary.next();
        let b = secondary.next();
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(sa) = a {
            ordered.push(sa);
            if ordered.len() >= MAX_HAPPY_EYEBALLS_CANDIDATES {
                break;
            }
        }
        if let Some(sa) = b {
            ordered.push(sa);
        }
    }
    ordered
}

/// Dial direct TCP using RFC 8305 Happy Eyeballs: interleave IPv4/IPv6 candidates, start candidate 0
/// immediately, stagger subsequent candidates by 150ms (or start immediately on fast failure),
/// return the first established connection and cancel all losing dials.
pub async fn dial_direct_happy_eyeballs(
    addrs: &[SocketAddr],
    so_mark: u32,
    outbound_ifindex: u32,
    timeout: Duration,
) -> io::Result<TcpStream> {
    dial_happy_eyeballs_with(addrs, timeout, move |addr, rem| {
        dial_direct_tcp(addr, so_mark, outbound_ifindex, rem)
    })
    .await
}

async fn dial_happy_eyeballs_with<F, Fut>(
    addrs: &[SocketAddr],
    timeout: Duration,
    dial_fn: F,
) -> io::Result<TcpStream>
where
    F: Fn(SocketAddr, Duration) -> Fut + Send + Sync + Clone + 'static,
    Fut: std::future::Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let ordered = interleave_addrs(addrs);
    match ordered.len() {
        0 => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no target addresses to dial",
            ))
        }
        1 => return dial_fn(ordered[0], timeout).await,
        _ => {}
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut set: JoinSet<io::Result<TcpStream>> = JoinSet::new();
    let mut last_err: Option<io::Error> = None;

    let first_addr = ordered[0];
    let first_dial = dial_fn.clone();
    let mut next_idx = 1usize;
    set.spawn(async move {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "direct TCP connect timeout",
            ));
        }
        first_dial(first_addr, rem).await
    });
    let mut next_start = tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY;

    while !set.is_empty() || next_idx < ordered.len() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            set.abort_all();
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "direct TCP connect timeout")
            }));
        }

        if next_idx < ordered.len() && (set.is_empty() || now >= next_start) {
            let addr = ordered[next_idx];
            let dial = dial_fn.clone();
            next_idx += 1;
            set.spawn(async move {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "direct TCP connect timeout",
                    ));
                }
                dial(addr, rem).await
            });
            next_start = tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY;
            continue;
        }

        if next_idx < ordered.len() {
            let sleep_until = next_start.min(deadline);
            tokio::select! {
                res = set.join_next() => {
                    match res {
                        Some(Ok(Ok(stream))) => {
                            set.abort_all();
                            return Ok(stream);
                        }
                        Some(Ok(Err(e))) => {
                            last_err = Some(e);
                            // Fast failure: start the next candidate immediately
                            next_start = tokio::time::Instant::now();
                        }
                        Some(Err(join_err)) => {
                            last_err = Some(io::Error::other(join_err.to_string()));
                            next_start = tokio::time::Instant::now();
                        }
                        None => {}
                    }
                }
                _ = tokio::time::sleep_until(sleep_until) => {}
            }
        } else {
            tokio::select! {
                res = set.join_next() => {
                    match res {
                        Some(Ok(Ok(stream))) => {
                            set.abort_all();
                            return Ok(stream);
                        }
                        Some(Ok(Err(e))) => {
                            last_err = Some(e);
                        }
                        Some(Err(join_err)) => {
                            last_err = Some(io::Error::other(join_err.to_string()));
                        }
                        None => break,
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    set.abort_all();
                    return Err(last_err.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::TimedOut, "direct TCP connect timeout")
                    }));
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::TimedOut, "direct TCP connect timeout")
    }))
}

/// Disable Winsock's `SIO_UDP_CONNRESET` behavior on unconnected UDP sockets so a single remote
/// ICMP Port Unreachable never causes the next `recv_from` to fail with `WSAECONNRESET (10054)`.
#[cfg(target_os = "windows")]
fn disable_udp_connreset(socket: &Socket) {
    use std::os::windows::io::{AsRawSocket, RawSocket};

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: RawSocket,
            dw_io_control_code: u32,
            lpv_in_buffer: *const u8,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut u8,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
            lp_completion_routine: *mut std::ffi::c_void,
        ) -> i32;
    }

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    let enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            socket.as_raw_socket(),
            SIO_UDP_CONNRESET,
            (&enable as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
}

#[cfg(not(target_os = "windows"))]
fn disable_udp_connreset(_socket: &Socket) {}

/// Create a direct outbound UDP socket with anti-loop socket binding (`SO_MARK` on Linux,
/// `IP_BOUND_IF`/`IPV6_BOUND_IF` on macOS, `IP_UNICAST_IF`/`IPV6_UNICAST_IF` on Windows)
/// applied before binding.
pub fn bind_direct_udp(
    is_v6: bool,
    so_mark: u32,
    outbound_ifindex: u32,
) -> io::Result<UdpSocket> {
    let (domain, bind_addr) = if is_v6 {
        (Domain::IPV6, SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
    } else {
        (Domain::IPV4, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    disable_udp_connreset(&sock);
    bind_socket_outbound(&sock, is_v6, so_mark, outbound_ifindex)?;
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

/// Dial `target` through a local SOCKS5 proxy using a pre-parsed `SocketAddr` (zero `&str` parsing).
pub async fn socks5_connect_addr(
    proxy_addr: SocketAddr,
    target: &TargetAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 proxy connect timeout"))??;
    let _ = stream.set_nodelay(true);

    tokio::time::timeout(timeout, socks5_handshake(&mut stream, target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timeout"))??;

    Ok(stream)
}

/// Dial `target` through a local SOCKS5 proxy (such as klzgrad/naiveproxy on 127.0.0.1:1080).
pub async fn socks5_connect(
    proxy_addr: &str,
    target: &TargetAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    if let Ok(sa) = proxy_addr.parse::<SocketAddr>() {
        return socks5_connect_addr(sa, target, timeout).await;
    }
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 proxy connect timeout"))??;
    let _ = stream.set_nodelay(true);

    tokio::time::timeout(timeout, socks5_handshake(&mut stream, target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timeout"))??;

    Ok(stream)
}

async fn socks5_handshake(stream: &mut TcpStream, target: &TargetAddr) -> io::Result<()> {
    // 1. Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No Auth)
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet_resp = [0u8; 2];
    stream.read_exact(&mut greet_resp).await?;
    if greet_resp[0] != 0x05 || greet_resp[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SOCKS5 greeting rejected: {:02x} {:02x}", greet_resp[0], greet_resp[1]),
        ));
    }

    // 2. CONNECT Request (stack-allocated buffer; max SOCKS5 CONNECT size is 262 bytes)
    let mut req = [0u8; 270];
    req[0] = 0x05; // VER=5
    req[1] = 0x01; // CMD=CONNECT
    req[2] = 0x00; // RSV=0
    let req_len = match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            req[3] = 0x01;
            req[4..8].copy_from_slice(&v4.ip().octets());
            req[8..10].copy_from_slice(&v4.port().to_be_bytes());
            10
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            req[3] = 0x04;
            req[4..20].copy_from_slice(&v6.ip().octets());
            req[20..22].copy_from_slice(&v6.port().to_be_bytes());
            22
        }
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid domain length for SOCKS5: {}", hb.len()),
                ));
            }
            req[3] = 0x03;
            req[4] = hb.len() as u8;
            let end = 5 + hb.len();
            req[5..end].copy_from_slice(hb);
            req[end..end + 2].copy_from_slice(&port.to_be_bytes());
            end + 2
        }
    };
    stream.write_all(&req[..req_len]).await?;

    // 3. Read CONNECT Reply
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT failed with reply code 0x{:02x}", hdr[1]),
        ));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = [0u8; 257];
            stream.read_exact(&mut skip[..len[0] as usize + 2]).await?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown SOCKS5 ATYP in reply: 0x{other:02x}"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::net::TcpListener;

    #[test]
    fn interleave_addrs_alternates_families_and_deduplicates() {
        let v4_a: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let v4_b: SocketAddr = "1.0.0.1:443".parse().unwrap();
        let v6_a: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let v6_b: SocketAddr = "[2606:4700:4700::1001]:443".parse().unwrap();

        let mixed_v6_first = interleave_addrs(&[v6_a, v6_b, v6_a, v4_a, v4_b, v4_a]);
        assert_eq!(mixed_v6_first, vec![v6_a, v4_a, v6_b, v4_b]);

        let mixed_v4_first = interleave_addrs(&[v4_a, v4_b, v6_a]);
        assert_eq!(mixed_v4_first, vec![v4_a, v6_a, v4_b]);
    }

    #[tokio::test]
    async fn happy_eyeballs_falls_back_quickly_past_closed_loopback_to_local_listener() {
        // Reserve and immediately close an ephemeral loopback port (guaranteed TUN-proof ECONNREFUSED).
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"ok").await.unwrap();
        });

        let t0 = Instant::now();
        let mut stream = dial_direct_happy_eyeballs(
            &[closed_addr, local_addr],
            0,
            0,
            Duration::from_secs(3),
        )
        .await
        .expect("Happy Eyeballs should quickly fall back to working local listener");
        let elapsed = t0.elapsed();

        assert_eq!(stream.peer_addr().unwrap(), local_addr);
        assert!(
            elapsed < Duration::from_secs(1),
            "Happy Eyeballs took too long ({elapsed:?}), should have fallen back immediately"
        );

        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn happy_eyeballs_staggers_and_races_past_stalled_candidate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"ok").await.unwrap();
        });

        // Distinct candidate 0 that stalls forever (simulates a blackholed remote IP deterministically
        // without relying on host routing tables or being intercepted by an active host TUN).
        let stalled_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_addr.port().wrapping_add(1).max(1));
        let t0 = Instant::now();
        let mut stream = dial_happy_eyeballs_with(
            &[stalled_addr, local_addr],
            Duration::from_secs(3),
            move |addr, rem| async move {
                if addr == stalled_addr {
                    std::future::pending::<io::Result<TcpStream>>().await
                } else {
                    dial_direct_tcp(addr, 0, 0, rem).await
                }
            },
        )
        .await
        .expect("Happy Eyeballs should race past stalled candidate after 150ms stagger");
        let elapsed = t0.elapsed();

        assert_eq!(stream.peer_addr().unwrap(), local_addr);
        assert!(
            elapsed >= Duration::from_millis(120) && elapsed < Duration::from_secs(1),
            "Happy Eyeballs elapsed ({elapsed:?}) should reflect ~150ms RFC 8305 stagger"
        );

        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        accept_task.await.unwrap();
    }

    #[test]
    fn bind_socket_outbound_zero_is_noop_for_v4_and_v6() {
        let s4 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        bind_socket_outbound(&s4, false, 0, 0).expect("IPv4 zero bind should be no-op");

        let u4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        bind_socket_outbound(&u4, false, 0, 0).expect("IPv4 UDP zero bind should be no-op");

        if let Ok(s6) = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) {
            bind_socket_outbound(&s6, true, 0, 0).expect("IPv6 zero bind should be no-op");
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn bind_socket_outbound_macos_binds_lo0_for_v4_and_v6() {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;

        let lo0_name = CString::new("lo0").unwrap();
        let lo0_idx = unsafe { libc::if_nametoindex(lo0_name.as_ptr()) };
        assert_ne!(lo0_idx, 0, "macOS lo0 interface index must be non-zero");

        // Verify IPv4 TCP socket gets IP_BOUND_IF == lo0_idx
        let s4 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        bind_socket_outbound(&s4, false, 0, lo0_idx).expect("IP_BOUND_IF on lo0 should succeed");
        let mut got_v4: libc::c_uint = 0;
        let mut len_v4 = std::mem::size_of::<libc::c_uint>() as libc::socklen_t;
        let rc4 = unsafe {
            libc::getsockopt(
                s4.as_raw_fd(),
                libc::IPPROTO_IP,
                25, // IP_BOUND_IF
                (&mut got_v4 as *mut libc::c_uint).cast::<libc::c_void>(),
                &mut len_v4,
            )
        };
        assert_eq!(rc4, 0, "getsockopt(IP_BOUND_IF) failed");
        assert_eq!(got_v4, lo0_idx);

        // Verify IPv6 TCP socket gets IPV6_BOUND_IF == lo0_idx
        let s6 = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).unwrap();
        bind_socket_outbound(&s6, true, 0, lo0_idx).expect("IPV6_BOUND_IF on lo0 should succeed");
        let mut got_v6: libc::c_uint = 0;
        let mut len_v6 = std::mem::size_of::<libc::c_uint>() as libc::socklen_t;
        let rc6 = unsafe {
            libc::getsockopt(
                s6.as_raw_fd(),
                libc::IPPROTO_IPV6,
                125, // IPV6_BOUND_IF
                (&mut got_v6 as *mut libc::c_uint).cast::<libc::c_void>(),
                &mut len_v6,
            )
        };
        assert_eq!(rc6, 0, "getsockopt(IPV6_BOUND_IF) failed");
        assert_eq!(got_v6, lo0_idx);

        // Verify bind_direct_udp with lo0_idx succeeds for both IPv4 and IPv6
        let _udp4 = bind_direct_udp(false, 0, lo0_idx).expect("bind_direct_udp IPv4 lo0");
        let _udp6 = bind_direct_udp(true, 0, lo0_idx).expect("bind_direct_udp IPv6 lo0");
    }
}
