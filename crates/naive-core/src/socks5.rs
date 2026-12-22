use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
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

/// Dial a direct TCP connection with SO_MARK applied to prevent TUN/TProxy routing loops.
pub async fn dial_direct_tcp(
    addr: SocketAddr,
    so_mark: u32,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
    set_socket_mark(&sock, so_mark)?;

    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if is_in_progress(&e) => {}
        Err(e) => return Err(e),
    }

    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)?;
    tokio::time::timeout(timeout, stream.writable())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct TCP connect timeout"))??;
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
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
    timeout: Duration,
) -> io::Result<TcpStream> {
    let ordered = interleave_addrs(addrs);
    match ordered.len() {
        0 => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no target addresses to dial",
            ))
        }
        1 => return dial_direct_tcp(ordered[0], so_mark, timeout).await,
        _ => {}
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut set: JoinSet<io::Result<TcpStream>> = JoinSet::new();
    let mut last_err: Option<io::Error> = None;

    let first_addr = ordered[0];
    let mut next_idx = 1usize;
    set.spawn(async move {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "direct TCP connect timeout",
            ));
        }
        dial_direct_tcp(first_addr, so_mark, rem).await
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
            next_idx += 1;
            set.spawn(async move {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "direct TCP connect timeout",
                    ));
                }
                dial_direct_tcp(addr, so_mark, rem).await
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

#[cfg(unix)]
fn is_in_progress(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EINPROGRESS) || e.kind() == io::ErrorKind::WouldBlock
}

#[cfg(windows)]
fn is_in_progress(e: &io::Error) -> bool {
    // WSAEWOULDBLOCK (10035) or WSAEINPROGRESS (10036)
    e.kind() == io::ErrorKind::WouldBlock
        || matches!(e.raw_os_error(), Some(10035) | Some(10036))
}

#[cfg(not(any(unix, windows)))]
fn is_in_progress(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
}

/// Create a direct outbound UDP socket with SO_MARK applied to bypass TUN/TProxy rules.
pub fn bind_direct_udp(is_v6: bool, so_mark: u32) -> io::Result<UdpSocket> {
    let (domain, bind_addr) = if is_v6 {
        (Domain::IPV6, SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
    } else {
        (Domain::IPV4, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    set_socket_mark(&sock, so_mark)?;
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
    async fn happy_eyeballs_falls_back_quickly_past_blackhole_to_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"ok").await.unwrap();
        });

        // RFC 5737 TEST-NET-1 blackhole address first, working local listener second.
        let blackhole = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 81);
        let t0 = Instant::now();
        let mut stream = dial_direct_happy_eyeballs(
            &[blackhole, local_addr],
            0,
            Duration::from_secs(3),
        )
        .await
        .expect("Happy Eyeballs should quickly succeed via working local listener");
        let elapsed = t0.elapsed();

        assert_eq!(stream.peer_addr().unwrap(), local_addr);
        assert!(
            elapsed < Duration::from_secs(1),
            "Happy Eyeballs took too long ({elapsed:?}), should have raced past blackhole in ~150ms"
        );

        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        accept_task.await.unwrap();
    }
}
