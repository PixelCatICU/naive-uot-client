//! Mixed local SOCKS5 + HTTP/HTTPS proxy inbound (127.0.0.1:1088 / 0.0.0.0:1088).

use crate::inbound::{relay_tcp, RouterContext};
use crate::log_buf::LogCategory;
use crate::socks5::TargetAddr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

pub async fn serve_mixed(ctx: Arc<RouterContext>, bind_addr: String) -> io::Result<()> {
    let listener = TcpListener::bind(&bind_addr).await?;
    serve_mixed_listener(ctx, listener).await
}

pub async fn serve_mixed_listener(
    ctx: Arc<RouterContext>,
    listener: TcpListener,
) -> io::Result<()> {
    let bind_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    ctx.logs.push(
        LogCategory::Router,
        format!("Mixed SOCKS5/HTTP proxy listening on {bind_addr}"),
    );
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let c = ctx.clone();
        tokio::spawn(async move {
            let _ = handle_client(c, stream).await;
        });
    }
}

async fn handle_client(ctx: Arc<RouterContext>, mut stream: TcpStream) -> io::Result<()> {
    let mut first = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mixed inbound read timeout"))??;
    if first[0] == 0x05 {
        handle_socks5(ctx, stream).await
    } else {
        handle_http(ctx, stream, first[0]).await
    }
}

async fn handle_socks5(ctx: Arc<RouterContext>, mut stream: TcpStream) -> io::Result<()> {
    let target = tokio::time::timeout(HANDSHAKE_TIMEOUT, socks5_read_request(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timeout"))??;

    let Some(target) = target else {
        return Ok(());
    };

    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    relay_tcp(ctx, target, stream, Vec::new()).await
}

async fn socks5_read_request(stream: &mut TcpStream) -> io::Result<Option<TargetAddr>> {
    let mut nmethods = [0u8; 1];
    stream.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Ok(None);
    }
    stream.write_all(&[0x05, 0x00]).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(None);
    }

    let target = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            ))
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[..16]);
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(oct)),
                u16::from_be_bytes([b[16], b[17]]),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            if len[0] == 0 {
                let _ = stream
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(None);
            }
            let mut dom = vec![0u8; len[0] as usize];
            stream.read_exact(&mut dom).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            TargetAddr::Domain(
                String::from_utf8_lossy(&dom).into_owned(),
                u16::from_be_bytes(p),
            )
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(None);
        }
    };
    Ok(Some(target))
}

async fn handle_http(
    ctx: Arc<RouterContext>,
    mut stream: TcpStream,
    first_byte: u8,
) -> io::Result<()> {
    let mut buf = vec![first_byte];
    let mut tmp = [0u8; 2048];
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            let _ = stream
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP header read timeout",
            ));
        }
        let n = tokio::time::timeout(remaining, stream.read(&mut tmp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP header read timeout"))??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..hdr_end - 4]);
    let body_tail = &buf[hdr_end..];
    let mut lines = header_text.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.is_empty() || uri.is_empty() {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(uri, 443);
        if host.is_empty() || port == 0 {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let target = to_target_addr(host, port);
        return relay_tcp(ctx, target, stream, body_tail.to_vec()).await;
    }

    // Parse absolute-URI (`GET http://host:port/path HTTP/1.1`) vs origin-form (`GET /path HTTP/1.1`)
    let (uri_host_port, origin_path) = parse_http_proxy_uri(uri);

    let mut host_hdr = None;
    let mut filtered_headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("host") {
                host_hdr = Some(v.trim().to_string());
                filtered_headers.push(line);
                continue;
            }
            if key.eq_ignore_ascii_case("proxy-connection")
                || key.eq_ignore_ascii_case("proxy-authorization")
                || key.eq_ignore_ascii_case("proxy-authenticate")
            {
                continue;
            }
        }
        filtered_headers.push(line);
    }

    let (host, port) = if let Some((h, p)) = uri_host_port {
        (h, p)
    } else if let Some(ref h) = host_hdr {
        parse_host_port(h, 80)
    } else {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    };

    if host.is_empty() || port == 0 {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    let mut rewritten = Vec::with_capacity(buf.len());
    rewritten.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
    if host_hdr.is_none() {
        let host_disp = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        if port == 80 {
            rewritten.extend_from_slice(format!("Host: {host_disp}\r\n").as_bytes());
        } else {
            rewritten.extend_from_slice(format!("Host: {host_disp}:{port}\r\n").as_bytes());
        }
    }
    for h in filtered_headers {
        rewritten.extend_from_slice(h.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"\r\n");
    rewritten.extend_from_slice(body_tail);

    let target = to_target_addr(host, port);
    relay_tcp(ctx, target, stream, rewritten).await
}

fn to_target_addr(host: String, port: u16) -> TargetAddr {
    if let Ok(ip) = host.parse::<IpAddr>() {
        TargetAddr::Ip(SocketAddr::new(ip, port))
    } else {
        TargetAddr::Domain(host, port)
    }
}

/// If `uri` is an absolute HTTP proxy URI (`http://host[:port][/path]`), returns
/// `(Some((host, port)), origin_path)`. Otherwise returns `(None, uri)`.
pub fn parse_http_proxy_uri(uri: &str) -> (Option<(String, u16)>, String) {
    let lower = uri.to_ascii_lowercase();
    let (scheme_len, default_port) = if lower.starts_with("http://") {
        (7usize, 80u16)
    } else if lower.starts_with("https://") {
        (8usize, 443u16)
    } else {
        return (None, uri.to_string());
    };
    let rest = &uri[scheme_len..];
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let p = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, p)
        }
        None => (rest, "/".to_string()),
    };
    // Strip optional userinfo if present
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let (host, port) = parse_host_port(hostport, default_port);
    if host.is_empty() {
        return (None, path);
    }
    (Some((host, port)), path)
}

fn parse_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let raw = raw.trim();
    if raw.is_empty() {
        return (String::new(), 0);
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return (String::new(), 0);
        };
        if h.is_empty() {
            return (String::new(), 0);
        }
        if after.is_empty() {
            return (h.to_string(), default_port);
        }
        let Some(p) = after.strip_prefix(':') else {
            return (String::new(), 0);
        };
        return match p.parse::<u16>() {
            Ok(port) if port > 0 => (h.to_string(), port),
            _ => (String::new(), 0),
        };
    }
    if raw.contains(':') {
        // Bare IPv6 address without brackets (multiple colons)
        if raw.parse::<Ipv6Addr>().is_ok() {
            return (raw.to_string(), default_port);
        }
        let Some((h, p)) = raw.rsplit_once(':') else {
            return (String::new(), 0);
        };
        if h.is_empty() || h.contains(':') {
            return (String::new(), 0);
        }
        return match p.parse::<u16>() {
            Ok(port) if port > 0 => (h.to_string(), port),
            _ => (String::new(), 0),
        };
    }
    (raw.to_string(), default_port)
}
