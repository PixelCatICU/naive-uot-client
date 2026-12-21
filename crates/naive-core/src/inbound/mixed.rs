//! Mixed local SOCKS5 + HTTP CONNECT proxy inbound (127.0.0.1:1088 / 0.0.0.0:1088).

use crate::inbound::{relay_tcp, RouterContext};
use crate::log_buf::LogCategory;
use crate::socks5::TargetAddr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub async fn serve_mixed(ctx: Arc<RouterContext>, bind_addr: String) -> io::Result<()> {
    let listener = TcpListener::bind(&bind_addr).await?;
    ctx.logs
        .push(LogCategory::Router, format!("Mixed SOCKS5/HTTP proxy listening on {bind_addr}"));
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
    stream.read_exact(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5(ctx, stream).await
    } else {
        handle_http(ctx, stream, first[0]).await
    }
}

async fn handle_socks5(ctx: Arc<RouterContext>, mut stream: TcpStream) -> io::Result<()> {
    let mut nmethods = [0u8; 1];
    stream.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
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
            return Ok(());
        }
    };

    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    relay_tcp(ctx, target, stream, Vec::new()).await
}

async fn handle_http(
    ctx: Arc<RouterContext>,
    mut stream: TcpStream,
    first_byte: u8,
) -> io::Result<()> {
    let mut buf = vec![first_byte];
    let mut tmp = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 8192 {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let text = String::from_utf8_lossy(&buf);
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(uri, 443);
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let target = if let Ok(ip) = host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(host, port)
        };
        return relay_tcp(ctx, target, stream, Vec::new()).await;
    }

    let mut host_hdr = None;
    for line in text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                host_hdr = Some(v.trim().to_string());
                break;
            }
        }
    }
    let Some(h) = host_hdr else {
        return Ok(());
    };
    let (host, port) = parse_host_port(&h, 80);
    let target = if let Ok(ip) = host.parse::<IpAddr>() {
        TargetAddr::Ip(SocketAddr::new(ip, port))
    } else {
        TargetAddr::Domain(host, port)
    };
    relay_tcp(ctx, target, stream, buf).await
}

fn parse_host_port(raw: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some((h, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (h.to_string(), port);
        }
    }
    if let Some((h, p)) = raw.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (raw.to_string(), default_port)
}
