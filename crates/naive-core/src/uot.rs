//! SagerNet UDP-over-TCP (UoT v2 & v1) wire protocol client, compatible with
//! `PixelCatICU/forwardproxy` (`uot.go` / `github.com/sagernet/sing/common/uot`).
//!
//! Wire format details verified against `sagernet/sing/common/uot/protocol.go`:
//! - Dial target via `naive` SOCKS5 CONNECT:
//!   - UoT v2: `sp.v2.udp-over-tcp.arpa:443` (server `isUoTHost` ignores port)
//!   - UoT v1: `sp.udp-over-tcp.arpa:443`
//! - UoT v2 initial request header (written once after CONNECT):
//!   - `is_connect: u8` (`0x00` = multiplexed PacketConn, `0x01` = connected single dest)
//!   - `destination: Socksaddr` using standard RFC1928 ATYP:
//!     `0x01`=IPv4 (4B), `0x03`=FQDN (1B len + bytes), `0x04`=IPv6 (16B) + `u16 BE port`
//! - Packet frames:
//!   - UoT v2 with `is_connect == true`:
//!     `[u16 BE payload_len][payload]`
//!   - UoT v2 with `is_connect == false` OR UoT v1:
//!     `[atyp: 0x00=IPv4 | 0x01=IPv6 | 0x02=FQDN][addr][u16 BE port][u16 BE payload_len][payload]`

use crate::socks5::{socks5_connect, TargetAddr};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
pub const UOT_V1_MAGIC_HOST: &str = "sp.udp-over-tcp.arpa";
/// Non-zero port avoids Chromium HostPortPair port-0 rejection; PixelCatICU/forwardproxy strips port.
pub const UOT_MAGIC_PORT: u16 = 443;

pub const UOT_ADDR_IPV4: u8 = 0x00;
pub const UOT_ADDR_IPV6: u8 = 0x01;
pub const UOT_ADDR_FQDN: u8 = 0x02;

pub const SOCKS_ATYP_IPV4: u8 = 0x01;
pub const SOCKS_ATYP_FQDN: u8 = 0x03;
pub const SOCKS_ATYP_IPV6: u8 = 0x04;

pub const MAX_UDP_PAYLOAD: usize = 65507;

/// Encode a UoT v2 request header (`IsConnect` + RFC1928 `Socksaddr`).
pub fn encode_v2_request(is_connect: bool, dest: &TargetAddr) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32);
    buf.push(if is_connect { 1 } else { 0 });
    write_socksaddr(&mut buf, dest)?;
    Ok(buf)
}

/// Decode a UoT v2 request header (used by server-side mock in tests).
pub async fn read_v2_request<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(bool, TargetAddr)> {
    let mut flag = [0u8; 1];
    reader.read_exact(&mut flag).await?;
    let is_connect = flag[0] != 0;
    let dest = read_socksaddr(reader).await?;
    Ok((is_connect, dest))
}

fn write_socksaddr(buf: &mut Vec<u8>, addr: &TargetAddr) -> io::Result<()> {
    match addr {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            buf.push(SOCKS_ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                buf.push(SOCKS_ATYP_IPV4);
                buf.extend_from_slice(&v4.octets());
            } else {
                buf.push(SOCKS_ATYP_IPV6);
                buf.extend_from_slice(&v6.ip().octets());
            }
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid FQDN length: {}", hb.len()),
                ));
            }
            buf.push(SOCKS_ATYP_FQDN);
            buf.push(hb.len() as u8);
            buf.extend_from_slice(hb);
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn read_socksaddr<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<TargetAddr> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    match atyp[0] {
        SOCKS_ATYP_IPV4 => {
            let mut b = [0u8; 6];
            reader.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        SOCKS_ATYP_IPV6 => {
            let mut b = [0u8; 18];
            reader.read_exact(&mut b).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        SOCKS_ATYP_FQDN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            if len[0] == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty FQDN in UoT header",
                ));
            }
            let mut domain = vec![0u8; len[0] as usize];
            reader.read_exact(&mut domain).await?;
            let mut port_b = [0u8; 2];
            reader.read_exact(&mut port_b).await?;
            let host = String::from_utf8_lossy(&domain).into_owned();
            Ok(TargetAddr::Domain(host, u16::from_be_bytes(port_b)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid SOCKS ATYP in UoT header: 0x{other:02x}"),
        )),
    }
}

/// Write a single UoT packet frame.
pub async fn write_uot_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    is_connect: bool,
    addr: &TargetAddr,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("UDP payload too large: {}", payload.len()),
        ));
    }

    let mut frame = Vec::with_capacity(payload.len() + 32);
    if !is_connect {
        match addr {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                frame.push(UOT_ADDR_IPV4);
                frame.extend_from_slice(&v4.ip().octets());
                frame.extend_from_slice(&v4.port().to_be_bytes());
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                if let Some(v4) = v6.ip().to_ipv4_mapped() {
                    frame.push(UOT_ADDR_IPV4);
                    frame.extend_from_slice(&v4.octets());
                } else {
                    frame.push(UOT_ADDR_IPV6);
                    frame.extend_from_slice(&v6.ip().octets());
                }
                frame.extend_from_slice(&v6.port().to_be_bytes());
            }
            TargetAddr::Domain(host, port) => {
                let hb = host.as_bytes();
                if hb.is_empty() || hb.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid FQDN length: {}", hb.len()),
                    ));
                }
                frame.push(UOT_ADDR_FQDN);
                frame.push(hb.len() as u8);
                frame.extend_from_slice(hb);
                frame.extend_from_slice(&port.to_be_bytes());
            }
        }
    }
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await
}

/// Read a single UoT packet frame.
/// When `is_connect` is true, returns `(None, payload)`; otherwise returns `(Some(src_or_dst_addr), payload)`.
pub async fn read_uot_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    is_connect: bool,
) -> io::Result<(Option<TargetAddr>, Vec<u8>)> {
    let addr = if is_connect {
        None
    } else {
        let mut atyp = [0u8; 1];
        reader.read_exact(&mut atyp).await?;
        let parsed = match atyp[0] {
            UOT_ADDR_IPV4 => {
                let mut b = [0u8; 6];
                reader.read_exact(&mut b).await?;
                let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                let port = u16::from_be_bytes([b[4], b[5]]);
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
            }
            UOT_ADDR_IPV6 => {
                let mut b = [0u8; 18];
                reader.read_exact(&mut b).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&b[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([b[16], b[17]]);
                TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port))
            }
            UOT_ADDR_FQDN => {
                let mut len = [0u8; 1];
                reader.read_exact(&mut len).await?;
                if len[0] == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty FQDN in UoT packet",
                    ));
                }
                let mut domain = vec![0u8; len[0] as usize];
                reader.read_exact(&mut domain).await?;
                let mut port_b = [0u8; 2];
                reader.read_exact(&mut port_b).await?;
                let host = String::from_utf8_lossy(&domain).into_owned();
                TargetAddr::Domain(host, u16::from_be_bytes(port_b))
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid UoT packet ATYP: 0x{other:02x}"),
                ));
            }
        };
        Some(parsed)
    };

    let mut len_b = [0u8; 2];
    reader.read_exact(&mut len_b).await?;
    let payload_len = u16::from_be_bytes(len_b) as usize;
    if payload_len > MAX_UDP_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("UoT payload exceeds max UDP size: {payload_len}"),
        ));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((addr, payload))
}

pub struct UotConn {
    stream: TcpStream,
    version: u8,
    is_connect: bool,
    connected_dest: Option<TargetAddr>,
}

impl UotConn {
    /// Open a multiplexed (PacketConn) UoT tunnel through `naive` local SOCKS5.
    pub async fn dial_multiplexed(
        proxy_addr: &str,
        version: u8,
        timeout: Duration,
    ) -> io::Result<Self> {
        let magic_host = match version {
            1 => UOT_V1_MAGIC_HOST,
            2 => UOT_V2_MAGIC_HOST,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported UoT version: {version}"),
                ));
            }
        };
        let mut stream = socks5_connect(
            proxy_addr,
            &TargetAddr::Domain(magic_host.to_string(), UOT_MAGIC_PORT),
            timeout,
        )
        .await?;

        if version == 2 {
            let unspec = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
            let hdr = encode_v2_request(false, &unspec)?;
            tokio::time::timeout(timeout, stream.write_all(&hdr))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UoT v2 header write timeout"))??;
        }

        Ok(Self {
            stream,
            version,
            is_connect: false,
            connected_dest: None,
        })
    }

    /// Open a single-destination connected UoT tunnel (v2 `IsConnect=1`, or v1 bound to `dest`).
    pub async fn dial_connected(
        proxy_addr: &str,
        version: u8,
        dest: TargetAddr,
        timeout: Duration,
    ) -> io::Result<Self> {
        let magic_host = match version {
            1 => UOT_V1_MAGIC_HOST,
            2 => UOT_V2_MAGIC_HOST,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported UoT version: {version}"),
                ));
            }
        };
        let mut stream = socks5_connect(
            proxy_addr,
            &TargetAddr::Domain(magic_host.to_string(), UOT_MAGIC_PORT),
            timeout,
        )
        .await?;

        let is_connect = version == 2;
        if is_connect {
            let hdr = encode_v2_request(true, &dest)?;
            tokio::time::timeout(timeout, stream.write_all(&hdr))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UoT v2 header write timeout"))??;
        }

        Ok(Self {
            stream,
            version,
            is_connect,
            connected_dest: Some(dest),
        })
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn is_connect(&self) -> bool {
        self.is_connect
    }

    pub async fn send_packet(&mut self, dest: &TargetAddr, payload: &[u8]) -> io::Result<()> {
        write_uot_packet(&mut self.stream, self.is_connect, dest, payload).await
    }

    pub async fn recv_packet(&mut self) -> io::Result<(TargetAddr, Vec<u8>)> {
        let (addr, payload) = read_uot_packet(&mut self.stream, self.is_connect).await?;
        let final_addr = match addr {
            Some(a) => a,
            None => self.connected_dest.clone().unwrap_or_else(|| {
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            }),
        };
        Ok((final_addr, payload))
    }

    pub fn into_split(self) -> (UotReader, UotWriter) {
        let (r, w) = self.stream.into_split();
        (
            UotReader {
                reader: r,
                is_connect: self.is_connect,
                connected_dest: self.connected_dest,
            },
            UotWriter {
                writer: w,
                is_connect: self.is_connect,
            },
        )
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.stream.shutdown().await
    }
}

pub struct UotReader {
    reader: tokio::net::tcp::OwnedReadHalf,
    is_connect: bool,
    connected_dest: Option<TargetAddr>,
}

impl UotReader {
    pub async fn recv_packet(&mut self) -> io::Result<(TargetAddr, Vec<u8>)> {
        let (addr, payload) = read_uot_packet(&mut self.reader, self.is_connect).await?;
        let final_addr = match addr {
            Some(a) => a,
            None => self.connected_dest.clone().unwrap_or_else(|| {
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            }),
        };
        Ok((final_addr, payload))
    }
}

pub struct UotWriter {
    writer: tokio::net::tcp::OwnedWriteHalf,
    is_connect: bool,
}

impl UotWriter {
    pub async fn send_packet(&mut self, dest: &TargetAddr, payload: &[u8]) -> io::Result<()> {
        write_uot_packet(&mut self.writer, self.is_connect, dest, payload).await
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.writer.shutdown().await
    }
}
