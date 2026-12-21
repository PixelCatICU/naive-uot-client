//! Platform-agnostic pure-Rust `smoltcp` 0.12 IPv4/IPv6 TUN engine.
//! Shared identically across Android (VpnService fd), macOS (utun), Windows (Wintun), and Linux (/dev/net/tun).

use crate::inbound::{relay_tcp, RouterContext, UdpRelayPool, UdpReply};
use crate::log_buf::LogCategory;
use crate::socks5::TargetAddr;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

struct ChannelTunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl ChannelTunDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
        }
    }
}

struct BufRxToken(Vec<u8>);
impl RxToken for BufRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct BufTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for BufTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for ChannelTunDevice {
    type RxToken<'a> = BufRxToken where Self: 'a;
    type TxToken<'a> = BufTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((BufRxToken(pkt), BufTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(BufTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct VirtualTcpStream {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    pending_read: Vec<u8>,
    read_offset: usize,
}

impl AsyncRead for VirtualTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.read_offset < self.pending_read.len() {
            let avail = &self.pending_read[self.read_offset..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.read_offset += n;
            if self.read_offset >= self.pending_read.len() {
                self.pending_read.clear();
                self.read_offset = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.pending_read = chunk;
                    self.read_offset = n;
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl AsyncWrite for VirtualTcpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        match self.tx.try_send(buf.to_vec()) {
            Ok(()) => std::task::Poll::Ready(Ok(buf.len())),
            Err(mpsc::error::TrySendError::Full(_)) => std::task::Poll::Ready(Ok(0)),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                std::task::Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN closed")))
            }
        }
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

struct TcpBridgeEntry {
    to_app: mpsc::Sender<Vec<u8>>,
    from_app: mpsc::Receiver<Vec<u8>>,
    write_buf: VecDeque<u8>,
    app_closed: bool,
}

/// Run the pure-Rust TUN userspace TCP/IP + UDP NAT loop over raw IP packet channels.
pub async fn run_tun_stack(
    ctx: Arc<RouterContext>,
    mut tun_in_rx: mpsc::Receiver<Vec<u8>>,
    tun_out_tx: mpsc::Sender<Vec<u8>>,
) {
    let mtu = ctx.cfg.tun_mtu.clamp(1280, 9000);
    let mut dev = ChannelTunDevice::new(mtu);
    let mut iface_cfg = Config::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x4e61_6976_6555_6f54;
    let mut iface = Interface::new(iface_cfg, &mut dev, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(172, 19, 0, 1), 30));
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv6(Ipv6Address::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1)),
            126,
        ));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(172, 19, 0, 2));
    let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Address::new(
        0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2,
    ));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_bridges: HashMap<SocketHandle, TcpBridgeEntry> = HashMap::new();
    let mut active_tuples: HashMap<(SocketAddr, SocketAddr), SocketHandle> = HashMap::new();

    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<UdpReply>(256);
    let udp_pool = UdpRelayPool::new(ctx.clone(), udp_reply_tx);

    let tcp_buf_size = 65535usize;
    let mut tick = tokio::time::interval(Duration::from_millis(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    ctx.logs
        .push(LogCategory::Router, format!("TUN smoltcp stack started (mtu={mtu})"));

    loop {
        while let Ok(reply) = udp_reply_rx.try_recv() {
            if let Some(ip_pkt) = build_udp_ip_packet(reply.src, reply.dst, &reply.payload) {
                dev.tx_queue.push_back(ip_pkt);
            }
        }

        while let Ok(pkt) = tun_in_rx.try_recv() {
            ingest_packet(
                &pkt,
                &ctx,
                &udp_pool,
                &mut dev,
                &mut sockets,
                &mut tcp_bridges,
                &mut active_tuples,
                tcp_buf_size,
            );
        }

        iface.poll(SmolInstant::now(), &mut dev, &mut sockets);

        let mut dead_handles = Vec::new();
        for (&handle, entry) in tcp_bridges.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            if sock.can_recv() {
                let _ = sock.recv(|data| {
                    if data.is_empty() {
                        (0, ())
                    } else if entry.to_app.try_send(data.to_vec()).is_ok() {
                        (data.len(), ())
                    } else {
                        (0, ())
                    }
                });
            }
            while entry.write_buf.len() < tcp_buf_size {
                match entry.from_app.try_recv() {
                    Ok(chunk) => entry.write_buf.extend(chunk),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        entry.app_closed = true;
                        break;
                    }
                }
            }
            if sock.can_send() && !entry.write_buf.is_empty() {
                let (s1, _) = entry.write_buf.as_slices();
                if !s1.is_empty() {
                    if let Ok(sent) = sock.send_slice(s1) {
                        entry.write_buf.drain(..sent);
                    }
                }
            }
            if entry.app_closed && entry.write_buf.is_empty() && sock.is_open() {
                sock.close();
            }
            if matches!(sock.state(), TcpState::Closed | TcpState::TimeWait) {
                dead_handles.push(handle);
            }
        }

        for handle in dead_handles {
            tcp_bridges.remove(&handle);
            active_tuples.retain(|_, h| *h != handle);
            sockets.remove(handle);
        }

        iface.poll(SmolInstant::now(), &mut dev, &mut sockets);

        while let Some(out_pkt) = dev.tx_queue.pop_front() {
            if tun_out_tx.try_send(out_pkt).is_err() {
                // Drop gracefully on backpressure
            }
        }

        tokio::select! {
            _ = tick.tick() => {}
            pkt = tun_in_rx.recv() => {
                match pkt {
                    Some(p) => ingest_packet(
                        &p,
                        &ctx,
                        &udp_pool,
                        &mut dev,
                        &mut sockets,
                        &mut tcp_bridges,
                        &mut active_tuples,
                        tcp_buf_size,
                    ),
                    None => break,
                }
            }
            Some(reply) = udp_reply_rx.recv() => {
                if let Some(ip_pkt) = build_udp_ip_packet(reply.src, reply.dst, &reply.payload) {
                    dev.tx_queue.push_back(ip_pkt);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ingest_packet(
    pkt: &[u8],
    ctx: &Arc<RouterContext>,
    udp_pool: &Arc<UdpRelayPool>,
    dev: &mut ChannelTunDevice,
    sockets: &mut SocketSet<'_>,
    tcp_bridges: &mut HashMap<SocketHandle, TcpBridgeEntry>,
    active_tuples: &mut HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    tcp_buf_size: usize,
) {
    match inspect_ip_packet(pkt) {
        Some(IpPacketInfo::Udp { src, dst, payload }) => {
            let pool = udp_pool.clone();
            let data = payload.to_vec();
            tokio::spawn(async move {
                pool.handle_packet(src, dst, data).await;
            });
        }
        Some(IpPacketInfo::TcpSyn { src, dst }) => {
            if !active_tuples.contains_key(&(src, dst)) {
                let rx_buf = tcp::SocketBuffer::new(vec![0u8; tcp_buf_size]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; tcp_buf_size]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                sock.set_nagle_enabled(false);
                let listen_ep = IpListenEndpoint {
                    addr: Some(match dst.ip() {
                        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
                        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
                    }),
                    port: dst.port(),
                };
                if sock.listen(listen_ep).is_ok() {
                    let handle = sockets.add(sock);
                    let (to_app_tx, to_app_rx) = mpsc::channel(64);
                    let (from_app_tx, from_app_rx) = mpsc::channel(64);
                    tcp_bridges.insert(
                        handle,
                        TcpBridgeEntry {
                            to_app: to_app_tx,
                            from_app: from_app_rx,
                            write_buf: VecDeque::new(),
                            app_closed: false,
                        },
                    );
                    active_tuples.insert((src, dst), handle);
                    let vstream = VirtualTcpStream {
                        rx: to_app_rx,
                        tx: from_app_tx,
                        pending_read: Vec::new(),
                        read_offset: 0,
                    };
                    let c = ctx.clone();
                    tokio::spawn(async move {
                        let _ = relay_tcp(c, TargetAddr::Ip(dst), vstream, Vec::new()).await;
                    });
                }
            }
            dev.rx_queue.push_back(pkt.to_vec());
        }
        Some(IpPacketInfo::TcpOther) => {
            dev.rx_queue.push_back(pkt.to_vec());
        }
        None => {}
    }
}

enum IpPacketInfo<'a> {
    TcpSyn { src: SocketAddr, dst: SocketAddr },
    TcpOther,
    Udp { src: SocketAddr, dst: SocketAddr, payload: &'a [u8] },
}

fn inspect_ip_packet(pkt: &[u8]) -> Option<IpPacketInfo<'_>> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let proto = pkt[9];
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            classify_l4(proto, src_ip, dst_ip, &pkt[ihl..])
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let proto = pkt[6];
            let mut sb = [0u8; 16];
            let mut db = [0u8; 16];
            sb.copy_from_slice(&pkt[8..24]);
            db.copy_from_slice(&pkt[24..40]);
            classify_l4(
                proto,
                IpAddr::V6(Ipv6Addr::from(sb)),
                IpAddr::V6(Ipv6Addr::from(db)),
                &pkt[40..],
            )
        }
        _ => None,
    }
}

fn classify_l4<'a>(proto: u8, src_ip: IpAddr, dst_ip: IpAddr, l4: &'a [u8]) -> Option<IpPacketInfo<'a>> {
    match proto {
        6 if l4.len() >= 20 => {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let flags = l4[13];
            if (flags & 0x02) != 0 && (flags & 0x10) == 0 {
                Some(IpPacketInfo::TcpSyn {
                    src: SocketAddr::new(src_ip, src_port),
                    dst: SocketAddr::new(dst_ip, dst_port),
                })
            } else {
                Some(IpPacketInfo::TcpOther)
            }
        }
        17 if l4.len() >= 8 => {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            if udp_len < 8 || udp_len > l4.len() {
                return None;
            }
            Some(IpPacketInfo::Udp {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
                payload: &l4[8..udp_len],
            })
        }
        _ => None,
    }
}

pub fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src, dst) {
        (SocketAddr::V4(s4), SocketAddr::V4(d4)) => {
            let udp_len = 8 + payload.len();
            let total_len = 20 + udp_len;
            if total_len > 65535 {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6] = 0x40;
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&s4.ip().octets());
            pkt[16..20].copy_from_slice(&d4.ip().octets());
            let ip_ck = internet_checksum(&pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
            pkt[20..22].copy_from_slice(&s4.port().to_be_bytes());
            pkt[22..24].copy_from_slice(&d4.port().to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[28..].copy_from_slice(payload);
            let udp_ck = udp_v4_checksum(s4.ip().octets(), d4.ip().octets(), &pkt[20..]);
            pkt[26..28].copy_from_slice(&udp_ck.to_be_bytes());
            Some(pkt)
        }
        (SocketAddr::V6(s6), SocketAddr::V6(d6)) => {
            let udp_len = 8 + payload.len();
            if udp_len > 65535 {
                return None;
            }
            let mut pkt = vec![0u8; 40 + udp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s6.ip().octets());
            pkt[24..40].copy_from_slice(&d6.ip().octets());
            pkt[40..42].copy_from_slice(&s6.port().to_be_bytes());
            pkt[42..44].copy_from_slice(&d6.port().to_be_bytes());
            pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);
            let udp_ck = udp_v6_checksum(s6.ip().octets(), d6.ip().octets(), &pkt[40..]);
            pkt[46..48].copy_from_slice(&udp_ck.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_v4_checksum(src: [u8; 4], dst: [u8; 4], udp: &[u8]) -> u16 {
    let mut p = Vec::with_capacity(12 + udp.len());
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.push(0);
    p.push(17);
    p.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    p.extend_from_slice(udp);
    let ck = internet_checksum(&p);
    if ck == 0 { 0xffff } else { ck }
}

fn udp_v6_checksum(src: [u8; 16], dst: [u8; 16], udp: &[u8]) -> u16 {
    let mut p = Vec::with_capacity(40 + udp.len());
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&(udp.len() as u32).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 17]);
    p.extend_from_slice(udp);
    let ck = internet_checksum(&p);
    if ck == 0 { 0xffff } else { ck }
}
