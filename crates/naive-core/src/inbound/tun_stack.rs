//! Platform-agnostic pure-Rust `smoltcp` 0.12 IPv4/IPv6 TUN engine.
//! Shared identically across Android (VpnService fd), macOS (utun), Windows (Wintun), and Linux (/dev/net/tun).

use crate::inbound::{relay_tcp, RouterContext, UdpRelayPool, UdpReply};
use crate::log_buf::LogCategory;
use crate::socks5::TargetAddr;
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Notify};

const TCP_BUF_SIZE: usize = 65536;
const HALF_OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSING_TIMEOUT: Duration = Duration::from_secs(60);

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

/// Shared bounded byte pipe from `VirtualTcpStream::poll_write` to the `smoltcp` socket loop,
/// with proper `Poll::Pending` + `Waker` backpressure and clean half-close / abort signaling.
pub struct AppToTunPipe {
    buf: VecDeque<u8>,
    cap: usize,
    app_shutdown: bool,
    app_aborted: bool,
    tun_closed: bool,
    write_waker: Option<Waker>,
}

impl AppToTunPipe {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1024);
        Self {
            buf: VecDeque::with_capacity(cap.min(65536)),
            cap,
            app_shutdown: false,
            app_aborted: false,
            tun_closed: false,
            write_waker: None,
        }
    }

    /// Drain up to `max_bytes` from the pipe (waking any blocked writer if space freed).
    pub fn drain_into(&mut self, max_bytes: usize) -> (Vec<u8>, Option<Waker>) {
        let n = self.buf.len().min(max_bytes);
        let data: Vec<u8> = self.buf.drain(..n).collect();
        let waker = if n > 0 && self.buf.len() < self.cap {
            self.write_waker.take()
        } else {
            None
        };
        (data, waker)
    }

    pub fn is_app_shutdown(&self) -> bool {
        self.app_shutdown
    }

    pub fn is_app_aborted(&self) -> bool {
        self.app_aborted
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn close_from_tun(&mut self) -> Option<Waker> {
        self.tun_closed = true;
        self.write_waker.take()
    }
}

/// Async stream bridging a `smoltcp` userspace TCP socket with `relay_tcp` / `copy_bidirectional`.
pub struct VirtualTcpStream {
    rx: mpsc::Receiver<Vec<u8>>,
    app_to_tun: Arc<StdMutex<AppToTunPipe>>,
    tun_wake: Arc<Notify>,
    rx_paused: Arc<AtomicBool>,
    pending_read: Vec<u8>,
    read_offset: usize,
}

type VirtualTcpRxPausePair = (
    VirtualTcpStream,
    mpsc::Sender<Vec<u8>>,
    Arc<StdMutex<AppToTunPipe>>,
    Arc<AtomicBool>,
);

impl VirtualTcpStream {
    pub fn new_pair(
        write_cap: usize,
        tun_wake: Arc<Notify>,
    ) -> (Self, mpsc::Sender<Vec<u8>>, Arc<StdMutex<AppToTunPipe>>) {
        let (s, tx, pipe, _) = Self::new_pair_with_rx_pause(write_cap, tun_wake);
        (s, tx, pipe)
    }

    pub(crate) fn new_pair_with_rx_pause(
        write_cap: usize,
        tun_wake: Arc<Notify>,
    ) -> VirtualTcpRxPausePair {
        let (to_app_tx, to_app_rx) = mpsc::channel(64);
        let pipe = Arc::new(StdMutex::new(AppToTunPipe::new(write_cap)));
        let rx_paused = Arc::new(AtomicBool::new(false));
        let stream = Self {
            rx: to_app_rx,
            app_to_tun: pipe.clone(),
            tun_wake,
            rx_paused: rx_paused.clone(),
            pending_read: Vec::new(),
            read_offset: 0,
        };
        (stream, to_app_tx, pipe, rx_paused)
    }
}

impl AsyncRead for VirtualTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_offset < self.pending_read.len() {
            let avail = &self.pending_read[self.read_offset..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.read_offset += n;
            if self.read_offset >= self.pending_read.len() {
                self.pending_read.clear();
                self.read_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                if self.rx_paused.load(Ordering::Relaxed)
                    && self.rx_paused.swap(false, Ordering::AcqRel)
                {
                    self.tun_wake.notify_one();
                }
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.pending_read = chunk;
                    self.read_offset = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for VirtualTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut st = self.app_to_tun.lock().unwrap();
        if st.tun_closed || st.app_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP stream closed",
            )));
        }
        let space = st.cap.saturating_sub(st.buf.len());
        if space == 0 {
            st.write_waker = Some(cx.waker().clone());
            drop(st);
            self.tun_wake.notify_one();
            return Poll::Pending;
        }
        let n = buf.len().min(space);
        st.buf.extend(&buf[..n]);
        drop(st);
        self.tun_wake.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tun_wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.app_to_tun.lock().unwrap();
        st.app_shutdown = true;
        drop(st);
        self.tun_wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for VirtualTcpStream {
    fn drop(&mut self) {
        let mut st = self.app_to_tun.lock().unwrap();
        if !st.app_shutdown {
            st.app_aborted = true;
            st.app_shutdown = true;
        }
        drop(st);
        self.tun_wake.notify_one();
    }
}

struct TcpBridgeEntry {
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    app_to_tun: Arc<StdMutex<AppToTunPipe>>,
    rx_paused: Arc<AtomicBool>,
    last_active: Instant,
    fin_sent: bool,
}

impl TcpBridgeEntry {
    fn close_from_tun(&mut self) {
        self.to_app = None;
        let waker = self.app_to_tun.lock().unwrap().close_from_tun();
        if let Some(w) = waker {
            w.wake();
        }
    }
}

impl Drop for TcpBridgeEntry {
    fn drop(&mut self) {
        self.close_from_tun();
    }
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
    // In smoltcp 0.12, AnyIP ingress checks `self.has_ip_addr(default_router_addr)`.
    // The host TUN interface holds `.1` (`::1`) while this userspace stack holds `.2` (`::2`)
    // and routes default traffic through its own `.2` (`::2`) address so all AnyIP destinations
    // are accepted and host-sourced `.1` (`::1`) packets never collide with the stack's own IP.
    let stack_v4 = Ipv4Address::new(172, 19, 0, 2);
    let stack_v6 = Ipv6Address::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2);
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(stack_v4), 30));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(stack_v6), 126));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(stack_v4);
    let _ = iface.routes_mut().add_default_ipv6_route(stack_v6);

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_bridges: HashMap<SocketHandle, TcpBridgeEntry> = HashMap::new();
    let mut active_tuples: HashMap<(SocketAddr, SocketAddr), SocketHandle> = HashMap::new();
    let tun_wake = Arc::new(Notify::new());

    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<UdpReply>(256);
    let udp_pool = UdpRelayPool::new(ctx.clone(), udp_reply_tx);

    ctx.logs
        .push(LogCategory::Router, format!("TUN smoltcp stack started (mtu={mtu})"));

    'outer: loop {
        while let Ok(reply) = udp_reply_rx.try_recv() {
            if let Some(ip_pkt) = build_udp_ip_packet(reply.src, reply.dst, &reply.payload) {
                dev.tx_queue.push_back(ip_pkt);
            }
        }

        let mut ingested = 0usize;
        while ingested < 128 {
            match tun_in_rx.try_recv() {
                Ok(pkt) => {
                    ingested += 1;
                    ingest_packet(
                        &pkt,
                        &ctx,
                        &udp_pool,
                        &tun_wake,
                        &mut iface,
                        &mut dev,
                        &mut sockets,
                        &mut tcp_bridges,
                        &mut active_tuples,
                    );
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => break 'outer,
            }
        }

        for _ in 0..8 {
            if iface.poll(SmolInstant::now(), &mut dev, &mut sockets) == PollResult::None {
                break;
            }
        }

        let mut need_post_poll = false;
        let now = Instant::now();
        let mut dead_handles = Vec::new();
        for (&handle, entry) in tcp_bridges.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);

            // 1. TUN -> app (read from smoltcp socket into VirtualTcpStream rx)
            if let Some(ref tx) = entry.to_app {
                let mut app_rx_closed = false;
                while sock.can_recv() {
                    let mut consumed = 0usize;
                    let _ = sock.recv(|data| {
                        if data.is_empty() {
                            (0, ())
                        } else {
                            match tx.try_send(data.to_vec()) {
                                Ok(()) => {
                                    consumed = data.len();
                                    (data.len(), ())
                                }
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    entry.rx_paused.store(true, Ordering::Release);
                                    (0, ())
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    app_rx_closed = true;
                                    (0, ())
                                }
                            }
                        }
                    });
                    if consumed > 0 {
                        entry.last_active = now;
                        need_post_poll = true;
                    } else {
                        break;
                    }
                }
                // Deliver clean EOF to VirtualTcpStream only after peer actually sent FIN/closed
                // (never during Listen/SynReceived before the 3-way handshake completes!)
                let peer_finished = matches!(
                    sock.state(),
                    TcpState::CloseWait
                        | TcpState::Closing
                        | TcpState::LastAck
                        | TcpState::TimeWait
                        | TcpState::Closed
                );
                if app_rx_closed || (peer_finished && !sock.can_recv()) {
                    entry.to_app = None;
                }
            }

            // 2. app -> TUN (drain AppToTunPipe into smoltcp tx buffer & wake writers)
            let (aborted, shutdown_now, waker_to_wake, sent_any) = {
                let mut st = entry.app_to_tun.lock().unwrap();
                let mut sent_any = false;
                if !st.app_aborted {
                    while sock.can_send() && !st.buf.is_empty() {
                        let (s1, _) = st.buf.as_slices();
                        if s1.is_empty() {
                            break;
                        }
                        match sock.send_slice(s1) {
                            Ok(sent) if sent > 0 => {
                                st.buf.drain(..sent);
                                sent_any = true;
                            }
                            _ => break,
                        }
                    }
                }
                let waker = if sent_any && st.buf.len() < st.cap {
                    st.write_waker.take()
                } else {
                    None
                };
                let shutdown_now = st.app_shutdown && st.buf.is_empty();
                (st.app_aborted, shutdown_now, waker, sent_any)
            };
            if sent_any {
                entry.last_active = now;
                need_post_poll = true;
            }
            if let Some(w) = waker_to_wake {
                w.wake();
            }

            // 3. Half-close / abort transitions
            if aborted && sock.is_open() {
                sock.abort();
                need_post_poll = true;
            } else if shutdown_now && !entry.fin_sent && sock.may_send() {
                sock.close();
                entry.fin_sent = true;
                need_post_poll = true;
            }

            // 4. Reap closed, TimeWait, or stale half-open / closing sockets
            let state = sock.state();
            let idle = now.duration_since(entry.last_active);
            let is_stale_half_open =
                matches!(state, TcpState::Listen | TcpState::SynReceived) && idle > HALF_OPEN_TIMEOUT;
            let is_stale_closing = matches!(
                state,
                TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck
            ) && idle > CLOSING_TIMEOUT;

            if is_stale_half_open || is_stale_closing {
                sock.abort();
                need_post_poll = true;
                dead_handles.push(handle);
            } else if matches!(state, TcpState::Closed | TcpState::TimeWait) {
                dead_handles.push(handle);
            }
        }

        for handle in dead_handles {
            if let Some(mut entry) = tcp_bridges.remove(&handle) {
                entry.close_from_tun();
            }
            active_tuples.retain(|_, h| *h != handle);
            sockets.remove(handle);
            need_post_poll = true;
        }

        if need_post_poll {
            for _ in 0..8 {
                if iface.poll(SmolInstant::now(), &mut dev, &mut sockets) == PollResult::None {
                    break;
                }
            }
        }

        while let Some(out_pkt) = dev.tx_queue.pop_front() {
            match tun_out_tx.try_send(out_pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Drop gracefully on TUN writer backpressure
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break 'outer,
            }
        }

        // Event-driven sleep using smoltcp's own `poll_delay`:
        // - Zero wakeups (0.0% CPU) when idle with no active TCP sockets
        // - Never spin below 20ms (backpressured sockets returning 0ms sleep 25ms, never 500 Hz!)
        // - Active packets always wake in <0.1ms via `tun_in_rx` / `udp_reply_rx` / `tun_wake`
        let poll_wait: Option<Duration> = match iface.poll_delay(SmolInstant::now(), &sockets) {
            Some(d) => {
                let ms = d.total_millis();
                Some(Duration::from_millis(if ms == 0 { 25 } else { ms.clamp(20, 1000) }))
            }
            None if !tcp_bridges.is_empty() => Some(Duration::from_secs(5)),
            None => None,
        };

        tokio::select! {
            _ = tun_wake.notified() => {}
            _ = async {
                match poll_wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
            pkt = tun_in_rx.recv() => {
                match pkt {
                    Some(p) => ingest_packet(
                        &p,
                        &ctx,
                        &udp_pool,
                        &tun_wake,
                        &mut iface,
                        &mut dev,
                        &mut sockets,
                        &mut tcp_bridges,
                        &mut active_tuples,
                    ),
                    None => break 'outer,
                }
            }
            Some(reply) = udp_reply_rx.recv() => {
                if let Some(ip_pkt) = build_udp_ip_packet(reply.src, reply.dst, &reply.payload) {
                    dev.tx_queue.push_back(ip_pkt);
                }
            }
        }
    }

    // Wake and clean up all active virtual TCP streams on shutdown
    for (_, mut entry) in tcp_bridges.drain() {
        entry.close_from_tun();
    }
}

#[allow(clippy::too_many_arguments)]
fn ingest_packet(
    pkt: &[u8],
    ctx: &Arc<RouterContext>,
    udp_pool: &Arc<UdpRelayPool>,
    tun_wake: &Arc<Notify>,
    iface: &mut Interface,
    dev: &mut ChannelTunDevice,
    sockets: &mut SocketSet<'_>,
    tcp_bridges: &mut HashMap<SocketHandle, TcpBridgeEntry>,
    active_tuples: &mut HashMap<(SocketAddr, SocketAddr), SocketHandle>,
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
            // Flush prior queued packets before adding a listening socket so SYN matches its exact handle
            if !dev.rx_queue.is_empty() {
                iface.poll(SmolInstant::now(), dev, sockets);
            }
            // Reclaim any already-closed handle for the same 4-tuple on rapid port reuse
            if let Some(&old_handle) = active_tuples.get(&(src, dst)) {
                let stale = matches!(
                    sockets.get::<tcp::Socket>(old_handle).state(),
                    TcpState::Closed | TcpState::TimeWait
                );
                if stale {
                    active_tuples.remove(&(src, dst));
                    if let Some(mut entry) = tcp_bridges.remove(&old_handle) {
                        entry.close_from_tun();
                    }
                    sockets.remove(old_handle);
                }
            }

            let created_new = if let Entry::Vacant(vacant) = active_tuples.entry((src, dst)) {
                let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                sock.set_nagle_enabled(false);
                sock.set_timeout(Some(SmolDuration::from_secs(60)));
                sock.set_keep_alive(Some(SmolDuration::from_secs(45)));
                let listen_ep = IpListenEndpoint {
                    addr: Some(match dst.ip() {
                        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
                        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
                    }),
                    port: dst.port(),
                };
                if sock.listen(listen_ep).is_ok() {
                    let handle = sockets.add(sock);
                    let (vstream, to_app_tx, app_to_tun, rx_paused) =
                        VirtualTcpStream::new_pair_with_rx_pause(TCP_BUF_SIZE, tun_wake.clone());
                    tcp_bridges.insert(
                        handle,
                        TcpBridgeEntry {
                            to_app: Some(to_app_tx),
                            app_to_tun,
                            rx_paused,
                            last_active: Instant::now(),
                            fin_sent: false,
                        },
                    );
                    vacant.insert(handle);
                    let c = ctx.clone();
                    tokio::spawn(async move {
                        let _ = relay_tcp(c, TargetAddr::Ip(dst), vstream, Vec::new()).await;
                    });
                    true
                } else {
                    false
                }
            } else {
                false
            };

            dev.rx_queue.push_back(pkt.to_vec());
            if created_new {
                // Immediately bind the newly added listening socket to this SYN's 4-tuple
                iface.poll(SmolInstant::now(), dev, sockets);
            }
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
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                return None;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff;
            let proto = pkt[9];
            if frag != 0 {
                return if proto == 6 {
                    Some(IpPacketInfo::TcpOther)
                } else {
                    None
                };
            }
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            classify_l4(proto, src_ip, dst_ip, &pkt[ihl..total_len])
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let end = 40usize.checked_add(payload_len)?;
            if end > pkt.len() {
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
                &pkt[40..end],
            )
        }
        _ => None,
    }
}

/// Returns true if `(ip, port)` is the virtual TUN DNS endpoint (`172.19.0.2:53` or `[fdfe:dcba:9876::2]:53`).
#[inline]
pub fn is_tun_virtual_dns(ip: IpAddr, port: u16) -> bool {
    if port != 53 {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4 == Ipv4Addr::new(172, 19, 0, 2),
        IpAddr::V6(v6) => {
            if let Some(m) = v6.to_ipv4_mapped() {
                m == Ipv4Addr::new(172, 19, 0, 2)
            } else {
                v6 == Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2)
            }
        }
    }
}

/// Returns true if `ip` belongs to the local TUN interface subnet (`172.19.0.0/30` or `fdfe:dcba:9876::/126`).
#[inline]
pub fn is_tun_interface_subnet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            (u32::from(v4) & 0xffff_fffc) == u32::from(Ipv4Addr::new(172, 19, 0, 0))
        }
        IpAddr::V6(v6) => {
            if let Some(m) = v6.to_ipv4_mapped() {
                (u32::from(m) & 0xffff_fffc) == u32::from(Ipv4Addr::new(172, 19, 0, 0))
            } else {
                (u128::from(v6) & !3u128)
                    == u128::from(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 0))
            }
        }
    }
}

/// Filter out non-routable OS broadcast/multicast/link-local noise (Windows SSDP, mDNS,
/// LLMNR, NetBIOS, WS-Discovery, IPv6 ff02::*) and non-DNS probes targeting the TUN subnet
/// (`172.19.0.0/30`, `fdfe:dcba:9876::/126`) before spawning Tokio tasks or UoT sessions.
fn is_routable_tun_dst(ip: IpAddr, port: u16) -> bool {
    if is_tun_virtual_dns(ip, port) {
        return true;
    }
    if is_tun_interface_subnet(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !(v6.is_multicast() || v6.is_unspecified() || v6.is_loopback() || is_link_local)
        }
    }
}

fn classify_l4<'a>(proto: u8, src_ip: IpAddr, dst_ip: IpAddr, l4: &'a [u8]) -> Option<IpPacketInfo<'a>> {
    match proto {
        6 if l4.len() >= 20 => {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            if !is_routable_tun_dst(dst_ip, dst_port) {
                return None;
            }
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
            if !is_routable_tun_dst(dst_ip, dst_port) {
                return None;
            }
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
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_be_bytes(*c) as u32;
    }
    if let Some(&last) = rem.first() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_dst_filter_blocks_multicast_broadcast_link_local_and_allows_virtual_dns() {
        // Virtual TUN DNS must always pass
        assert!(is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53));
        assert!(is_routable_tun_dst(
            IpAddr::V6(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2)),
            53
        ));
        // Public unicast passes
        assert!(is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443));
        assert!(is_routable_tun_dst("2606:4700:4700::1111".parse().unwrap(), 443));
        // Windows SSDP / mDNS / LLMNR / NetBIOS / broadcast / link-local must drop
        assert!(!is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353));
        assert!(!is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900));
        assert!(!is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), 67));
        assert!(!is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 3)), 137));
        assert!(!is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2)), 5355));
        assert!(!is_routable_tun_dst("ff02::fb".parse().unwrap(), 5353));
        assert!(!is_routable_tun_dst("fe80::1".parse().unwrap(), 547));
        // Non-DNS probes targeting TUN's own /30 or /126 addresses (e.g. Windows SMB 445, DoH 443, HTTP 80) MUST drop
        assert!(!is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 445));
        assert!(!is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 53));
        assert!(!is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 80));
        assert!(!is_routable_tun_dst(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 443));
        assert!(!is_routable_tun_dst("fdfe:dcba:9876::1".parse().unwrap(), 445));
        assert!(!is_routable_tun_dst("fdfe:dcba:9876::2".parse().unwrap(), 443));
    }
}
