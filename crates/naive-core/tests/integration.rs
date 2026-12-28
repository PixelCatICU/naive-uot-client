use naive_core::config::{AppConfig, DnsConfig, DnsMode, NodeConfig, RoutingMode};
use naive_core::controller::EngineController;
use naive_core::dns::fakeip::{is_rfc2544_benchmark, FakeIpPool};
use naive_core::dns::wire::{
    build_ip_response, build_query, extract_answer_ips, parse_question, QTYPE_A, QTYPE_AAAA,
};
use naive_core::dns::SplitDnsService;
use naive_core::inbound::mixed::{parse_http_proxy_uri, serve_mixed_listener};
use naive_core::inbound::tun_stack::{build_udp_ip_packet, run_tun_stack, VirtualTcpStream};
use naive_core::inbound::{DirectDnsCache, RouterContext, TrafficStats, UpstreamManager};
use naive_core::log_buf::LogStore;
use naive_core::naive_proc::{build_naive_json, locate_naive_binary, query_naive_version};
use naive_core::router::{Action, RuleEngine};
use naive_core::sniff::sniff_tcp;
use naive_core::socks5::TargetAddr;
use naive_core::uot::{
    read_uot_packet, read_v2_request, write_uot_packet, UotConn, UOT_V1_MAGIC_HOST,
    UOT_V2_MAGIC_HOST,
};
use naive_core::updater::{
    format_utc_timestamp, install_binary_with_rollback, list_rule_metas, rollback_single_rule,
    select_app_release_asset, validate_rule_payload,
};
use naive_core::uri::{format_naive_uri, parse_import_text, render_qr_rgba};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), seq));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

async fn spawn_mock_uot_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = handle_mock(stream).await;
            });
        }
    });
    addr
}

async fn handle_mock(mut stream: TcpStream) -> std::io::Result<()> {
    let mut g = [0u8; 3];
    stream.read_exact(&mut g).await?;
    stream.write_all(&[0x05, 0x00]).await?;
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    let mut len = [0u8; 1];
    stream.read_exact(&mut len).await?;
    let mut dom = vec![0u8; len[0] as usize];
    stream.read_exact(&mut dom).await?;
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    let host = String::from_utf8_lossy(&dom).into_owned();
    let (is_connect, fixed) = if host == UOT_V2_MAGIC_HOST {
        let (ic, dst) = read_v2_request(&mut stream).await?;
        (ic, Some(dst))
    } else if host == UOT_V1_MAGIC_HOST {
        (false, None)
    } else {
        return Ok(());
    };

    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let mut buf = vec![0u8; 2048];
    loop {
        let Ok((addr_opt, payload)) = read_uot_packet(&mut stream, is_connect).await else {
            break;
        };
        let target = addr_opt.or_else(|| fixed.clone()).unwrap();
        if let TargetAddr::Ip(sa) = target {
            udp.send_to(&payload, sa).await?;
            let (n, peer) = udp.recv_from(&mut buf).await?;
            write_uot_packet(&mut stream, is_connect, &TargetAddr::Ip(peer), &buf[..n]).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_uot_v2_and_v1_roundtrip() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 1024];
        while let Ok((n, p)) = echo.recv_from(&mut b).await {
            let _ = echo.send_to(&b[..n], p).await;
        }
    });

    let proxy = spawn_mock_uot_server().await.to_string();
    let mut c2 = UotConn::dial_multiplexed(&proxy, 2, Duration::from_secs(3))
        .await
        .unwrap();
    c2.send_packet(&TargetAddr::Ip(echo_addr), b"ping-v2")
        .await
        .unwrap();
    let (_, d2) = c2.recv_packet().await.unwrap();
    assert_eq!(d2, b"ping-v2");

    // Connected v2 mode
    let mut c2c = UotConn::dial_connected(&proxy, 2, TargetAddr::Ip(echo_addr), Duration::from_secs(3))
        .await
        .unwrap();
    c2c.send_packet(&TargetAddr::Ip(echo_addr), b"ping-v2-conn")
        .await
        .unwrap();
    let (_, d2c) = c2c.recv_packet().await.unwrap();
    assert_eq!(d2c, b"ping-v2-conn");
    c2c.shutdown().await.unwrap();

    let mut c1 = UotConn::dial_multiplexed(&proxy, 1, Duration::from_secs(3))
        .await
        .unwrap();
    c1.send_packet(&TargetAddr::Ip(echo_addr), b"ping-v1")
        .await
        .unwrap();
    let (_, d1) = c1.recv_packet().await.unwrap();
    assert_eq!(d1, b"ping-v1");

    // Reject empty FQDN and oversized payload
    let mut sink = Vec::<u8>::new();
    assert!(write_uot_packet(&mut sink, false, &TargetAddr::Domain(String::new(), 53), b"hi")
        .await
        .is_err());
    let oversized = vec![0u8; 65508];
    assert!(write_uot_packet(&mut sink, true, &TargetAddr::Ip(echo_addr), &oversized)
        .await
        .is_err());
}

#[test]
fn test_uri_qr_and_backup_roundtrip() {
    let nodes = parse_import_text(
        "naive+https://cat%401:pass%3Aword@vps.example.com:443?padding=1&uot=2#Tokyo-UoT",
    );
    assert_eq!(nodes.len(), 1);
    let uri = format_naive_uri(&nodes[0]);
    assert!(uri.starts_with("naive+https://cat%401:pass%3Aword@vps.example.com:443"));
    assert!(uri.ends_with("#Tokyo-UoT"));

    // Invalid port 0 must be rejected
    assert!(parse_import_text("naive+https://user:pass@vps.example.com:0").is_empty());

    let (w, h, rgba) = render_qr_rgba(&uri, 4).unwrap();
    assert_eq!(w, h);
    assert!(w >= 100);
    assert_eq!(rgba.len(), (w * h * 4) as usize);

    let dir = unique_temp_dir("naive_client_bak");
    let rules = dir.join("rules");
    fs::create_dir_all(&rules).unwrap();
    fs::write(rules.join("custom_direct.txt"), "intranet.local\n").unwrap();
    fs::write(rules.join("custom_proxy.txt"), "openai.com\n").unwrap();

    let active_id = nodes[0].id.clone();
    let cfg = AppConfig {
        nodes,
        active_node_id: active_id,
        routing_mode: RoutingMode::ProxyForeign,
        ..AppConfig::default()
    };

    let backup_json = cfg.export_backup_json(&rules).unwrap();
    let restore_dir = dir.join("restored");
    let restore_rules = restore_dir.join("rules");
    let restored =
        AppConfig::import_backup_json(&backup_json, &restore_dir, &restore_rules).unwrap();
    assert_eq!(restored.nodes.len(), 1);
    assert_eq!(restored.routing_mode, RoutingMode::ProxyForeign);
    assert_eq!(
        fs::read_to_string(restore_rules.join("custom_proxy.txt")).unwrap(),
        "openai.com\n"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(restore_dir.join("config.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "config.json must be private 0600 on Unix");
    }

    // Unsupported schema_version must be rejected
    let bad_schema = backup_json.replace("\"schema_version\": 1", "\"schema_version\": 99");
    assert!(AppConfig::import_backup_json(&bad_schema, &restore_dir, &restore_rules).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_routing_dns_and_rule_validation() {
    assert!(validate_rule_payload("<html><body>404</body></html>", 1).is_err());
    assert!(validate_rule_payload("{\"message\":\"API rate limit exceeded\"}", 1).is_err());
    assert!(validate_rule_payload("google.com\0bad\n", 1).is_err());
    assert!(validate_rule_payload("\u{feff}google.com\nyoutube.com\n", 2).is_ok());

    let dir = unique_temp_dir("naive_client_rt");
    fs::write(dir.join("chinalist.txt"), "baidu.com\n").unwrap();
    fs::write(dir.join("gfwlist.txt"), "google.com\n").unwrap();
    fs::write(dir.join("adblock.txt"), "ads.example.com\n").unwrap();

    let cfg = AppConfig {
        routing_mode: RoutingMode::BypassCn,
        dns: DnsConfig {
            mode: DnsMode::Fakeip,
            filter_proxy_aaaa: true,
            ..DnsConfig::default()
        },
        ..AppConfig::default()
    };
    let eng = RuleEngine::build(&cfg, &dir, &[]);
    assert_eq!(
        eng.decide(Some("www.baidu.com"), None, false, 443),
        Action::Direct
    );
    assert_eq!(
        eng.decide(Some("www.google.com"), None, false, 443),
        Action::Proxy
    );
    assert_eq!(
        eng.decide(Some("www.google.com"), None, true, 443),
        Action::Block
    );
    assert_eq!(
        eng.decide(Some("ads.example.com"), None, false, 443),
        Action::Block
    );
    assert_eq!(
        eng.decide(None, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))), false, 443),
        Action::Direct
    );

    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        Arc::new(RwLock::new(eng)),
        Arc::new(|| "127.0.0.1:10808".to_string()),
    );
    let q_ad = build_query(0x1001, "ads.example.com", QTYPE_A);
    let r_ad = dns.handle_query(&q_ad).await.unwrap();
    assert_eq!(r_ad[3] & 0x0f, 3);

    let q_v6 = build_query(0x1002, "www.google.com", QTYPE_AAAA);
    let r_v6 = dns.handle_query(&q_v6).await.unwrap();
    assert_eq!(u16::from_be_bytes([r_v6[6], r_v6[7]]), 0);

    let q_v4 = build_query(0x1003, "www.google.com", QTYPE_A);
    let r_v4 = dns.handle_query(&q_v4).await.unwrap();
    let ips = extract_answer_ips(&r_v4);
    assert_eq!(ips.len(), 1);
    assert!(dns.is_fake_ip(ips[0]));
    assert_eq!(dns.lookup_domain(ips[0]).as_deref(), Some("www.google.com"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_virtual_tcp_stream_backpressure_and_half_close() {
    let wake = Arc::new(Notify::new());
    // Intentionally tiny 2048-byte pipe capacity to force heavy backpressure on a 16 KiB write
    let (mut stream, to_app_tx, pipe) = VirtualTcpStream::new_pair(2048, wake.clone());

    let payload: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let pipe_reader = pipe.clone();
    let wake_reader = wake.clone();
    let drain_task = tokio::spawn(async move {
        let mut received = Vec::with_capacity(expected.len());
        while received.len() < expected.len() {
            let (chunk, waker) = pipe_reader.lock().unwrap().drain_into(512);
            if let Some(w) = waker {
                w.wake();
            }
            if chunk.is_empty() {
                wake_reader.notified().await;
            } else {
                received.extend_from_slice(&chunk);
                tokio::task::yield_now().await;
            }
        }
        received
    });

    // Must complete cleanly via Poll::Pending + Waker, NEVER failing with ErrorKind::WriteZero!
    tokio::time::timeout(Duration::from_secs(5), stream.write_all(&payload))
        .await
        .expect("backpressured write timed out")
        .expect("backpressured write failed with WriteZero or IO error");

    let received = tokio::time::timeout(Duration::from_secs(5), drain_task)
        .await
        .expect("drain timed out")
        .unwrap();
    assert_eq!(received, payload);

    // Half-close: shutdown write side while continuing to read from TUN -> app
    stream.shutdown().await.unwrap();
    {
        let st = pipe.lock().unwrap();
        assert!(st.is_app_shutdown());
        assert!(!st.is_app_aborted());
    }
    to_app_tx.send(b"hello-after-fin".to_vec()).await.unwrap();
    let mut rbuf = [0u8; 32];
    let n = stream.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"hello-after-fin");

    // Dropping TUN sender delivers clean EOF
    drop(to_app_tx);
    let n2 = stream.read(&mut rbuf).await.unwrap();
    assert_eq!(n2, 0);

    // Test abrupt drop (without shutdown) sets app_aborted so TUN sends RST
    let wake2 = Arc::new(Notify::new());
    let (stream2, _tx2, pipe2) = VirtualTcpStream::new_pair(1024, wake2);
    drop(stream2);
    assert!(pipe2.lock().unwrap().is_app_aborted());

    // Test close_from_tun immediately wakes a blocked writer with BrokenPipe
    let wake3 = Arc::new(Notify::new());
    let (mut stream3, _tx3, pipe3) = VirtualTcpStream::new_pair(1024, wake3);
    let filler = vec![0xAA; 1024];
    stream3.write_all(&filler).await.unwrap(); // fills cap completely
    let blocked_writer = tokio::spawn(async move { stream3.write_all(b"more").await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    if let Some(w) = pipe3.lock().unwrap().close_from_tun() {
        w.wake();
    }
    let err = tokio::time::timeout(Duration::from_secs(2), blocked_writer)
        .await
        .expect("blocked writer did not wake on TUN close")
        .unwrap()
        .expect_err("expected BrokenPipe");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn test_tun_stack_udp_dns_interception_and_ipv6_packet_builder() {
    let dir = unique_temp_dir("naive_tun_dns");
    fs::write(dir.join("gfwlist.txt"), "google.com\n").unwrap();

    let cfg = AppConfig {
        routing_mode: RoutingMode::BypassCn,
        dns: DnsConfig {
            enabled: true,
            mode: DnsMode::Fakeip,
            ..DnsConfig::default()
        },
        ..AppConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg, &dir, &[])));
    let logs = LogStore::new(64);
    let upstream = UpstreamManager::new("127.0.0.1:1".to_string(), None, false, logs.clone());
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(|| "127.0.0.1:1".to_string()),
    );
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns: dns.clone(),
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
        logs,
        so_mark: 0,
        outbound_ifindex: 0,
        mixed_listen_port: 0,
    });

    let (in_tx, in_rx) = mpsc::channel(32);
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let tun_task = tokio::spawn(run_tun_stack(ctx, in_rx, out_tx));

    let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54321);
    let dns_srv = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let query = build_query(0x7788, "www.google.com", QTYPE_A);
    let pkt = build_udp_ip_packet(client, dns_srv, &query).unwrap();
    in_tx.send(pkt).await.unwrap();

    let reply_pkt = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .expect("TUN DNS reply timeout")
        .expect("TUN channel closed");
    assert_eq!(reply_pkt[0] >> 4, 4);
    assert_eq!(reply_pkt[9], 17); // UDP
    let dns_resp = &reply_pkt[28..];
    assert_eq!(&dns_resp[0..2], &[0x77, 0x88]);
    let ips = extract_answer_ips(dns_resp);
    assert_eq!(ips.len(), 1);
    assert!(dns.is_fake_ip(ips[0]));

    // Verify IPv6 UDP packet builder too
    let s6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfdfe, 0, 0, 0, 0, 0, 0, 1)), 5000);
    let d6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfdfe, 0, 0, 0, 0, 0, 0, 2)), 53);
    let v6_pkt = build_udp_ip_packet(s6, d6, b"hello-v6").unwrap();
    assert_eq!(v6_pkt[0] >> 4, 6);
    assert_eq!(v6_pkt[6], 17);
    assert_eq!(&v6_pkt[48..], b"hello-v6");

    // Dropping in_tx cleanly terminates run_tun_stack
    drop(in_tx);
    tokio::time::timeout(Duration::from_secs(2), tun_task)
        .await
        .expect("run_tun_stack did not exit cleanly")
        .unwrap();

    let _ = fs::remove_dir_all(&dir);
}

fn build_ipv4_tcp_packet(
    src: std::net::SocketAddrV4,
    dst: std::net::SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    fn cksum(data: &[u8]) -> u16 {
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

    let tcp_len = 20 + payload.len();
    let total_len = 20 + tcp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src.ip().octets());
    pkt[16..20].copy_from_slice(&dst.ip().octets());
    let ip_ck = cksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
    pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5 (20 bytes)
    pkt[33] = flags;
    pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
    pkt[40..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&src.ip().octets());
    pseudo.extend_from_slice(&dst.ip().octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let tcp_ck = cksum(&pseudo);
    pkt[36..38].copy_from_slice(&tcp_ck.to_be_bytes());
    pkt
}

fn build_ipv6_tcp_syn(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
) -> Vec<u8> {
    fn cksum(data: &[u8]) -> u16 {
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

    let tcp_len = 20usize;
    let mut pkt = vec![0u8; 40 + tcp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt[6] = 6; // TCP
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..48].copy_from_slice(&seq.to_be_bytes());
    pkt[52] = 0x50;
    pkt[53] = 0x02; // SYN
    pkt[54..56].copy_from_slice(&65535u16.to_be_bytes());

    let mut pseudo = Vec::with_capacity(40 + tcp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 6]);
    pseudo.extend_from_slice(&pkt[40..]);
    let tcp_ck = cksum(&pseudo);
    pkt[56..58].copy_from_slice(&tcp_ck.to_be_bytes());
    pkt
}

#[tokio::test]
async fn test_tun_stack_smoltcp_anyip_tcp_handshake_and_echo_v4_and_v6() {
    // End-to-end verification of smoltcp 0.12 AnyIP ingress/egress for BOTH IPv4 and IPv6:
    // Client (172.19.0.1) connects to an arbitrary remote IP (198.51.100.88:echo_port) via
    // Direct loopback mock SOCKS5 proxy, completing SYN -> SYN-ACK -> ACK -> DATA -> ECHO!
    let mock_socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_socks_addr = mock_socks.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_socks.accept().await {
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                if s.read_exact(&mut g).await.is_err() {
                    return;
                }
                let _ = s.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if s.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                match hdr[3] {
                    0x01 => {
                        let mut b = [0u8; 6];
                        let _ = s.read_exact(&mut b).await;
                    }
                    0x04 => {
                        let mut b = [0u8; 18];
                        let _ = s.read_exact(&mut b).await;
                    }
                    0x03 => {
                        let mut l = [0u8; 1];
                        let _ = s.read_exact(&mut l).await;
                        let mut b = vec![0u8; l[0] as usize + 2];
                        let _ = s.read_exact(&mut b).await;
                    }
                    _ => return,
                }
                let _ = s
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                // Echo back whatever arrives over the tunneled TCP stream
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    if n > 0 {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                }
            });
        }
    });

    let dir = unique_temp_dir("naive_tun_tcp");
    let cfg = AppConfig {
        routing_mode: RoutingMode::Global,
        ..AppConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg, &dir, &[])));
    let logs = LogStore::new(64);
    let upstream = UpstreamManager::new(mock_socks_addr.to_string(), None, false, logs.clone());
    let up_dns = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || up_dns.active_socks()),
    );
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns,
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
        logs,
        so_mark: 0,
        outbound_ifindex: 0,
        mixed_listen_port: 0,
    });

    let (in_tx, in_rx) = mpsc::channel(64);
    let (out_tx, mut out_rx) = mpsc::channel(64);
    let tun_task = tokio::spawn(run_tun_stack(ctx, in_rx, out_tx));

    // 1. IPv4 AnyIP full TCP 3-way handshake + data echo
    let cli_ep = std::net::SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 45001);
    let dst_ep = std::net::SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 88), 80);
    let cli_seq = 1000u32;

    let syn = build_ipv4_tcp_packet(cli_ep, dst_ep, cli_seq, 0, 0x02, &[]);
    in_tx.send(syn).await.unwrap();

    // Expect SYN-ACK from smoltcp (proves AnyIP accepted packet to 198.51.100.88!)
    let syn_ack = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .expect("timed out waiting for IPv4 SYN-ACK (AnyIP route bug?)")
        .expect("TUN closed");
    assert_eq!(syn_ack[0] >> 4, 4);
    assert_eq!(syn_ack[9], 6);
    let ihl = ((syn_ack[0] & 0x0f) as usize) * 4;
    let flags = syn_ack[ihl + 13];
    assert_eq!(flags & 0x12, 0x12, "expected SYN+ACK flags, got 0x{flags:02x}");
    let srv_seq = u32::from_be_bytes([
        syn_ack[ihl + 4],
        syn_ack[ihl + 5],
        syn_ack[ihl + 6],
        syn_ack[ihl + 7],
    ]);

    // Send ACK + PSH data payload
    let payload = b"GET / HTTP/1.1\r\nHost: anyip.test\r\n\r\n";
    let ack_data = build_ipv4_tcp_packet(
        cli_ep,
        dst_ep,
        cli_seq + 1,
        srv_seq.wrapping_add(1),
        0x18, // PSH+ACK
        payload,
    );
    in_tx.send(ack_data).await.unwrap();

    // Collect echoed payload from TUN output packets
    let mut echoed = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while echoed.len() < payload.len() && tokio::time::Instant::now() < deadline {
        if let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_millis(500), out_rx.recv()).await
        {
            if (pkt[0] >> 4) == 4 && pkt[9] == 6 {
                let h = ((pkt[0] & 0x0f) as usize) * 4;
                let tcp_hdr = ((pkt[h + 12] >> 4) as usize) * 4;
                if h + tcp_hdr < pkt.len() {
                    echoed.extend_from_slice(&pkt[h + tcp_hdr..]);
                }
            }
        }
    }
    assert_eq!(echoed, payload, "IPv4 TUN TCP echo mismatch");

    // 2. IPv6 AnyIP TCP SYN -> SYN-ACK verification
    let cli_v6 = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
    let dst_v6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
    let syn6 = build_ipv6_tcp_syn(cli_v6, dst_v6, 45002, 443, 5000);
    in_tx.send(syn6).await.unwrap();

    let mut got_v6_synack = false;
    let deadline6 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline6 {
        if let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_millis(500), out_rx.recv()).await
        {
            if (pkt[0] >> 4) == 6 && pkt[6] == 6 && pkt.len() >= 60 && (pkt[53] & 0x12) == 0x12 {
                got_v6_synack = true;
                break;
            }
        }
    }
    assert!(got_v6_synack, "expected IPv6 AnyIP SYN-ACK from smoltcp");

    drop(in_tx);
    tokio::time::timeout(Duration::from_secs(2), tun_task)
        .await
        .expect("run_tun_stack exit timeout")
        .unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_dns_wire_safety_txid_verification_and_fakeip_eviction() {
    // 1. Malformed DNS wire packets must never panic or infinite-loop
    // Compression self-loop at offset 12 -> 0xC00C
    let self_loop = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
        0x00, 0x01, 0x00, 0x01,
    ];
    assert!(parse_question(&self_loop).is_none());

    // Pointer into DNS header (offset 0)
    let hdr_ptr = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
        0x00, 0x01, 0x00, 0x01,
    ];
    assert!(parse_question(&hdr_ptr).is_none());

    // Reserved label tag 0x40
    let bad_tag = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, b'a',
        0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    assert!(parse_question(&bad_tag).is_none());

    // Unterminated label (missing trailing 0x00)
    let unterminated = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'a',
        b'b', b'c',
    ];
    assert!(parse_question(&unterminated).is_none());

    // Response packet (QR=1) must be rejected by parse_question
    let q = build_query(0x2222, "example.com", QTYPE_A);
    let parsed_q = parse_question(&q).unwrap();
    let resp = build_ip_response(&q, &parsed_q, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 60);
    assert!(parse_question(&resp).is_none());
    assert_eq!(
        extract_answer_ips(&resp),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
    );

    // 2. UDP upstream TXID verification: ignore spoofed wrong-TXID packet and accept matching TXID
    let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_dns_addr = mock_dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((n, peer)) = mock_dns.recv_from(&mut buf).await {
            if let Some(q) = parse_question(&buf[..n]) {
                // First send a spoofed reply with WRONG TXID
                let mut wrong = build_ip_response(
                    &buf[..n],
                    &q,
                    IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                    60,
                );
                wrong[0] ^= 0xff;
                let _ = mock_dns.send_to(&wrong, peer).await;

                // Then send the genuine reply with matching TXID
                tokio::time::sleep(Duration::from_millis(15)).await;
                let right = build_ip_response(
                    &buf[..n],
                    &q,
                    IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                    60,
                );
                let _ = mock_dns.send_to(&right, peer).await;
            }
        }
    });

    let dir = unique_temp_dir("naive_dns_txid");
    let cfg = AppConfig {
        routing_mode: RoutingMode::Direct,
        dns: DnsConfig {
            enabled: true,
            mode: DnsMode::Realip,
            cn_servers: vec![mock_dns_addr.to_string()],
            ..DnsConfig::default()
        },
        ..AppConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg, &dir, &[])));
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules,
        Arc::new(|| "127.0.0.1:1".to_string()),
    );
    let q_cn = build_query(0xabcd, "baidu.com", QTYPE_A);
    let r_cn = dns.handle_query(&q_cn).await.unwrap();
    assert_eq!(&r_cn[0..2], &[0xab, 0xcd]);
    assert_eq!(
        extract_answer_ips(&r_cn),
        vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))]
    );

    // 3. FakeIP pool small-CIDR bounds and FIFO eviction
    let pool = FakeIpPool::new("198.18.0.0/28", "fc00::/124");
    let first_v4 = pool.allocate_v4("d0.example.com");
    for i in 0..30 {
        let dom = format!("d{i}.example.com");
        let ip4 = pool.allocate_v4(&dom);
        assert!(
            pool.is_fake_ip(IpAddr::V4(ip4)),
            "allocated IPv4 {ip4} overflowed /28 CIDR!"
        );
        let ip6 = pool.allocate_v6(&dom);
        assert!(
            pool.is_fake_ip(IpAddr::V6(ip6)),
            "allocated IPv6 {ip6} overflowed /124 CIDR!"
        );
    }
    // d0 was evicted when the /28 pool wrapped around; latest domain must map cleanly
    let last_v4 = pool.allocate_v4("d29.example.com");
    assert_eq!(
        pool.lookup(IpAddr::V4(last_v4)).as_deref(),
        Some("d29.example.com")
    );
    assert_ne!(
        pool.lookup(IpAddr::V4(first_v4)).as_deref(),
        Some("d0.example.com")
    );

    assert!(is_rfc2544_benchmark(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5))));
    assert!(is_rfc2544_benchmark(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 1))));
    assert!(!is_rfc2544_benchmark(IpAddr::V4(Ipv4Addr::new(198, 20, 0, 1))));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_mixed_inbound_http_socks5_and_fakeip_anti_ssrf() {
    // Unit-check absolute HTTP URI parsing
    let (hp, path) = parse_http_proxy_uri("http://example.com:8080/api/v1?k=v");
    assert_eq!(hp, Some(("example.com".to_string(), 8080)));
    assert_eq!(path, "/api/v1?k=v");
    let (hp2, path2) = parse_http_proxy_uri("http://example.com");
    assert_eq!(hp2, Some(("example.com".to_string(), 80)));
    assert_eq!(path2, "/");
    let (hp3, path3) = parse_http_proxy_uri("/relative/path");
    assert_eq!(hp3, None);
    assert_eq!(path3, "/relative/path");

    // 1. Local origin server that echoes back what it receives
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if let Ok(n) = s.read(&mut buf).await {
                    if n > 0 {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                }
            });
        }
    });

    // 2. Mock upstream SOCKS5 sentinel that records if any FakeIP ever leaks upstream
    let upstream_leaked = Arc::new(AtomicBool::new(false));
    let leaked_flag = upstream_leaked.clone();
    let sentinel = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sentinel_addr = sentinel.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((_s, _)) = sentinel.accept().await {
            leaked_flag.store(true, Ordering::SeqCst);
        }
    });

    // 3. Start mixed inbound in Global + Realip mode (loopback is Direct via is_private_or_reserved;
    // unmapped 198.18.x.x would normally hit Proxy unless anti-SSRF blocks it!)
    let dir = unique_temp_dir("naive_mixed");
    let cfg = AppConfig {
        routing_mode: RoutingMode::Global,
        dns: DnsConfig {
            mode: DnsMode::Realip,
            ..DnsConfig::default()
        },
        ..AppConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg, &dir, &[])));
    let logs = LogStore::new(64);
    let upstream = UpstreamManager::new(sentinel_addr.to_string(), None, false, logs.clone());
    let up_dns = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || up_dns.active_socks()),
    );
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns,
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
        logs,
        so_mark: 0,
        outbound_ifindex: 0,
        mixed_listen_port: 0,
    });

    let mixed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed_addr = mixed_listener.local_addr().unwrap();
    let mixed_task = tokio::spawn(serve_mixed_listener(ctx, mixed_listener));

    // A. Plain HTTP absolute-URI proxy request: must rewrite to origin-form & strip Proxy-* headers
    {
        let mut s = TcpStream::connect(mixed_addr).await.unwrap();
        let req = format!(
            "GET http://{origin_addr}/test?ok=1 HTTP/1.1\r\nHost: {origin_addr}\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic secret\r\nX-Custom: yes\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let echoed = String::from_utf8_lossy(&resp[..n]);
        assert!(echoed.starts_with("GET /test?ok=1 HTTP/1.1\r\n"), "got: {echoed}");
        assert!(!echoed.contains("Proxy-Connection"), "Proxy-Connection leaked: {echoed}");
        assert!(!echoed.contains("Proxy-Authorization"), "Proxy-Authorization leaked: {echoed}");
        assert!(echoed.contains("X-Custom: yes"));
    }

    // B. HTTP CONNECT tunnel
    {
        let mut s = TcpStream::connect(mixed_addr).await.unwrap();
        let req = format!("CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut hdr = [0u8; 39];
        s.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        s.write_all(b"connect-payload").await.unwrap();
        let mut out = [0u8; 15];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"connect-payload");
    }

    // C. SOCKS5 unsupported auth rejection
    {
        let mut s = TcpStream::connect(mixed_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut rep = [0u8; 2];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0xff]);
    }

    // D. SOCKS5 valid CONNECT to loopback origin
    {
        let mut s = TcpStream::connect(mixed_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x00]);

        let port_b = origin_addr.port().to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_b[0], port_b[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0..2], [0x05, 0x00]);

        s.write_all(b"socks5-ok").await.unwrap();
        let mut out = [0u8; 9];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"socks5-ok");
    }

    // E. Anti-SSRF guard: unmapped 198.18.0.99 must NEVER be sent to upstream proxy even in Global+Realip mode
    {
        let mut s = TcpStream::connect(mixed_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 198, 18, 0, 99, 0x01, 0xbb])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        // Send HTTP Host with IP literal 198.18.0.99 — sniffer MUST NOT treat IP literal as domain!
        let _ = s
            .write_all(b"GET / HTTP/1.1\r\nHost: 198.18.0.99\r\n\r\n")
            .await;
        let _ = s.shutdown().await;
        let mut drain = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut drain)).await;
    }
    // F. Invalid port in HTTP CONNECT must return 400 Bad Request (not silently fall back to port 443)
    for bad_req in [
        "CONNECT [::1]:99999 HTTP/1.1\r\nHost: [::1]:99999\r\n\r\n",
        "CONNECT example.com:bad HTTP/1.1\r\nHost: example.com:bad\r\n\r\n",
    ] {
        let mut s = TcpStream::connect(mixed_addr).await.unwrap();
        s.write_all(bad_req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let line = String::from_utf8_lossy(&resp[..n]);
        assert!(line.starts_with("HTTP/1.1 400"), "expected 400, got: {line}");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !upstream_leaked.load(Ordering::SeqCst),
        "FakeIP 198.18.0.99 leaked to upstream proxy!"
    );
    assert!(sniff_tcp(b"GET / HTTP/1.1\r\nHost: 198.18.0.5\r\n\r\n").is_none());

    mixed_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_adblock_cosmetic_rules_and_release_asset_matching() {
    let dir = unique_temp_dir("naive_adblock_cosmetic");
    fs::write(
        dir.join("adblock.txt"),
        "github.com##.ad-banner\nexample.com#@#.promo\nads.tracker.com\n",
    )
    .unwrap();
    let cfg = AppConfig {
        routing_mode: RoutingMode::BypassCn,
        ..AppConfig::default()
    };
    let eng = RuleEngine::build(&cfg, &dir, &[]);
    assert_eq!(eng.decide(Some("github.com"), None, false, 443), Action::Proxy);
    assert_eq!(eng.decide(Some("example.com"), None, false, 443), Action::Proxy);
    assert_eq!(eng.decide(Some("ads.tracker.com"), None, false, 443), Action::Block);

    let assets = vec![
        serde_json::json!({
            "name": "naive-uot-client-v1.0.0-android-arm64-v8a-release.apk",
            "browser_download_url": "https://example.invalid/arm64-release.apk"
        }),
        serde_json::json!({
            "name": "naive-uot-client-v1.0.0-android-universal.apk",
            "browser_download_url": "https://example.invalid/universal.apk"
        }),
        serde_json::json!({
            "name": "naive-uot-client-v1.0.0-macos-arm64.dmg",
            "browser_download_url": "https://example.invalid/macos-arm64.dmg"
        }),
    ];
    assert_eq!(
        select_app_release_asset(&assets, "android-arm64-v8a").as_deref(),
        Some("https://example.invalid/arm64-release.apk")
    );
    assert_eq!(
        select_app_release_asset(&assets, "android-x86_64").as_deref(),
        Some("https://example.invalid/universal.apk")
    );
    assert_eq!(
        select_app_release_asset(&assets, "macos-arm64").as_deref(),
        Some("https://example.invalid/macos-arm64.dmg")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_updater_timestamp_rollback_and_binary_install() {
    assert_eq!(format_utc_timestamp(0), "1970-01-01 00:00:00 UTC");
    assert_eq!(format_utc_timestamp(1_700_000_000), "2023-11-14 22:13:20 UTC");
    // Leap day check
    assert_eq!(format_utc_timestamp(1_709_164_800), "2024-02-29 00:00:00 UTC");

    let dir = unique_temp_dir("naive_updater");
    let rules_dir = dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(rules_dir.join("gfwlist.txt"), "new.example.com\n").unwrap();
    fs::write(rules_dir.join("gfwlist.txt.bak"), "old1.example.com\nold2.example.com\n").unwrap();

    let logs = LogStore::new(64);
    rollback_single_rule("gfwlist", &rules_dir, &logs).unwrap();
    assert_eq!(
        fs::read_to_string(rules_dir.join("gfwlist.txt")).unwrap(),
        "old1.example.com\nold2.example.com\n"
    );
    let metas = list_rule_metas(&rules_dir);
    let gfw = metas.iter().find(|m| m.key == "gfwlist").unwrap();
    assert_eq!(gfw.entries, 2);
    assert!(!gfw.has_backup);
    assert!(gfw.updated_at.contains("UTC"), "expected human UTC timestamp, got: {}", gfw.updated_at);
    assert!(!gfw.updated_at.contains("ts:"), "raw ts: timestamp should be gone");

    // Test binary install with backup + replacement
    let bin_dir = dir.join("bin");
    let src_v1 = dir.join("v1.bin");
    let src_v2 = dir.join("v2.bin");
    let dest = bin_dir.join("naive");
    fs::write(&src_v1, b"binary-v1").unwrap();
    fs::write(&src_v2, b"binary-v2").unwrap();

    install_binary_with_rollback(&src_v1, &dest).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"binary-v1");

    install_binary_with_rollback(&src_v2, &dest).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"binary-v2");
    assert_eq!(fs::read(bin_dir.join("naive.bak")).unwrap(), b"binary-v1");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_naive_json_generation_and_controller_lifecycle() {
    let primary = NodeConfig {
        id: "p1".into(),
        remark: "Tokyo".into(),
        protocol: "https".into(),
        server: "tokyo.example.com".into(),
        port: 443,
        username: "u@1".into(),
        password: "p:w".into(),
        padding: true,
        uot_version: 2,
        insecure_concurrency: 2,
        extra_headers: "X-Test: 1".into(),
        host_resolver_ip: "198.51.100.10".into(),
        no_post_quantum: true,
    };
    let backup = NodeConfig {
        id: "b1".into(),
        remark: "Osaka".into(),
        protocol: "quic".into(),
        server: "osaka.example.com".into(),
        port: 8443,
        username: "u2".into(),
        password: "p2".into(),
        padding: false,
        uot_version: 2,
        insecure_concurrency: 1,
        extra_headers: String::new(),
        host_resolver_ip: "198.51.100.20".into(),
        no_post_quantum: false,
    };
    let cfg = AppConfig {
        primary_socks_port: 10808,
        backup_socks_port: 10809,
        ..AppConfig::default()
    };

    let single = build_naive_json(&cfg, &primary, None);
    assert_eq!(single["listen"], "socks://127.0.0.1:10808");
    assert_eq!(single["proxy"], "https://u%401:p%3Aw@tokyo.example.com:443");
    assert_eq!(single["insecure-concurrency"], 2);
    assert_eq!(single["extra-headers"], "X-Test: 1");
    assert_eq!(single["host-resolver-rules"], "MAP tokyo.example.com 198.51.100.10");
    assert_eq!(single["no-post-quantum"], true);
    assert!(single.get("log").is_none());

    let dual = build_naive_json(&cfg, &primary, Some(&backup));
    assert_eq!(dual["listen"][0], "socks://127.0.0.1:10808");
    assert_eq!(dual["listen"][1], "socks://127.0.0.1:10809");
    assert_eq!(dual["proxy"][1], "quic://u2:p2@osaka.example.com:8443?padding=0");
    assert_eq!(
        dual["host-resolver-rules"],
        "MAP tokyo.example.com 198.51.100.10, MAP osaka.example.com 198.51.100.20"
    );

    // End-to-end EngineController lifecycle + 0600 naive.json + version cache + server_ips bypass (Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_temp_dir("naive_ctrl_e2e");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_naive = bin_dir.join("naive");
        fs::write(
            &fake_naive,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"naive 1.2.3-mock\"; exit 0; fi\nsleep 30\n",
        )
        .unwrap();
        fs::set_permissions(&fake_naive, fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(locate_naive_binary("", &dir), Some(fake_naive.clone()));

        let free_mixed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let ctrl = EngineController::new(dir.clone());
        ctrl.update_config(|c| {
            c.nodes = vec![primary.clone()];
            c.active_node_id = primary.id.clone();
            c.mixed_port = free_mixed;
            c.routing_mode = RoutingMode::BypassCn;
        })
        .unwrap();

        assert_eq!(ctrl.naive_version(), "naive 1.2.3-mock");
        ctrl.start_with_tun(None).await.unwrap();
        assert!(ctrl.is_running_sync());

        // Verify naive.json permissions are strictly 0600
        let naive_json = dir.join("run").join("naive.json");
        assert!(naive_json.is_file());
        let mode = fs::metadata(&naive_json).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "naive.json must have 0600 permissions");

        // Switch mode to Global live: host_resolver_ip must remain Direct!
        ctrl.set_routing_mode_live(RoutingMode::Global).unwrap();
        assert_eq!(
            ctrl.decide_live(None, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))), false, 443),
            Some(Action::Direct)
        );
        assert_eq!(
            ctrl.decide_live(None, Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), false, 443),
            Some(Action::Proxy)
        );

        ctrl.stop().await;
        assert!(!ctrl.is_running_sync());
        assert!(!naive_json.exists(), "naive.json must be cleaned up on stop");

        // Immediate restart on the exact same mixed_port must succeed (no AddrInUse race)
        ctrl.start_with_tun(None).await.unwrap();
        assert!(ctrl.is_running_sync());
        ctrl.stop().await;

        // Broken naive binary (non-zero exit with stderr output) must report "not installed"
        let bad_bin = dir.join("bad_naive");
        fs::write(&bad_bin, "#!/bin/sh\necho 'segfault error' >&2\nexit 1\n").unwrap();
        fs::set_permissions(&bad_bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(query_naive_version(&bad_bin), "not installed");

        let _ = fs::remove_dir_all(&dir);
    }
}
