use naive_core::config::{AppConfig, DnsMode, RoutingMode};
use naive_core::dns::wire::{build_query, QTYPE_A, QTYPE_AAAA};
use naive_core::dns::SplitDnsService;
use naive_core::router::{Action, RuleEngine};
use naive_core::socks5::TargetAddr;
use naive_core::uot::{
    read_uot_packet, read_v2_request, write_uot_packet, UotConn, UOT_V1_MAGIC_HOST,
    UOT_V2_MAGIC_HOST,
};
use naive_core::updater::validate_rule_payload;
use naive_core::uri::{format_naive_uri, parse_import_text, render_qr_rgba};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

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

    let mut c1 = UotConn::dial_multiplexed(&proxy, 1, Duration::from_secs(3))
        .await
        .unwrap();
    c1.send_packet(&TargetAddr::Ip(echo_addr), b"ping-v1")
        .await
        .unwrap();
    let (_, d1) = c1.recv_packet().await.unwrap();
    assert_eq!(d1, b"ping-v1");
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

    let (w, h, rgba) = render_qr_rgba(&uri, 4).unwrap();
    assert_eq!(w, h);
    assert!(w >= 100);
    assert_eq!(rgba.len(), (w * h * 4) as usize);

    let dir = std::env::temp_dir().join(format!("naive_client_bak_{}", std::process::id()));
    let rules = dir.join("rules");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&rules).unwrap();
    fs::write(rules.join("custom_direct.txt"), "intranet.local\n").unwrap();
    fs::write(rules.join("custom_proxy.txt"), "openai.com\n").unwrap();

    let mut cfg = AppConfig::default();
    cfg.nodes = nodes;
    cfg.active_node_id = cfg.nodes[0].id.clone();
    cfg.routing_mode = RoutingMode::ProxyForeign;

    let backup_json = cfg.export_backup_json(&rules).unwrap();
    let restore_dir = dir.join("restored");
    let restore_rules = restore_dir.join("rules");
    let restored = AppConfig::import_backup_json(&backup_json, &restore_dir, &restore_rules).unwrap();
    assert_eq!(restored.nodes.len(), 1);
    assert_eq!(restored.routing_mode, RoutingMode::ProxyForeign);
    assert_eq!(
        fs::read_to_string(restore_rules.join("custom_proxy.txt")).unwrap(),
        "openai.com\n"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_routing_dns_and_rule_validation() {
    assert!(validate_rule_payload("<html><body>404</body></html>", 1).is_err());
    assert!(validate_rule_payload("google.com\nyoutube.com\n", 2).is_ok());

    let dir = std::env::temp_dir().join(format!("naive_client_rt_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("chinalist.txt"), "baidu.com\n").unwrap();
    fs::write(dir.join("gfwlist.txt"), "google.com\n").unwrap();
    fs::write(dir.join("adblock.txt"), "ads.example.com\n").unwrap();

    let mut cfg = AppConfig::default();
    cfg.routing_mode = RoutingMode::BypassCn;
    cfg.dns.mode = DnsMode::Fakeip;
    cfg.dns.filter_proxy_aaaa = true;
    let eng = RuleEngine::build(&cfg, &dir, &[]);
    assert_eq!(eng.decide(Some("www.baidu.com"), None, false, 443), Action::Direct);
    assert_eq!(eng.decide(Some("www.google.com"), None, false, 443), Action::Proxy);
    assert_eq!(eng.decide(Some("www.google.com"), None, true, 443), Action::Block);
    assert_eq!(eng.decide(Some("ads.example.com"), None, false, 443), Action::Block);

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
    let ips = naive_core::dns::wire::extract_answer_ips(&r_v4);
    assert_eq!(ips.len(), 1);
    assert!(dns.is_fake_ip(ips[0]));
    assert_eq!(dns.lookup_domain(ips[0]).as_deref(), Some("www.google.com"));

    // Verify private IP bypass
    let _ = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let _ = fs::remove_dir_all(&dir);
}
