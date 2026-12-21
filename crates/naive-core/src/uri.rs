use crate::config::NodeConfig;
use qrcode::{Color, QrCode};
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NODE_ID_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn generate_node_id(idx: usize) -> String {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = NODE_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("node-{ns:x}-{idx}-{seq}")
}

/// Format a NodeConfig as a shareable `naive+https://` or `naive+quic://` URI
/// (100% compatible with PixelCatICU/forwardproxy, Shadowrocket, NekoBox, OpenWrt plugin).
pub fn format_naive_uri(node: &NodeConfig) -> String {
    let scheme = if node.protocol.eq_ignore_ascii_case("quic") {
        "naive+quic"
    } else {
        "naive+https"
    };
    let auth = if !node.username.is_empty() || !node.password.is_empty() {
        format!(
            "{}:{}@",
            percent_encode(&node.username),
            percent_encode(&node.password)
        )
    } else {
        String::new()
    };
    let host = if node.server.contains(':') && !node.server.starts_with('[') {
        format!("[{}]", node.server)
    } else {
        node.server.clone()
    };
    let pad = if node.padding { 1 } else { 0 };
    let mut uri = format!(
        "{scheme}://{auth}{host}:{}?padding={pad}&uot={}",
        node.port, node.uot_version
    );
    if !node.remark.is_empty() {
        uri.push('#');
        uri.push_str(&percent_encode(&node.remark));
    }
    uri
}

/// Format the upstream proxy string expected by `klzgrad/naiveproxy`'s `naive.json`.
pub fn format_core_proxy_url(node: &NodeConfig) -> String {
    let proto = if node.protocol.eq_ignore_ascii_case("quic") {
        "quic"
    } else {
        "https"
    };
    let auth = if !node.username.is_empty() || !node.password.is_empty() {
        format!(
            "{}:{}@",
            percent_encode(&node.username),
            percent_encode(&node.password)
        )
    } else {
        String::new()
    };
    let host = if node.server.contains(':') && !node.server.starts_with('[') {
        format!("[{}]", node.server)
    } else {
        node.server.clone()
    };
    if node.padding {
        format!("{proto}://{auth}{host}:{}", node.port)
    } else {
        format!("{proto}://{auth}{host}:{}?padding=0", node.port)
    }
}

/// Render a QR code into an RGBA8 pixel buffer (for direct zero-dependency rendering in Slint).
pub fn render_qr_rgba(text: &str, scale: usize) -> Result<(u32, u32, Vec<u8>), String> {
    let code = QrCode::new(text.as_bytes()).map_err(|e| format!("QR encode error: {e}"))?;
    let quiet = 4usize;
    let w = code.width();
    let img_modules = w + quiet * 2;
    let px_scale = scale.max(2);
    let img_size = img_modules * px_scale;
    let mut rgba = vec![255u8; img_size * img_size * 4];

    for y in 0..w {
        for x in 0..w {
            if code[(x, y)] == Color::Dark {
                let bx = (x + quiet) * px_scale;
                let by = (y + quiet) * px_scale;
                for dy in 0..px_scale {
                    for dx in 0..px_scale {
                        let off = ((by + dy) * img_size + (bx + dx)) * 4;
                        rgba[off] = 18;
                        rgba[off + 1] = 20;
                        rgba[off + 2] = 26;
                        rgba[off + 3] = 255;
                    }
                }
            }
        }
    }
    Ok((img_size as u32, img_size as u32, rgba))
}

pub fn parse_naive_uri(raw: &str, idx: usize) -> Result<NodeConfig, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty URI".to_string());
    }
    let (protocol, rest) = if let Some(r) = s.strip_prefix("naive+https://") {
        ("https".to_string(), r)
    } else if let Some(r) = s.strip_prefix("naive+quic://") {
        ("quic".to_string(), r)
    } else if let Some(r) = s.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = s.strip_prefix("quic://") {
        ("quic".to_string(), r)
    } else {
        return Err(format!("unsupported scheme: {s}"));
    };

    let (before_frag, remark) = match rest.split_once('#') {
        Some((a, b)) => (a, percent_decode(b).trim().to_string()),
        None => (rest, String::new()),
    };
    let (authority_and_path, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };
    let authority = authority_and_path.split('/').next().unwrap_or(authority_and_path);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (u, h),
        None => ("", authority),
    };
    let (username, password) = if userinfo.is_empty() {
        (String::new(), String::new())
    } else {
        match userinfo.split_once(':') {
            Some((u, p)) => (percent_decode(u), percent_decode(p)),
            None => (percent_decode(userinfo), String::new()),
        }
    };

    let (server, port) = parse_host_port(hostport, 443)?;

    let mut padding = true;
    let mut uot_version = 2u8;
    let mut insecure_concurrency = 1u16;
    let mut extra_headers = String::new();
    let mut host_resolver_ip = String::new();

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "padding" => {
                padding = matches!(val.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
            }
            "uot" | "udp_over_tcp" => {
                if let Ok(n) = val.parse::<u8>() {
                    if n <= 2 {
                        uot_version = n;
                    }
                } else if val.eq_ignore_ascii_case("false") || val.eq_ignore_ascii_case("off") {
                    uot_version = 0;
                }
            }
            "insecure-concurrency" | "concurrency" => {
                if let Ok(n) = val.parse::<u16>() {
                    insecure_concurrency = n.clamp(1, 8);
                }
            }
            "extra-headers" => extra_headers = val,
            "ip" | "host-ip" => host_resolver_ip = val,
            _ => {}
        }
    }

    Ok(NodeConfig {
        id: generate_node_id(idx),
        remark: if remark.is_empty() {
            format!("{server}:{port}")
        } else {
            remark
        },
        protocol,
        server,
        port,
        username,
        password,
        padding,
        uot_version,
        insecure_concurrency,
        extra_headers,
        host_resolver_ip,
        no_post_quantum: false,
    })
}

fn parse_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), String> {
    let hp = hostport.trim();
    if hp.is_empty() {
        return Err("missing host".to_string());
    }
    if let Some(rest) = hp.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or("malformed IPv6")?;
        if host.is_empty() {
            return Err("empty IPv6 host".to_string());
        }
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "invalid port".to_string())?
        } else {
            default_port
        };
        if port == 0 {
            return Err("port must be 1..=65535".to_string());
        }
        return Ok((host.to_string(), port));
    }
    if let Some((h, p)) = hp.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| "invalid port".to_string())?;
        if h.is_empty() {
            return Err("empty host".to_string());
        }
        if port == 0 {
            return Err("port must be 1..=65535".to_string());
        }
        Ok((h.to_string(), port))
    } else {
        Ok((hp.to_string(), default_port))
    }
}

pub fn parse_import_text(input: &str) -> Vec<NodeConfig> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let mut nodes = Vec::new();
        collect_json_nodes(&val, &mut nodes);
        if !nodes.is_empty() {
            return nodes;
        }
    }
    let mut results = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        for token in l.split_whitespace() {
            let cleaned = token.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
            if cleaned.starts_with("naive+https://")
                || cleaned.starts_with("naive+quic://")
                || cleaned.starts_with("https://")
                || cleaned.starts_with("quic://")
            {
                if let Ok(n) = parse_naive_uri(cleaned, idx) {
                    results.push(n);
                }
            }
        }
    }
    results
}

fn collect_json_nodes(val: &Value, out: &mut Vec<NodeConfig>) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_json_nodes(item, out);
            }
        }
        Value::Object(map) => {
            if let Some(arr) = map.get("outbounds").and_then(|v| v.as_array()) {
                for item in arr {
                    collect_json_nodes(item, out);
                }
                return;
            }
            if let Some(server) = map.get("server").and_then(|v| v.as_str()) {
                let is_naive = map
                    .get("type")
                    .and_then(|v| v.as_str())
                    .map(|t| t.eq_ignore_ascii_case("naive"))
                    .unwrap_or(true);
                if !is_naive || server.is_empty() {
                    return;
                }
                let port = map
                    .get("server_port")
                    .or_else(|| map.get("port"))
                    .and_then(|v| v.as_u64())
                    .filter(|&p| (1..=65535).contains(&p))
                    .unwrap_or(443) as u16;
                let username = map.get("username").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let password = map.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let quic = map.get("quic").and_then(|v| v.as_bool()).unwrap_or(false);
                let remark = map
                    .get("tag")
                    .or_else(|| map.get("remark"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(server)
                    .to_string();
                let mut uot_version = 2u8;
                if let Some(uot) = map.get("udp_over_tcp") {
                    if let Some(b) = uot.as_bool() {
                        uot_version = if b { 2 } else { 0 };
                    } else if let Some(obj) = uot.as_object() {
                        let en = obj.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                        uot_version = if en {
                            obj.get("version").and_then(|v| v.as_u64()).unwrap_or(2).min(2) as u8
                        } else {
                            0
                        };
                    }
                }
                out.push(NodeConfig {
                    id: generate_node_id(out.len()),
                    remark,
                    protocol: if quic { "quic" } else { "https" }.to_string(),
                    server: server.to_string(),
                    port,
                    username,
                    password,
                    padding: true,
                    uot_version,
                    insecure_concurrency: map
                        .get("insecure_concurrency")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1)
                        .clamp(1, 8) as u16,
                    extra_headers: String::new(),
                    host_resolver_ip: String::new(),
                    no_post_quantum: false,
                });
            }
        }
        _ => {}
    }
}
