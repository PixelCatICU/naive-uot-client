use crate::format::concurrency_to_index;
use crate::MainWindow;
use naive_core::config::NodeConfig;
use naive_core::uri::generate_node_id;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedNodeForm {
    pub(crate) remark: String,
    pub(crate) protocol: String,
    pub(crate) server: String,
    pub(crate) port: u16,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) padding: bool,
    pub(crate) uot_version: u8,
    pub(crate) insecure_concurrency: u16,
    pub(crate) no_post_quantum: bool,
    pub(crate) host_resolver_ip: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_node_form(
    remark_raw: &str,
    server_raw: &str,
    port_raw: &str,
    protocol_raw: &str,
    uot_raw: &str,
    username: String,
    password: String,
    padding: bool,
    insecure_concurrency: u16,
    no_post_quantum: bool,
    host_resolver_ip_raw: &str,
) -> Result<ValidatedNodeForm, &'static str> {
    let server = server_raw.trim().to_string();
    if server.is_empty() {
        return Err("请填写服务器域名或 IP");
    }
    if server.contains("://") {
        return Err("检测到完整链接，请切换至「链接 / JSON 批量导入」中导入");
    }
    if server.chars().any(char::is_whitespace) {
        return Err("服务器地址不能包含空格");
    }

    let port_trim = port_raw.trim();
    let port = if port_trim.is_empty() {
        443u16
    } else {
        match port_trim.parse::<u16>() {
            Ok(p) if p >= 1 => p,
            _ => return Err("端口无效：请填写 1 ~ 65535 之间的整数"),
        }
    };

    let proto_trim = protocol_raw.trim().to_ascii_lowercase();
    let protocol = match proto_trim.as_str() {
        "" | "https" => "https".to_string(),
        "quic" => "quic".to_string(),
        _ => return Err("协议无效：仅支持 https 或 quic"),
    };

    let uot_trim = uot_raw.trim();
    let uot_version = if uot_trim.is_empty() {
        2u8
    } else {
        match uot_trim.parse::<u8>() {
            Ok(v) if v <= 2 => v,
            _ => return Err("UoT 版本无效：仅支持 0（关闭）、1 或 2"),
        }
    };

    let host_resolver_ip = host_resolver_ip_raw.trim().to_string();
    if !host_resolver_ip.is_empty() && host_resolver_ip.parse::<IpAddr>().is_err() {
        return Err("固定节点 IP 无效：请填写合法 IPv4/IPv6 地址，或留空自动解析");
    }

    let remark_trim = remark_raw.trim();
    let remark = if remark_trim.is_empty() {
        format!("{server}:{port}")
    } else {
        remark_trim.to_string()
    };

    Ok(ValidatedNodeForm {
        remark,
        protocol,
        server,
        port,
        username,
        password,
        padding,
        uot_version,
        insecure_concurrency: insecure_concurrency.clamp(1, 4),
        no_post_quantum,
        host_resolver_ip,
    })
}

/// Inserts a new node or updates an existing node in-place inside `cfg.nodes`.
/// Returns `(node_id, was_edit)`.
pub(crate) fn upsert_node_in_config(
    cfg: &mut naive_core::config::AppConfig,
    editing_id: Option<&str>,
    form: ValidatedNodeForm,
) -> Result<(String, bool), &'static str> {
    if let Some(target_id) = editing_id.filter(|s| !s.is_empty()) {
        let Some(existing) = cfg.nodes.iter_mut().find(|n| n.id == target_id) else {
            return Err("未找到要编辑的节点（可能已被删除）");
        };
        existing.remark = form.remark;
        existing.protocol = form.protocol;
        existing.server = form.server;
        existing.port = form.port;
        existing.username = form.username;
        existing.password = form.password;
        existing.padding = form.padding;
        existing.uot_version = form.uot_version;
        existing.insecure_concurrency = form.insecure_concurrency;
        existing.no_post_quantum = form.no_post_quantum;
        existing.host_resolver_ip = form.host_resolver_ip;
        return Ok((existing.id.clone(), true));
    }

    let node = NodeConfig {
        id: generate_node_id(0),
        remark: form.remark,
        protocol: form.protocol,
        server: form.server,
        port: form.port,
        username: form.username,
        password: form.password,
        padding: form.padding,
        uot_version: form.uot_version,
        insecure_concurrency: form.insecure_concurrency,
        extra_headers: String::new(),
        host_resolver_ip: form.host_resolver_ip,
        no_post_quantum: form.no_post_quantum,
    };
    let id = node.id.clone();
    if cfg.active_node_id.is_empty() {
        cfg.active_node_id = id.clone();
    }
    cfg.nodes.push(node);
    Ok((id, false))
}

pub(crate) fn reset_node_form(win: &MainWindow) {
    win.set_editing_node_id("".into());
    win.set_form_remark("".into());
    win.set_form_server("".into());
    win.set_form_port("443".into());
    win.set_form_username("".into());
    win.set_form_password("".into());
    win.set_form_protocol("https".into());
    win.set_form_protocol_idx(0);
    win.set_form_uot("2".into());
    win.set_form_uot_idx(0);
    win.set_form_padding(true);
    win.set_form_concurrency_idx(1);
    win.set_form_no_pq(false);
    win.set_form_host_ip("".into());
    win.set_show_add_drawer(false);
}

pub(crate) fn populate_node_form_for_edit(win: &MainWindow, node: &NodeConfig) {
    let proto = if node.protocol.eq_ignore_ascii_case("quic") {
        "quic"
    } else {
        "https"
    };
    let proto_idx = if proto == "quic" { 1 } else { 0 };
    let (uot_str, uot_idx) = match node.uot_version {
        1 => ("1", 1),
        0 => ("0", 2),
        _ => ("2", 0),
    };
    win.set_form_remark(node.remark.clone().into());
    win.set_form_server(node.server.clone().into());
    win.set_form_port(node.port.to_string().into());
    win.set_form_username(node.username.clone().into());
    win.set_form_password(node.password.clone().into());
    win.set_form_protocol(proto.into());
    win.set_form_protocol_idx(proto_idx);
    win.set_form_uot(uot_str.into());
    win.set_form_uot_idx(uot_idx);
    win.set_form_padding(node.padding);
    win.set_form_concurrency_idx(concurrency_to_index(node.insecure_concurrency));
    win.set_form_no_pq(node.no_post_quantum);
    win.set_form_host_ip(node.host_resolver_ip.clone().into());
    win.set_editing_node_id(node.id.clone().into());
    win.set_add_drawer_mode(1);
    win.set_show_add_drawer(true);
    win.set_qr_visible(false);
}

pub(crate) fn cleanup_ui_after_node_delete(win: &MainWindow, deleted_id: &str) {
    if win.get_selected_detail_id().as_str() == deleted_id {
        win.set_selected_detail_id("".into());
    }
    if win.get_editing_node_id().as_str() == deleted_id {
        reset_node_form(win);
    }
    win.set_qr_visible(false);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{concurrency_from_index, concurrency_to_index, format_concurrency_badge};

    #[test]
    fn test_edit_node_in_place_preserves_id_order_and_advanced_fields() {
        let mut cfg = naive_core::config::AppConfig {
            nodes: vec![
                NodeConfig {
                    id: "node-1".to_string(),
                    remark: "HK-01".to_string(),
                    protocol: "https".to_string(),
                    server: "hk01.example.com".to_string(),
                    port: 443,
                    username: "u1".to_string(),
                    password: "p1".to_string(),
                    padding: true,
                    uot_version: 2,
                    insecure_concurrency: 1,
                    extra_headers: String::new(),
                    host_resolver_ip: String::new(),
                    no_post_quantum: false,
                },
                NodeConfig {
                    id: "node-2".to_string(),
                    remark: "JP-02".to_string(),
                    protocol: "https".to_string(),
                    server: "jp02.example.com".to_string(),
                    port: 443,
                    username: "u2".to_string(),
                    password: "p2".to_string(),
                    padding: true,
                    uot_version: 2,
                    insecure_concurrency: 4,
                    extra_headers: "X-Custom: secret-token".to_string(),
                    host_resolver_ip: "203.0.113.10".to_string(),
                    no_post_quantum: true,
                },
                NodeConfig {
                    id: "node-3".to_string(),
                    remark: "SG-03".to_string(),
                    protocol: "quic".to_string(),
                    server: "sg03.example.com".to_string(),
                    port: 8443,
                    username: "u3".to_string(),
                    password: "p3".to_string(),
                    padding: false,
                    uot_version: 1,
                    insecure_concurrency: 1,
                    extra_headers: String::new(),
                    host_resolver_ip: String::new(),
                    no_post_quantum: false,
                },
            ],
            active_node_id: "node-2".to_string(),
            backup_node_id: "node-3".to_string(),
            ..Default::default()
        };

        // Validate input errors first
        assert!(validate_node_form("", "", "443", "https", "2", "".into(), "".into(), true, 2, false, "").is_err());
        assert!(validate_node_form(
            "",
            "naive+https://a:b@host:443",
            "443",
            "https",
            "2",
            "".into(),
            "".into(),
            true,
            2,
            false,
            "",
        )
        .is_err());
        assert!(validate_node_form("", "jp02.example.com", "0", "https", "2", "".into(), "".into(), true, 2, false, "").is_err());
        assert!(validate_node_form("", "jp02.example.com", "443", "http", "2", "".into(), "".into(), true, 2, false, "").is_err());
        assert!(validate_node_form("", "jp02.example.com", "443", "https", "3", "".into(), "".into(), true, 2, false, "").is_err());
        // Invalid host_resolver_ip values must be rejected
        assert!(validate_node_form("", "jp02.example.com", "443", "https", "2", "".into(), "".into(), true, 2, false, "not-an-ip").is_err());
        assert!(validate_node_form("", "jp02.example.com", "443", "https", "2", "".into(), "".into(), true, 2, false, "example.com").is_err());
        assert!(validate_node_form("", "jp02.example.com", "443", "https", "2", "".into(), "".into(), true, 2, false, "203.0.113.10:443").is_err());

        // Edit node-2 in-place, updating acceleration fields while preserving extra_headers
        let form = validate_node_form(
            "JP-Tokyo-Edited",
            "jp02-new.example.com",
            "8443",
            "quic",
            "1",
            "new-user".to_string(),
            "new-pass".to_string(),
            false,
            3,
            false,
            " 2001:db8::10 ",
        )
        .expect("valid edit form");

        let (saved_id, was_edit) =
            upsert_node_in_config(&mut cfg, Some("node-2"), form).expect("in-place edit succeeds");
        assert_eq!(saved_id, "node-2");
        assert!(was_edit);

        // Order, active_node_id, backup_node_id preserved
        let ids: Vec<&str> = cfg.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["node-1", "node-2", "node-3"]);
        assert_eq!(cfg.active_node_id, "node-2");
        assert_eq!(cfg.backup_node_id, "node-3");

        // Edited fields updated (including acceleration fields), untouched extra_headers preserved
        let edited = &cfg.nodes[1];
        assert_eq!(edited.id, "node-2");
        assert_eq!(edited.remark, "JP-Tokyo-Edited");
        assert_eq!(edited.server, "jp02-new.example.com");
        assert_eq!(edited.port, 8443);
        assert_eq!(edited.protocol, "quic");
        assert_eq!(edited.uot_version, 1);
        assert_eq!(edited.username, "new-user");
        assert_eq!(edited.password, "new-pass");
        assert!(!edited.padding);
        assert_eq!(edited.insecure_concurrency, 3);
        assert_eq!(edited.extra_headers, "X-Custom: secret-token");
        assert_eq!(edited.host_resolver_ip, "2001:db8::10");
        assert!(!edited.no_post_quantum);

        // Editing a missing (deleted) node returns an error cleanly
        let missing_form = validate_node_form(
            "Ghost",
            "ghost.example.com",
            "443",
            "https",
            "2",
            "".into(),
            "".into(),
            true,
            2,
            false,
            "",
        )
        .unwrap();
        assert!(upsert_node_in_config(&mut cfg, Some("deleted-id"), missing_form).is_err());
    }

    #[test]
    fn test_create_and_edit_node_acceleration_options_and_host_ip_validation() {
        // Concurrency index mapping and clamping
        assert_eq!(concurrency_to_index(0), 0);
        assert_eq!(concurrency_to_index(1), 0);
        assert_eq!(concurrency_to_index(2), 1);
        assert_eq!(concurrency_to_index(3), 2);
        assert_eq!(concurrency_to_index(4), 3);
        assert_eq!(concurrency_to_index(16), 3);

        assert_eq!(concurrency_from_index(-2), 1);
        assert_eq!(concurrency_from_index(0), 1);
        assert_eq!(concurrency_from_index(1), 2);
        assert_eq!(concurrency_from_index(2), 3);
        assert_eq!(concurrency_from_index(3), 4);
        assert_eq!(concurrency_from_index(99), 4);

        assert_eq!(format_concurrency_badge(0), "");
        assert_eq!(format_concurrency_badge(1), "");
        assert_eq!(format_concurrency_badge(2), "×2");
        assert_eq!(format_concurrency_badge(4), "×4");

        // Create a new HTTPS node with acceleration options
        let mut cfg = naive_core::config::AppConfig::default();
        let create_form = validate_node_form(
            "HK-Accel",
            "hk.example.com",
            "443",
            "https",
            "2",
            "alice".into(),
            "secret".into(),
            true,
            2,
            true,
            "203.0.113.55",
        )
        .expect("valid create form with IPv4 host_resolver_ip");

        let (created_id, was_edit) =
            upsert_node_in_config(&mut cfg, None, create_form).expect("create node succeeds");
        assert!(!was_edit);
        assert_eq!(cfg.active_node_id, created_id);
        assert_eq!(cfg.nodes.len(), 1);
        let created = &cfg.nodes[0];
        assert_eq!(created.insecure_concurrency, 2);
        assert!(created.no_post_quantum);
        assert_eq!(created.host_resolver_ip, "203.0.113.55");

        // Edit in-place to clear host_resolver_ip, toggle no_post_quantum off, bump concurrency to 4
        let edit_form = validate_node_form(
            "HK-Accel-4x",
            "hk.example.com",
            "443",
            "https",
            "2",
            "alice".into(),
            "secret".into(),
            true,
            9, // clamped to 4
            false,
            "   ", // empty after trim -> valid (auto-resolve)
        )
        .expect("valid edit form clearing host_resolver_ip");
        let (edited_id, was_edit) = upsert_node_in_config(&mut cfg, Some(&created_id), edit_form)
            .expect("edit node succeeds");
        assert!(was_edit);
        assert_eq!(edited_id, created_id);
        assert_eq!(cfg.nodes.len(), 1);
        let updated = &cfg.nodes[0];
        assert_eq!(updated.insecure_concurrency, 4);
        assert!(!updated.no_post_quantum);
        assert_eq!(updated.host_resolver_ip, "");
    }
}
