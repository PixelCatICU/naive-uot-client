slint::include_modules!();

use naive_core::config::{DnsMode, NodeConfig, PerAppMode, ProxyMode, RoutingMode};
use naive_core::controller::EngineController;
use naive_core::log_buf::{LogCategory, LogStore};
use naive_core::updater::{
    check_versions, list_rule_metas, rollback_single_rule, update_all_enabled_rules,
    update_single_rule,
};
use naive_core::uri::{format_naive_uri, generate_node_id, parse_import_text, render_qr_rgba};
use slint::{
    ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel,
};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;

const MAX_CONCURRENT_NODE_PROBES: usize = 3;

static NODE_LATENCIES: OnceLock<Mutex<HashMap<String, (String, i32)>>> = OnceLock::new();

fn latency_cache() -> &'static Mutex<HashMap<String, (String, i32)>> {
    NODE_LATENCIES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn latency_level_for(ok: bool, latency_ms: u64) -> i32 {
    if !ok {
        4
    } else if latency_ms < 150 {
        2
    } else if latency_ms < 350 {
        3
    } else {
        4
    }
}

fn set_node_latency(win: &MainWindow, node_id: &str, value: String, level: i32) {
    if let Ok(mut map) = latency_cache().lock() {
        map.insert(node_id.to_string(), (value.clone(), level));
    }
    let model_rc = win.get_nodes();
    if let Some(vec_model) = model_rc.as_any().downcast_ref::<VecModel<NodeRow>>() {
        for idx in 0..vec_model.row_count() {
            if let Some(mut row) = vec_model.row_data(idx) {
                if row.id.as_str() == node_id {
                    row.latency = SharedString::from(value);
                    row.latency_level = level;
                    vec_model.set_row_data(idx, row);
                    break;
                }
            }
        }
    }
}

struct AtomicResetGuard(Arc<AtomicBool>);

impl Drop for AtomicResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn load_theme_mode(data_dir: &std::path::Path) -> i32 {
    let raw = fs::read_to_string(data_dir.join("ui_theme.txt")).unwrap_or_default();
    match raw.trim() {
        "light" => 1,
        "dark" => 2,
        _ => 0,
    }
}

fn save_theme_mode(data_dir: &std::path::Path, mode: i32) {
    let label = match mode {
        1 => "light",
        2 => "dark",
        _ => "auto",
    };
    let _ = fs::create_dir_all(data_dir);
    let _ = fs::write(data_dir.join("ui_theme.txt"), label);
}

fn routing_mode_zh(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::BypassCn => "绕过大陆",
        RoutingMode::Global => "全局上网",
        RoutingMode::ProxyForeign => "仅代理外网",
        RoutingMode::BypassCnIp => "仅绕过大陆IP",
        RoutingMode::Custom => "纯自定义",
        RoutingMode::Direct => "仅本地端口",
    }
}

fn routing_mode_to_index(mode: RoutingMode) -> i32 {
    match mode {
        RoutingMode::BypassCn => 0,
        RoutingMode::Global => 1,
        RoutingMode::ProxyForeign => 2,
        RoutingMode::BypassCnIp => 3,
        RoutingMode::Custom => 4,
        RoutingMode::Direct => 5,
    }
}

fn per_app_mode_to_index(mode: PerAppMode) -> i32 {
    match mode {
        PerAppMode::AllApps => 0,
        PerAppMode::BypassSelected => 1,
        PerAppMode::ProxyOnlySelected => 2,
    }
}

fn concurrency_to_index(concurrency: u16) -> i32 {
    i32::from(concurrency.clamp(1, 4) - 1)
}

fn concurrency_from_index(idx: i32) -> u16 {
    (idx.clamp(0, 3) + 1) as u16
}

fn format_concurrency_badge(concurrency: u16) -> String {
    if concurrency > 1 {
        format!("×{concurrency}")
    } else {
        String::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedNodeForm {
    remark: String,
    protocol: String,
    server: String,
    port: u16,
    username: String,
    password: String,
    padding: bool,
    uot_version: u8,
    insecure_concurrency: u16,
    no_post_quantum: bool,
    host_resolver_ip: String,
}

#[allow(clippy::too_many_arguments)]
fn validate_node_form(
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
fn upsert_node_in_config(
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

fn reset_node_form(win: &MainWindow) {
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

fn populate_node_form_for_edit(win: &MainWindow, node: &NodeConfig) {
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

fn cleanup_ui_after_node_delete(win: &MainWindow, deleted_id: &str) {
    if win.get_selected_detail_id().as_str() == deleted_id {
        win.set_selected_detail_id("".into());
    }
    if win.get_editing_node_id().as_str() == deleted_id {
        reset_node_form(win);
    }
    win.set_qr_visible(false);
}

/// Platform-specific hooks implemented separately by Desktop (macOS/Win/Linux) and Android.
pub trait PlatformBridge: Send + Sync + 'static {
    fn is_android(&self) -> bool;
    /// Called when user clicks the master ON switch.
    fn start_proxy(&self, ctrl: Arc<EngineController>) -> Result<(), String>;
    /// Called when user clicks the master OFF switch.
    fn stop_proxy(&self, ctrl: Arc<EngineController>);
    /// Optional Android QR scanner trigger.
    fn request_qr_scan(&self) -> Result<(), String> {
        Err("当前平台暂不支持相机扫码，请直接粘贴链接".to_string())
    }
    /// Optional Android installed-app picker trigger.
    fn request_app_picker(&self) -> Result<(), String> {
        Err("仅 Android 支持分应用选择".to_string())
    }
    /// Trigger OTA APK download/install (Android) or open release download URL (Desktop).
    fn trigger_app_ota(&self, download_url: String) -> Result<String, String>;
    /// Desktop in-app self-update apply & clean relaunch hook.
    #[cfg(not(target_os = "android"))]
    fn apply_desktop_app_update(
        &self,
        _ctrl: Arc<EngineController>,
        _staged: naive_core::updater::StagedAppUpdate,
    ) -> Result<String, String> {
        Err("当前平台不支持应用内覆盖更新".to_string())
    }
}

pub fn build_main_window(
    ctrl: Arc<EngineController>,
    rt: Arc<tokio::runtime::Runtime>,
    bridge: Arc<dyn PlatformBridge>,
) -> Result<(MainWindow, slint::Timer), slint::PlatformError> {
    let win = MainWindow::new()?;
    win.set_is_android(bridge.is_android());
    win.set_app_version(SharedString::from(format!("v{}", env!("CARGO_PKG_VERSION"))));
    win.set_theme_mode(load_theme_mode(ctrl.data_dir()));

    sync_static_ui(&win, &ctrl);
    sync_live_ui(&win, &ctrl);
    if ctrl.config().nodes.is_empty() {
        win.set_show_add_drawer(true);
    }

    // 0. Persist user theme mode preference (0=auto, 1=light, 2=dark)
    {
        let c = ctrl.clone();
        win.on_theme_mode_changed(move |mode| {
            save_theme_mode(c.data_dir(), mode);
        });
    }

    let toggling = Arc::new(AtomicBool::new(false));
    let testing_all = Arc::new(AtomicBool::new(false));
    let updating_core = Arc::new(AtomicBool::new(false));
    let updating_app = Arc::new(AtomicBool::new(false));

    // 1. Master ON/OFF toggle (run on dedicated OS thread so PlatformBridge::block_on never panics inside Tokio)
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let b = bridge.clone();
        let tg = toggling.clone();
        win.on_toggle_master(move || {
            if tg.swap(true, Ordering::AcqRel) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message("代理正在切换状态，请稍候...".into());
                }
                return;
            }
            let running = c.is_running_sync();
            let w2 = w.clone();
            let c2 = c.clone();
            let b2 = b.clone();
            let tg2 = tg.clone();
            std::thread::spawn(move || {
                let _guard = AtomicResetGuard(tg2);
                let msg = if running {
                    b2.stop_proxy(c2.clone());
                    "总开关已关闭，系统网络已恢复直连。".to_string()
                } else {
                    match b2.start_proxy(c2.clone()) {
                        Ok(()) if b2.is_android() => "正在请求启动 Android VPN 服务...".to_string(),
                        Ok(()) => "代理服务已启动！".to_string(),
                        Err(e) => format!("启动失败：{e}"),
                    }
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        win.set_toast_message(SharedString::from(msg));
                        sync_live_ui(&win, &c2);
                    }
                });
            });
        });
    }

    // 2. Quick routing mode switch
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_select_routing_mode(move |mode_s| {
            let mode = RoutingMode::from_str(mode_s.as_str());
            if let Some(win) = w.upgrade() {
                match c.set_routing_mode_live(mode) {
                    Ok(()) => {
                        win.set_routing_mode(SharedString::from(mode.as_str()));
                        win.set_routing_mode_idx(routing_mode_to_index(mode));
                        win.set_toast_message(SharedString::from(format!(
                            "已实时切换全局路由：{}",
                            routing_mode_zh(mode)
                        )));
                    }
                    Err(e) => {
                        let actual = c.config().routing_mode;
                        win.set_routing_mode(SharedString::from(actual.as_str()));
                        win.set_routing_mode_idx(routing_mode_to_index(actual));
                        win.set_toast_message(SharedString::from(format!("切换失败：{e}")));
                    }
                }
            }
        });
    }

    // 3. Three-way connectivity probe
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_run_probe(move || {
            if let Some(win) = w.upgrade() {
                win.set_probe_cn("测速中...".into());
                win.set_probe_tcp("测速中...".into());
                win.set_probe_uot("测速中...".into());
                win.set_probe_cn_level(1);
                win.set_probe_tcp_level(1);
                win.set_probe_uot_level(1);
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let rep = c2.probe_connectivity().await;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        let fmt = |ok: bool, ms: u64, d: String| {
                            if ok {
                                format!("正常 {ms} ms")
                            } else {
                                format!("失败 ({d})")
                            }
                        };
                        win.set_probe_cn_level(latency_level_for(
                            rep.direct_cn.ok,
                            rep.direct_cn.latency_ms,
                        ));
                        win.set_probe_tcp_level(latency_level_for(
                            rep.proxy_tcp.ok,
                            rep.proxy_tcp.latency_ms,
                        ));
                        win.set_probe_uot_level(latency_level_for(
                            rep.proxy_uot.ok,
                            rep.proxy_uot.latency_ms,
                        ));
                        win.set_probe_cn(
                            fmt(rep.direct_cn.ok, rep.direct_cn.latency_ms, rep.direct_cn.detail)
                                .into(),
                        );
                        win.set_probe_tcp(
                            fmt(rep.proxy_tcp.ok, rep.proxy_tcp.latency_ms, rep.proxy_tcp.detail)
                                .into(),
                        );
                        win.set_probe_uot(
                            fmt(rep.proxy_uot.ok, rep.proxy_uot.latency_ms, rep.proxy_uot.detail)
                                .into(),
                        );
                    }
                });
            });
        });
    }

    // 3b. Batch test all nodes with bounded concurrency (max 3) and re-entrancy guard
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        let guard_flag = testing_all.clone();
        win.on_test_all_nodes(move || {
            let node_ids: Vec<String> = c.config().nodes.into_iter().map(|n| n.id).collect();
            if node_ids.is_empty() {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message("暂无节点可测速，请先添加或导入节点".into());
                }
                return;
            }
            if guard_flag.swap(true, Ordering::AcqRel) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message("正在进行批量连通性测试，请稍候...".into());
                }
                return;
            }

            let total = node_ids.len();
            if let Some(win) = w.upgrade() {
                win.set_testing_all_nodes(true);
                win.set_batch_test_status(format!("测速中 0/{total}").into());
                for id in &node_ids {
                    set_node_latency(&win, id, "测速中".to_string(), 1);
                }
            }

            let w2 = w.clone();
            let c2 = c.clone();
            let g2 = guard_flag.clone();
            r.spawn(async move {
                let _reset = AtomicResetGuard(g2);
                let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_NODE_PROBES));
                let completed = Arc::new(AtomicUsize::new(0));
                let ok_count = Arc::new(AtomicUsize::new(0));
                let mut handles = Vec::with_capacity(total);

                for id_s in node_ids {
                    let Ok(permit) = sem.clone().acquire_owned().await else {
                        break;
                    };
                    let c_task = c2.clone();
                    let w_task = w2.clone();
                    let done_cnt = completed.clone();
                    let ok_cnt = ok_count.clone();
                    handles.push(tokio::spawn(async move {
                        let _permit = permit;
                        let res = c_task.test_node_latency(&id_s).await;
                        let level = latency_level_for(res.ok, res.latency_ms);
                        let badge = if res.ok {
                            ok_cnt.fetch_add(1, Ordering::AcqRel);
                            format!("{} ms", res.latency_ms)
                        } else {
                            "超时".to_string()
                        };
                        let finished = done_cnt.fetch_add(1, Ordering::AcqRel) + 1;
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(win) = w_task.upgrade() {
                                set_node_latency(&win, &id_s, badge, level);
                                win.set_batch_test_status(format!("测速中 {finished}/{total}").into());
                            }
                        });
                    }));
                }

                for h in handles {
                    let _ = h.await;
                }

                let ok = ok_count.load(Ordering::Acquire);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        win.set_testing_all_nodes(false);
                        win.set_batch_test_status(format!("{ok}/{total} 可用").into());
                        win.set_toast_message(
                            format!("节点连通性测试完成：{ok}/{total} 个节点可用").into(),
                        );
                    }
                });
            });
        });
    }

    // 4. Reload rules
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_reload_rules(move || {
            c.reload_rules_live();
            if let Some(win) = w.upgrade() {
                sync_live_ui(&win, &c);
                win.set_toast_message("黑白名单规则已热重载生效（不断网）。".into());
            }
        });
    }

    // 5. Add or Edit manual node (with strict validation + in-place update preserving advanced fields)
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let b = bridge.clone();
        let tg = toggling.clone();
        win.on_add_manual_node(move || {
            let Some(win) = w.upgrade() else { return };
            let form = match validate_node_form(
                win.get_form_remark().as_str(),
                win.get_form_server().as_str(),
                win.get_form_port().as_str(),
                win.get_form_protocol().as_str(),
                win.get_form_uot().as_str(),
                win.get_form_username().to_string(),
                win.get_form_password().to_string(),
                win.get_form_padding(),
                concurrency_from_index(win.get_form_concurrency_idx()),
                win.get_form_no_pq(),
                win.get_form_host_ip().as_str(),
            ) {
                Ok(v) => v,
                Err(msg) => {
                    win.set_toast_message(msg.into());
                    return;
                }
            };

            let editing_id = win.get_editing_node_id().trim().to_string();
            let editing_opt = if editing_id.is_empty() {
                None
            } else {
                Some(editing_id.as_str())
            };

            let mut upsert_res: Result<(String, bool), &'static str> = Err("未保存");
            let save_res = c.update_config(|cfg| {
                upsert_res = upsert_node_in_config(cfg, editing_opt, form.clone());
            });
            if let Err(e) = save_res {
                win.set_toast_message(format!("保存节点失败：{e}").into());
                return;
            }
            let (saved_id, was_edit) = match upsert_res {
                Ok(v) => v,
                Err(msg) => {
                    reset_node_form(&win);
                    sync_static_ui(&win, &c);
                    sync_live_ui(&win, &c);
                    win.set_toast_message(msg.into());
                    return;
                }
            };

            if was_edit {
                if let Ok(mut map) = latency_cache().lock() {
                    map.remove(&saved_id);
                }
            }

            reset_node_form(&win);
            sync_static_ui(&win, &c);
            sync_live_ui(&win, &c);

            if was_edit {
                let is_active = c.config().active_node_id == saved_id;
                if is_active && c.is_running_sync() {
                    if b.is_android() {
                        win.set_toast_message(
                            "节点修改已保存；当前节点正在运行，请关闭并重新开启总开关以应用新配置。"
                                .into(),
                        );
                    } else if !tg.swap(true, Ordering::AcqRel) {
                        win.set_toast_message("节点修改已保存，正在自动重启代理生效...".into());
                        let w2 = w.clone();
                        let c2 = c.clone();
                        let b2 = b.clone();
                        let tg2 = tg.clone();
                        std::thread::spawn(move || {
                            let _guard = AtomicResetGuard(tg2);
                            b2.stop_proxy(c2.clone());
                            let msg = match b2.start_proxy(c2.clone()) {
                                Ok(()) => "节点修改已保存并自动重启代理生效！".to_string(),
                                Err(e) => format!("节点修改已保存，但自动重启失败：{e}"),
                            };
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = w2.upgrade() {
                                    sync_live_ui(&win, &c2);
                                    win.set_toast_message(msg.into());
                                }
                            });
                        });
                    } else {
                        win.set_toast_message("节点修改已保存（重启总开关后生效）。".into());
                    }
                } else {
                    win.set_toast_message("节点修改已保存！".into());
                }
            } else {
                win.set_toast_message("节点已保存！".into());
            }
        });
    }

    // 5b. Open edit-node drawer pre-populated with existing NodeConfig
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_edit_node(move |id| {
            let Some(win) = w.upgrade() else { return };
            let cfg = c.config();
            let Some(node) = cfg.nodes.iter().find(|n| n.id == id.as_str()) else {
                win.set_toast_message("未找到该节点，无法编辑".into());
                return;
            };
            populate_node_form_for_edit(&win, node);
        });
    }

    // 5c. Cancel editing node & reset form
    {
        let w = win.as_weak();
        win.on_cancel_edit_node(move || {
            if let Some(win) = w.upgrade() {
                reset_node_form(&win);
            }
        });
    }

    // 6. Batch import nodes
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_import_nodes_batch(move || {
            let Some(win) = w.upgrade() else { return };
            let parsed = parse_import_text(win.get_import_text().as_str());
            if parsed.is_empty() {
                win.set_toast_message("未识别出有效 naive+https:// 链接或 JSON 节点".into());
                return;
            }
            let count = parsed.len();
            if let Err(e) = c.update_config(|cfg| {
                for n in parsed {
                    if cfg.active_node_id.is_empty() {
                        cfg.active_node_id = n.id.clone();
                    }
                    cfg.nodes.push(n);
                }
            }) {
                win.set_toast_message(format!("导入保存失败：{e}").into());
                return;
            }
            win.set_import_text("".into());
            win.set_show_add_drawer(false);
            sync_static_ui(&win, &c);
            sync_live_ui(&win, &c);
            win.set_toast_message(format!("成功导入 {count} 个节点！").into());
        });
    }

    // 7. Node actions (primary, backup, test, QR, delete)
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let b = bridge.clone();
        let tg = toggling.clone();
        win.on_select_primary_node(move |id| {
            let id_s = id.to_string();
            let already_active = c.config().active_node_id == id_s;
            if let Err(e) = c.update_config(|cfg| {
                cfg.active_node_id = id_s.clone();
                if cfg.backup_node_id == id_s {
                    cfg.backup_node_id.clear();
                }
            }) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message(format!("切换主节点失败：{e}").into());
                }
                return;
            }
            if let Some(win) = w.upgrade() {
                sync_static_ui(&win, &c);
                sync_live_ui(&win, &c);
                if c.is_running_sync() && !already_active {
                    if b.is_android() {
                        win.set_toast_message(
                            "已切换为主节点；代理运行中，请关闭并重新开启总开关以应用新节点。".into(),
                        );
                    } else if !tg.swap(true, Ordering::AcqRel) {
                        win.set_toast_message("已切换主节点，正在自动重启代理生效...".into());
                        let w2 = w.clone();
                        let c2 = c.clone();
                        let b2 = b.clone();
                        let tg2 = tg.clone();
                        std::thread::spawn(move || {
                            let _guard = AtomicResetGuard(tg2);
                            b2.stop_proxy(c2.clone());
                            let msg = match b2.start_proxy(c2.clone()) {
                                Ok(()) => "主节点已切换并自动重启代理生效！".to_string(),
                                Err(e) => format!("主节点已保存，但自动重启失败：{e}"),
                            };
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = w2.upgrade() {
                                    sync_live_ui(&win, &c2);
                                    win.set_toast_message(msg.into());
                                }
                            });
                        });
                    } else {
                        win.set_toast_message("已切换为主节点（重启总开关后生效）。".into());
                    }
                } else {
                    win.set_toast_message("已切换为主节点。".into());
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_select_backup_node(move |id| {
            let id_s = id.to_string();
            if c.config().active_node_id == id_s {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message("该节点已是主节点，请选择其他节点作为备用节点。".into());
                }
                return;
            }
            if let Err(e) = c.update_config(|cfg| {
                cfg.backup_node_id = id_s;
                cfg.failover_enabled = true;
            }) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message(format!("设置备用节点失败：{e}").into());
                }
                return;
            }
            if let Some(win) = w.upgrade() {
                sync_static_ui(&win, &c);
                sync_live_ui(&win, &c);
                if c.is_running_sync() {
                    win.set_toast_message(
                        "已设为备用节点并开启主备故障转移；重启总开关后生效。".into(),
                    );
                } else {
                    win.set_toast_message("已设为故障转移备用节点并开启主备切换。".into());
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_test_node(move |id| {
            let id_s = id.to_string();
            if let Some(win) = w.upgrade() {
                set_node_latency(&win, &id_s, "测速中".to_string(), 1);
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let res = c2.test_node_latency(&id_s).await;
                let level = latency_level_for(res.ok, res.latency_ms);
                let (badge, msg) = if res.ok {
                    (
                        format!("{} ms", res.latency_ms),
                        format!("节点测速正常：{} ms", res.latency_ms),
                    )
                } else {
                    (
                        "超时".to_string(),
                        format!("节点测速失败：{}", res.detail),
                    )
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        set_node_latency(&win, &id_s, badge, level);
                        win.set_toast_message(msg.into());
                    }
                });
            });
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_show_node_qr(move |id| {
            let Some(win) = w.upgrade() else { return };
            let cfg = c.config();
            let Some(node) = cfg.nodes.iter().find(|n| n.id == id.as_str()) else {
                win.set_toast_message("未找到该节点，无法生成二维码".into());
                return;
            };
            let uri = format_naive_uri(node);
            match render_qr_rgba(&uri, 5) {
                Ok((qw, qh, rgba)) => {
                    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(qw, qh);
                    buf.make_mut_bytes().copy_from_slice(&rgba);
                    win.set_qr_image(Image::from_rgba8(buf));
                    win.set_qr_title(node.display_label().into());
                    win.set_qr_uri(uri.into());
                    win.set_qr_visible(true);
                }
                Err(e) => {
                    win.set_toast_message(format!("二维码生成失败：{e}").into());
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_delete_node(move |id| {
            let id_s = id.to_string();
            let was_active = c.config().active_node_id == id_s;
            if let Err(e) = c.update_config(|cfg| {
                cfg.nodes.retain(|n| n.id != id_s);
                if cfg.active_node_id == id_s {
                    cfg.active_node_id = cfg.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
                }
                if cfg.backup_node_id == id_s {
                    cfg.backup_node_id.clear();
                }
            }) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message(format!("删除节点失败：{e}").into());
                }
                return;
            }
            if let Ok(mut map) = latency_cache().lock() {
                map.remove(&id_s);
            }
            if let Some(win) = w.upgrade() {
                cleanup_ui_after_node_delete(&win, &id_s);
                sync_static_ui(&win, &c);
                sync_live_ui(&win, &c);
                if was_active && c.is_running_sync() {
                    win.set_toast_message(
                        "已删除原主节点；当前隧道仍在运行，请重启总开关应用新配置。".into(),
                    );
                } else {
                    win.set_toast_message("节点已删除。".into());
                }
            }
        });
    }

    // 8. Android QR scan & Per-App picker hooks
    {
        let w = win.as_weak();
        let b = bridge.clone();
        win.on_scan_qr_android(move || {
            if let Err(e) = b.request_qr_scan() {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message(e.into());
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let b = bridge.clone();
        win.on_pick_android_apps(move || {
            if let Err(e) = b.request_app_picker() {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message(e.into());
                }
            }
        });
    }

    // 9. Save settings + JSON backup export/import
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_save_settings(move || {
            let Some(win) = w.upgrade() else { return };
            let mixed_port = match win.get_opt_mixed_port().trim().parse::<u16>() {
                Ok(p) if p >= 1 => p,
                _ => {
                    win.set_toast_message("本地混合端口无效：请填写 1 ~ 65535 之间的整数".into());
                    return;
                }
            };
            let cn_servers: Vec<String> = win
                .get_opt_cn_dns()
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
            let remote_servers: Vec<String> = win
                .get_opt_remote_dns()
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
            if cn_servers.is_empty() || remote_servers.is_empty() {
                win.set_toast_message("国内 DNS 和海外 DNS 均不能为空".into());
                return;
            }

            if let Err(e) = c.update_config(|cfg| {
                cfg.proxy_mode = if win.get_opt_tun_mode() || win.get_is_android() {
                    ProxyMode::Tun
                } else {
                    ProxyMode::SystemProxy
                };
                cfg.ipv6 = win.get_opt_ipv6();
                cfg.udp_enabled = win.get_opt_udp();
                cfg.block_quic_udp443 = win.get_opt_block_quic();
                cfg.failover_enabled = win.get_opt_failover();
                cfg.dns.mode = if win.get_opt_fakeip() {
                    DnsMode::Fakeip
                } else {
                    DnsMode::Realip
                };
                cfg.dns.filter_proxy_aaaa = win.get_opt_filter_aaaa();
                cfg.dns.adblock_enabled = win.get_opt_adblock_dns();
                cfg.allow_lan = win.get_opt_allow_lan();
                cfg.close_to_tray = win.get_opt_close_to_tray();
                cfg.show_tray_speed = win.get_opt_show_tray_speed();
                cfg.mixed_port = mixed_port;
                cfg.dns.cn_servers = cn_servers;
                cfg.dns.remote_servers = remote_servers;
                cfg.android_per_app.mode = match win.get_opt_per_app_mode().trim() {
                    "bypass-selected" => PerAppMode::BypassSelected,
                    "proxy-only-selected" => PerAppMode::ProxyOnlySelected,
                    _ => PerAppMode::AllApps,
                };
                cfg.android_per_app.packages = win
                    .get_opt_per_app_packages()
                    .split([',', '\n', ';'])
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }) {
                win.set_toast_message(format!("保存设置失败：{e}").into());
                return;
            }
            c.reload_rules_live();
            sync_static_ui(&win, &c);
            sync_live_ui(&win, &c);
            if c.is_running_sync() {
                win.set_toast_message(
                    "设置已保存！若修改了代理模式/端口/IPv6/DNS/分应用，请重启总开关生效。".into(),
                );
            } else {
                win.set_toast_message("设置已保存！".into());
            }
        });
    }
    // 9a. Instant Dock / taskbar hide-on-close toggle (window close always stays running in status bar)
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_toggle_close_to_tray(move |enabled| {
            let Some(win) = w.upgrade() else { return };
            match c.update_config(|cfg| {
                cfg.close_to_tray = enabled;
            }) {
                Ok(_) => {
                    win.set_opt_close_to_tray(enabled);
                    win.set_toast_message(
                        if enabled {
                            "已开启：关闭窗口时隐藏 Dock / 任务栏图标（状态栏保持后台运行）。"
                        } else {
                            "已关闭：关闭窗口时保留 Dock / 任务栏图标（状态栏保持后台运行）。"
                        }
                        .into(),
                    );
                }
                Err(e) => {
                    win.set_opt_close_to_tray(c.config().close_to_tray);
                    win.set_toast_message(format!("保存窗口关闭设置失败：{e}").into());
                }
            }
        });
    }
    // 9b. Instant status-bar live speed display toggle
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_toggle_tray_speed(move |enabled| {
            let Some(win) = w.upgrade() else { return };
            match c.update_config(|cfg| {
                cfg.show_tray_speed = enabled;
            }) {
                Ok(_) => {
                    win.set_opt_show_tray_speed(enabled);
                    win.set_toast_message(
                        if enabled {
                            "已开启状态栏实时网速显示。"
                        } else {
                            "已关闭状态栏实时网速显示。"
                        }
                        .into(),
                    );
                }
                Err(e) => {
                    win.set_opt_show_tray_speed(c.config().show_tray_speed);
                    win.set_toast_message(format!("保存状态栏网速设置失败：{e}").into());
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_export_backup(move || {
            let Some(win) = w.upgrade() else { return };
            match c.config().export_backup_json(c.rules_dir()) {
                Ok(json) => {
                    win.set_backup_json_text(json.into());
                    win.set_toast_message(
                        "已导出跨端统一 JSON 备份，可复制到其他设备导入。".into(),
                    );
                }
                Err(e) => win.set_toast_message(format!("导出失败：{e}").into()),
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_import_backup(move || {
            let Some(win) = w.upgrade() else { return };
            let txt = win.get_backup_json_text().to_string();
            match naive_core::config::AppConfig::import_backup_json(
                &txt,
                c.data_dir(),
                c.rules_dir(),
            ) {
                Ok(new_cfg) => {
                    if let Err(e) = c.update_config(|cfg| *cfg = new_cfg) {
                        win.set_toast_message(format!("恢复配置保存失败：{e}").into());
                        return;
                    }
                    if let Ok(mut map) = latency_cache().lock() {
                        map.clear();
                    }
                    win.set_selected_detail_id("".into());
                    if !win.get_editing_node_id().is_empty() {
                        reset_node_form(&win);
                    }
                    c.reload_rules_live();
                    sync_static_ui(&win, &c);
                    sync_live_ui(&win, &c);
                    win.set_toast_message("JSON 备份恢复成功！".into());
                }
                Err(e) => win.set_toast_message(format!("恢复失败：{e}").into()),
            }
        });
    }

    // 10. Whitelist / Blacklist rule updates, rollback, custom editors
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_update_single_rule(move |key| {
            let k = key.to_string();
            if let Some(win) = w.upgrade() {
                win.set_toast_message(format!("正在更新规则 [{k}]...").into());
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let cfg = c2.config();
                let res =
                    update_single_rule(&k, &cfg, c2.rules_dir(), c2.is_running_sync(), c2.logs())
                        .await;
                c2.reload_rules_live();
                let msg = match res {
                    Ok(n) => format!("规则 [{k}] 更新完成：{n} 条并已热重载"),
                    Err(e) => format!("规则 [{k}] 更新失败：{e}"),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        sync_static_ui(&win, &c2);
                        sync_live_ui(&win, &c2);
                        win.set_toast_message(msg.into());
                    }
                });
            });
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_rollback_single_rule(move |key| {
            if let Some(win) = w.upgrade() {
                match rollback_single_rule(key.as_str(), c.rules_dir(), c.logs()) {
                    Ok(()) => {
                        c.reload_rules_live();
                        sync_static_ui(&win, &c);
                        sync_live_ui(&win, &c);
                        win.set_toast_message(format!("已回滚规则 [{key}] 并热重载").into());
                    }
                    Err(e) => win.set_toast_message(e.into()),
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_update_all_rules(move || {
            if let Some(win) = w.upgrade() {
                win.set_toast_message("正在批量更新黑白名单规则库...".into());
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let cfg = c2.config();
                let (ok, fail) =
                    update_all_enabled_rules(&cfg, c2.rules_dir(), c2.is_running_sync(), c2.logs())
                        .await;
                c2.reload_rules_live();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        sync_static_ui(&win, &c2);
                        sync_live_ui(&win, &c2);
                        win.set_toast_message(
                            format!("黑白名单更新完成：成功 {ok}，失败 {fail}").into(),
                        );
                    }
                });
            });
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_save_custom_rules(move || {
            let Some(win) = w.upgrade() else { return };
            let rdir = c.rules_dir();
            if let Err(e) = fs::create_dir_all(rdir)
                .and_then(|_| {
                    fs::write(
                        rdir.join("custom_direct.txt"),
                        win.get_custom_direct().as_str(),
                    )
                })
                .and_then(|_| {
                    fs::write(
                        rdir.join("custom_proxy.txt"),
                        win.get_custom_proxy().as_str(),
                    )
                })
                .and_then(|_| {
                    fs::write(
                        rdir.join("custom_block.txt"),
                        win.get_custom_block().as_str(),
                    )
                })
            {
                win.set_toast_message(format!("写入本地规则文件失败：{e}").into());
                return;
            }
            let rw = win.get_remote_whitelist_url().trim().to_string();
            let rb = win.get_remote_blacklist_url().trim().to_string();
            let rk = win.get_remote_blocklist_url().trim().to_string();
            if let Err(e) = c.update_config(|cfg| {
                cfg.rules.enable_remote_whitelist = !rw.is_empty();
                cfg.rules.url_remote_whitelist = rw;
                cfg.rules.enable_remote_blacklist = !rb.is_empty();
                cfg.rules.url_remote_blacklist = rb;
                cfg.rules.enable_remote_blocklist = !rk.is_empty();
                cfg.rules.url_remote_blocklist = rk;
            }) {
                win.set_toast_message(format!("保存订阅 URL 失败：{e}").into());
                return;
            }
            c.reload_rules_live();
            sync_live_ui(&win, &c);
            win.set_toast_message("本地黑白名单与远程订阅 URL 已保存并热重载！".into());
        });
    }

    // 11. Updates & Logs
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_check_updates(move || {
            if let Some(win) = w.upgrade() {
                win.set_upd_version_info("正在查询 GitHub 最新版本...".into());
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let cfg = c2.config();
                let res = check_versions(&cfg, c2.naive_version(), c2.is_running_sync()).await;
                let info = format!(
                    "平台: {} | 客户端: {} → 最新 {} | Naive 内核: {} → 最新 {}",
                    res.platform_tag,
                    res.app_local,
                    res.app_latest,
                    res.naive_local,
                    res.naive_latest
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        win.set_upd_version_info(info.into());
                    }
                });
            });
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        let uc = updating_core.clone();
        win.on_update_naive_core(move || {
            if uc.swap(true, Ordering::AcqRel) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message("正在更新中，请稍候...".into());
                }
                return;
            }
            if let Some(win) = w.upgrade() {
                win.set_toast_message("正在检查并更新 naive 内核...".into());
            }
            let w2 = w.clone();
            let c2 = c.clone();
            let uc2 = uc.clone();
            r.spawn(async move {
                let _guard = AtomicResetGuard(uc2);
                #[cfg(not(target_os = "android"))]
                let msg = {
                    let cfg = c2.config();
                    match naive_core::updater::update_desktop_naive_binary(
                        &cfg,
                        c2.data_dir(),
                        c2.is_running_sync(),
                        c2.logs(),
                    )
                    .await
                    {
                        Ok(p) => {
                            let path_str = p.to_string_lossy().into_owned();
                            if let Err(e) = c2.update_config(|cc| cc.naive_bin_path = path_str) {
                                format!("内核已下载，但保存路径失败：{e}")
                            } else {
                                "naive 内核已更新并校验通过！".to_string()
                            }
                        }
                        Err(e) => format!("naive 内核更新失败：{e}"),
                    }
                };
                #[cfg(target_os = "android")]
                let msg =
                    "Android 遵循 W^X 安全规范，请点击「App OTA」下载并安装新版 APK 同步最新 naive 内核。"
                        .to_string();

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        sync_live_ui(&win, &c2);
                        win.set_toast_message(msg.into());
                    }
                });
            });
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let b = bridge.clone();
        let r = rt.clone();
        let ua = updating_app.clone();
        win.on_update_app_ota(move || {
            if ua.swap(true, Ordering::AcqRel) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message("正在更新中，请稍候...".into());
                }
                return;
            }
            #[cfg(not(target_os = "android"))]
            let start_toast = "正在检查并下载最新客户端（含 SHA256 校验）...";
            #[cfg(target_os = "android")]
            let start_toast = "正在查询最新客户端发布包...";
            if let Some(win) = w.upgrade() {
                win.set_toast_message(start_toast.into());
            }
            let w2 = w.clone();
            let c2 = c.clone();
            let b2 = b.clone();
            let ua2 = ua.clone();
            r.spawn(async move {
                let _guard = AtomicResetGuard(ua2);
                #[cfg(not(target_os = "android"))]
                let msg = {
                    let cfg = c2.config();
                    match naive_core::updater::download_and_stage_desktop_app_update(
                        &cfg,
                        c2.data_dir(),
                        c2.is_running_sync(),
                        c2.logs(),
                    )
                    .await
                    {
                        Ok(naive_core::updater::DesktopUpdateOutcome::AlreadyLatest {
                            current,
                            latest,
                        }) => format!("当前已是最新版本（{current}，最新 {latest}）"),
                        Ok(naive_core::updater::DesktopUpdateOutcome::FallbackBrowser {
                            url,
                            reason,
                        }) => match b2.trigger_app_ota(url) {
                            Ok(_) => reason,
                            Err(e) => format!("{reason}（打开浏览器失败：{e}）"),
                        },
                        Ok(naive_core::updater::DesktopUpdateOutcome::Ready(staged)) => {
                            let ver_display = if staged.version.starts_with('v')
                                || staged.version.starts_with('V')
                            {
                                staged.version.clone()
                            } else {
                                format!("v{}", staged.version)
                            };
                            let w_pre = w2.clone();
                            let pre_msg = format!(
                                "{ver_display} 校验通过，正在停止代理并自动更新重启..."
                            );
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = w_pre.upgrade() {
                                    win.set_toast_message(pre_msg.into());
                                }
                            });
                            let staged_dir = staged.staged_dir.clone();
                            let b_apply = b2.clone();
                            let c_apply = c2.clone();
                            let apply_res = tokio::task::spawn_blocking(move || {
                                b_apply.apply_desktop_app_update(c_apply, staged)
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("应用更新任务异常中断：{e}")));
                            match apply_res {
                                Ok(m) => m,
                                Err(e) => {
                                    let _ = fs::remove_dir_all(&staged_dir);
                                    format!("客户端更新失败：{e}")
                                }
                            }
                        }
                        Err(e) => format!("客户端更新失败：{e}"),
                    }
                };
                #[cfg(target_os = "android")]
                let msg = {
                    let cfg = c2.config();
                    let res = check_versions(&cfg, c2.naive_version(), c2.is_running_sync()).await;
                    let url = if res.app_download_url.is_empty() {
                        format!(
                            "https://github.com/{}/releases/latest",
                            cfg.update.github_repo
                        )
                    } else {
                        res.app_download_url
                    };
                    match b2.trigger_app_ota(url) {
                        Ok(m) => m,
                        Err(e) => format!("更新触发失败：{e}"),
                    }
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        win.set_toast_message(msg.into());
                    }
                });
            });
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_save_update_settings(move || {
            let Some(win) = w.upgrade() else { return };
            let repo = win.get_upd_github_repo().trim().to_string();
            let proxy = win.get_upd_github_proxy().trim().to_string();
            if repo.is_empty() || !repo.contains('/') {
                win.set_toast_message("GitHub 仓库格式无效，应为 owner/repo".into());
                return;
            }
            if !proxy.is_empty()
                && !proxy.starts_with("https://")
                && !proxy.starts_with("http://")
            {
                win.set_toast_message("GitHub 镜像前缀必须以 https:// 或 http:// 开头".into());
                return;
            }
            if let Err(e) = c.update_config(|cfg| {
                cfg.update.github_repo = repo;
                cfg.update.github_proxy = proxy;
                cfg.update.use_local_proxy = win.get_upd_use_local_proxy();
            }) {
                win.set_toast_message(format!("保存更新配置失败：{e}").into());
                return;
            }
            win.set_toast_message("更新源设置已保存！".into());
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_switch_log_tab(move |tab| {
            if let Some(win) = w.upgrade() {
                win.set_log_text(format_logs_for_tab(c.logs(), tab).into());
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_clear_logs(move || {
            c.logs().clear(None);
            if let Some(win) = w.upgrade() {
                win.set_log_text("".into());
            }
        });
    }

    // Periodic 1.5s live status & log refresh timer
    let timer = slint::Timer::default();
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(1500),
            move || {
                if let Some(win) = w.upgrade() {
                    sync_live_ui(&win, &c);
                }
            },
        );
    }

    Ok((win, timer))
}

fn extract_ts_prefix(line: &str) -> Option<&str> {
    let prefix = line.get(..10)?;
    let b = prefix.as_bytes();
    if b[0] == b'['
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3] == b':'
        && b[4].is_ascii_digit()
        && b[5].is_ascii_digit()
        && b[6] == b':'
        && b[7].is_ascii_digit()
        && b[8].is_ascii_digit()
        && b[9] == b']'
    {
        Some(prefix)
    } else {
        None
    }
}

fn tag_log_line(tag: &str, line: &str) -> String {
    if let Some(ts) = extract_ts_prefix(line) {
        if let Some(rest) = line.get(10..) {
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            return format!("{ts} [{tag}] {rest}");
        }
    }
    format!("[{tag}] {line}")
}

fn format_logs_for_tab(logs: &LogStore, tab: i32) -> String {
    match tab {
        1 => logs.get_text(LogCategory::Router),
        2 => {
            let raw = logs.get_text(LogCategory::Router);
            raw.lines()
                .filter(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower.contains("dns")
                        || lower.contains("fakeip")
                        || lower.contains("aaaa")
                        || lower.contains("adblock")
                        || line.contains("解析")
                        || line.contains("域名")
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        3 => logs.get_text(LogCategory::Naive),
        4 => logs.get_text(LogCategory::Updater),
        _ => {
            // 0 = 全部 (merge Router, Naive, Updater chronologically by [HH:MM:SS] prefix)
            let mut entries: Vec<(String, usize, String)> = Vec::new();
            let mut seq = 0usize;
            for (cat, tag) in [
                (LogCategory::Router, "路由"),
                (LogCategory::Naive, "Naive"),
                (LogCategory::Updater, "系统"),
            ] {
                let text = logs.get_text(cat);
                let mut last_ts = String::new();
                for line in text.lines() {
                    if line.is_empty() {
                        continue;
                    }
                    if let Some(ts) = extract_ts_prefix(line) {
                        last_ts = ts.to_string();
                    }
                    entries.push((last_ts.clone(), seq, tag_log_line(tag, line)));
                    seq += 1;
                }
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            entries
                .into_iter()
                .map(|(_, _, line)| line)
                .collect::<Vec<_>>()
                .join("\n")
        }
    }
}

pub fn sync_static_ui(win: &MainWindow, ctrl: &EngineController) {
    let cfg = ctrl.config();
    win.set_routing_mode(cfg.routing_mode.as_str().into());
    win.set_routing_mode_idx(routing_mode_to_index(cfg.routing_mode));
    win.set_proxy_mode(
        match cfg.proxy_mode {
            ProxyMode::SystemProxy => "系统代理 (免提权)",
            ProxyMode::Tun => "TUN 虚拟网卡",
        }
        .into(),
    );

    let cached_latencies = {
        let mut guard = latency_cache().lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|id, _| cfg.nodes.iter().any(|n| &n.id == id));
        guard.clone()
    };

    let rows: Vec<NodeRow> = cfg
        .nodes
        .iter()
        .map(|n| {
            let (lat_text, lat_level) = cached_latencies
                .get(&n.id)
                .cloned()
                .unwrap_or_else(|| (String::new(), 0));
            NodeRow {
                id: n.id.clone().into(),
                remark: n.display_label().into(),
                endpoint: format!("{}:{}", n.server, n.port).into(),
                protocol: n.protocol.to_ascii_uppercase().into(),
                uot: if n.uot_version == 0 {
                    "UDP关".into()
                } else {
                    format!("UoT v{}", n.uot_version).into()
                },
                concurrency_badge: format_concurrency_badge(n.insecure_concurrency).into(),
                is_active: n.id == cfg.active_node_id,
                is_backup: cfg.failover_enabled
                    && !cfg.backup_node_id.is_empty()
                    && n.id == cfg.backup_node_id
                    && n.id != cfg.active_node_id,
                latency: lat_text.into(),
                latency_level: lat_level,
            }
        })
        .collect();
    win.set_nodes(ModelRc::from(Rc::new(VecModel::from(rows))));

    let rule_rows: Vec<RuleRow> = list_rule_metas(ctrl.rules_dir())
        .into_iter()
        .map(|m| RuleRow {
            key: m.key.into(),
            label: m.label.into(),
            entries: m.entries.to_string().into(),
            updated_at: m.updated_at.into(),
            has_backup: m.has_backup,
        })
        .collect();
    win.set_rule_rows(ModelRc::from(Rc::new(VecModel::from(rule_rows))));

    let is_tun = cfg.proxy_mode == ProxyMode::Tun;
    let is_fakeip = cfg.dns.mode == DnsMode::Fakeip;
    win.set_opt_tun_mode(is_tun);
    win.set_opt_tun_mode_idx(i32::from(is_tun));
    win.set_opt_ipv6(cfg.ipv6);
    win.set_opt_udp(cfg.udp_enabled);
    win.set_opt_block_quic(cfg.block_quic_udp443);
    win.set_opt_failover(cfg.failover_enabled);
    win.set_opt_fakeip(is_fakeip);
    win.set_opt_fakeip_idx(i32::from(is_fakeip));
    win.set_opt_filter_aaaa(cfg.dns.filter_proxy_aaaa);
    win.set_opt_adblock_dns(cfg.dns.adblock_enabled);
    win.set_opt_allow_lan(cfg.allow_lan);
    win.set_opt_close_to_tray(cfg.close_to_tray);
    win.set_opt_show_tray_speed(cfg.show_tray_speed);
    win.set_opt_mixed_port(cfg.mixed_port.to_string().into());
    win.set_opt_cn_dns(cfg.dns.cn_servers.join(" ").into());
    win.set_opt_remote_dns(cfg.dns.remote_servers.join(" ").into());
    win.set_opt_per_app_mode(
        match cfg.android_per_app.mode {
            PerAppMode::AllApps => "all-apps",
            PerAppMode::BypassSelected => "bypass-selected",
            PerAppMode::ProxyOnlySelected => "proxy-only-selected",
        }
        .into(),
    );
    win.set_opt_per_app_mode_idx(per_app_mode_to_index(cfg.android_per_app.mode));
    win.set_opt_per_app_packages(cfg.android_per_app.packages.join(",").into());

    let rdir = ctrl.rules_dir();
    win.set_custom_direct(
        fs::read_to_string(rdir.join("custom_direct.txt"))
            .unwrap_or_default()
            .into(),
    );
    win.set_custom_proxy(
        fs::read_to_string(rdir.join("custom_proxy.txt"))
            .unwrap_or_default()
            .into(),
    );
    win.set_custom_block(
        fs::read_to_string(rdir.join("custom_block.txt"))
            .unwrap_or_default()
            .into(),
    );
    win.set_remote_whitelist_url(cfg.rules.url_remote_whitelist.into());
    win.set_remote_blacklist_url(cfg.rules.url_remote_blacklist.into());
    win.set_remote_blocklist_url(cfg.rules.url_remote_blocklist.into());

    win.set_upd_github_repo(cfg.update.github_repo.into());
    win.set_upd_github_proxy(cfg.update.github_proxy.into());
    win.set_upd_use_local_proxy(cfg.update.use_local_proxy);
}

pub fn sync_live_ui(win: &MainWindow, ctrl: &EngineController) {
    let snap = ctrl.snapshot();
    let live_cfg = ctrl.config();
    let live_mode = live_cfg.routing_mode;
    if win.get_routing_mode().as_str() != live_mode.as_str() {
        win.set_routing_mode(live_mode.as_str().into());
        win.set_routing_mode_idx(routing_mode_to_index(live_mode));
    }
    if win.get_opt_close_to_tray() != live_cfg.close_to_tray {
        win.set_opt_close_to_tray(live_cfg.close_to_tray);
    }
    if win.get_opt_show_tray_speed() != live_cfg.show_tray_speed {
        win.set_opt_show_tray_speed(live_cfg.show_tray_speed);
    }
    win.set_proxy_running(snap.running);
    win.set_naive_running(snap.naive_running);
    win.set_active_node_label(snap.active_node_label.into());
    win.set_failover_label(
        if snap.using_backup {
            "备用节点接管"
        } else {
            "主节点在线"
        }
        .into(),
    );
    win.set_naive_version(snap.naive_version.into());

    let up = fmt_bytes(snap.tx_bytes);
    let down = fmt_bytes(snap.rx_bytes);
    let uptime = fmt_uptime(snap.uptime_secs);

    win.set_stat_upload(up.clone().into());
    win.set_stat_download(down.clone().into());
    win.set_stat_conns(format!("TCP {} · UDP {}", snap.active_tcp, snap.active_udp).into());
    win.set_stat_uptime(uptime.clone().into());
    win.set_traffic_summary(format!("↑ {up}   ↓ {down}").into());
    win.set_conn_summary(
        format!(
            "TCP: {}  |  UDP: {}  |  运行时长: {}",
            snap.active_tcp, snap.active_udp, uptime
        )
        .into(),
    );
    win.set_rule_summary(
        format!(
            "大陆域名: {} | 大陆IP: {}/{} | GFWList: {} | 广告: {}",
            snap.rules.chinalist_domains,
            snap.rules.chnroute_v4,
            snap.rules.chnroute_v6,
            snap.rules.gfwlist_domains,
            snap.rules.adblock_domains
        )
        .into(),
    );
    if win.get_active_tab() == 2 {
        win.set_log_text(format_logs_for_tab(ctrl.logs(), win.get_log_tab()).into());
    }
}

fn fmt_bytes(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", units[i])
    }
}

fn fmt_uptime(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_latency_level_thresholds() {
        assert_eq!(latency_level_for(false, 20), 4);
        assert_eq!(latency_level_for(true, 42), 2);
        assert_eq!(latency_level_for(true, 149), 2);
        assert_eq!(latency_level_for(true, 150), 3);
        assert_eq!(latency_level_for(true, 349), 3);
        assert_eq!(latency_level_for(true, 350), 4);
    }

    #[test]
    fn test_fmt_uptime_and_bytes() {
        assert_eq!(fmt_uptime(0), "0s");
        assert_eq!(fmt_uptime(59), "59s");
        assert_eq!(fmt_uptime(125), "2m 5s");
        assert_eq!(fmt_uptime(3665), "1h 1m");
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(2048), "2.00 KiB");
    }

    #[test]
    fn test_format_logs_five_segments() {
        let store = LogStore::new(64);
        store.push(LogCategory::Router, "分流模式已热切换为: bypass-cn");
        store.push(LogCategory::Router, "DNS FakeIP 查询 google.com -> 198.18.0.1");
        store.push(LogCategory::Naive, "Listening on socks://127.0.0.1:10808");
        store.push(LogCategory::Naive, "第一行\n[a中文日志] 续行");
        store.push(LogCategory::Updater, "更新成功 [chinalist]：1234 条有效规则");

        let all = format_logs_for_tab(&store, 0);
        assert!(all.contains("[路由]"));
        assert!(all.contains("[Naive]"));
        assert!(all.contains("[Naive] [a中文日志] 续行"));
        assert!(all.contains("[系统]"));

        let router = format_logs_for_tab(&store, 1);
        assert!(router.contains("bypass-cn"));
        assert!(router.contains("DNS FakeIP"));

        let dns = format_logs_for_tab(&store, 2);
        assert!(dns.contains("DNS FakeIP"));
        assert!(!dns.contains("bypass-cn"));

        let naive = format_logs_for_tab(&store, 3);
        assert!(naive.contains("10808"));
        assert!(naive.contains("[a中文日志] 续行"));

        let sys = format_logs_for_tab(&store, 4);
        assert!(sys.contains("chinalist"));
    }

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

    #[test]
    fn test_layout_renders_cleanly_at_720x540_and_360x680() {
        use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
        use slint::platform::{Platform, WindowAdapter};
        use slint::{PhysicalSize, Rgb8Pixel};

        struct TestPlatform {
            window: Rc<MinimalSoftwareWindow>,
        }
        impl Platform for TestPlatform {
            fn create_window_adapter(
                &self,
            ) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(self.window.clone())
            }
        }

        let sw_window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        let _ = slint::platform::set_platform(Box::new(TestPlatform {
            window: sw_window.clone(),
        }));

        let win = MainWindow::new().expect("create MainWindow on software renderer");

        // Verify deterministic ComboBox index sync on programmatic updates
        win.set_routing_mode("global".into());
        slint::platform::update_timers_and_animations();
        assert_eq!(win.get_routing_mode_idx(), 1);
        win.set_routing_mode("direct".into());
        slint::platform::update_timers_and_animations();
        assert_eq!(win.get_routing_mode_idx(), 5);
        win.set_routing_mode("bypass-cn".into());
        slint::platform::update_timers_and_animations();
        assert_eq!(win.get_routing_mode_idx(), 0);

        win.set_opt_tun_mode(true);
        win.set_opt_fakeip(true);
        win.set_opt_per_app_mode("bypass-selected".into());
        win.set_form_protocol("quic".into());
        win.set_form_uot("0".into());
        slint::platform::update_timers_and_animations();
        assert_eq!(win.get_opt_tun_mode_idx(), 1);
        assert_eq!(win.get_opt_fakeip_idx(), 1);
        assert_eq!(win.get_opt_per_app_mode_idx(), 1);
        assert_eq!(win.get_form_protocol_idx(), 1);
        assert_eq!(win.get_form_uot_idx(), 2);

        // Reset to typical defaults for screenshot audit
        win.set_opt_tun_mode(false);
        win.set_opt_fakeip(false);
        win.set_opt_per_app_mode("all-apps".into());
        win.set_form_protocol("https".into());
        win.set_form_uot("2".into());
        slint::platform::update_timers_and_animations();
        assert_eq!(win.get_opt_tun_mode_idx(), 0);
        assert_eq!(win.get_opt_fakeip_idx(), 0);
        assert_eq!(win.get_opt_per_app_mode_idx(), 0);
        assert_eq!(win.get_form_protocol_idx(), 0);
        assert_eq!(win.get_form_uot_idx(), 0);

        win.set_proxy_running(true);
        win.set_naive_running(true);
        win.set_active_node_label("HK-Premium-UoT".into());
        win.set_traffic_summary("↑ 12.40 MiB   ↓ 184.62 MiB".into());
        win.set_stat_upload("12.40 MiB".into());
        win.set_stat_download("184.62 MiB".into());
        win.set_stat_conns("TCP 14 · UDP 3".into());
        win.set_stat_uptime("1h 24m".into());
        win.set_naive_version("v134.0.6998.35".into());
        win.set_rule_summary(
            "大陆域名: 64210 | 大陆IP: 4218/1120 | GFWList: 5842 | 广告: 12840".into(),
        );
        win.set_probe_cn("正常 18 ms".into());
        win.set_probe_cn_level(2);
        win.set_probe_tcp("正常 168 ms".into());
        win.set_probe_tcp_level(3);
        win.set_probe_uot("正常 142 ms".into());
        win.set_probe_uot_level(2);
        win.set_batch_test_status("4/5 可用".into());
        win.set_log_text(
            "[12:01:02] [路由] 分流模式已热切换为: bypass-cn\n[12:01:04] [Naive] Listening on socks://127.0.0.1:10808\n[12:01:09] [系统] 更新成功 [chinalist]：64210 条有效规则".into(),
        );
        win.set_nodes(ModelRc::from(Rc::new(VecModel::from(vec![
            NodeRow {
                id: "n1".into(),
                remark: "HK-Premium-UoT".into(),
                endpoint: "hk01.example.com:443".into(),
                protocol: "HTTPS".into(),
                uot: "UoT v2".into(),
                concurrency_badge: "×2".into(),
                is_active: true,
                is_backup: false,
                latency: "42 ms".into(),
                latency_level: 2,
            },
            NodeRow {
                id: "n2".into(),
                remark: "JP-Tokyo-QUIC".into(),
                endpoint: "jp02.example.com:8443".into(),
                protocol: "QUIC".into(),
                uot: "UoT v2".into(),
                concurrency_badge: "".into(),
                is_active: false,
                is_backup: true,
                latency: "88 ms".into(),
                latency_level: 2,
            },
            NodeRow {
                id: "n3".into(),
                remark: "SG-Singapore-Direct".into(),
                endpoint: "sg03.example.com:443".into(),
                protocol: "HTTPS".into(),
                uot: "UoT v2".into(),
                concurrency_badge: "×4".into(),
                is_active: false,
                is_backup: false,
                latency: "164 ms".into(),
                latency_level: 3,
            },
            NodeRow {
                id: "n4".into(),
                remark: "TW-Taipei-Edge".into(),
                endpoint: "tw04.example.com:443".into(),
                protocol: "HTTPS".into(),
                uot: "UoT v1".into(),
                concurrency_badge: "×2".into(),
                is_active: false,
                is_backup: false,
                latency: "56 ms".into(),
                latency_level: 2,
            },
            NodeRow {
                id: "n5".into(),
                remark: "US-LosAngeles-Node-With-Long-Remark".into(),
                endpoint: "us-west-long-domain.example.com:443".into(),
                protocol: "HTTPS".into(),
                uot: "UDP关".into(),
                concurrency_badge: "".into(),
                is_active: false,
                is_backup: false,
                latency: "超时".into(),
                latency_level: 4,
            },
        ]))));
        win.set_rule_rows(ModelRc::from(Rc::new(VecModel::from(vec![
            RuleRow {
                key: "chinalist".into(),
                label: "大陆域名白名单 (dnsmasq-china-list)".into(),
                entries: "64210".into(),
                updated_at: "12-21 12:00".into(),
                has_backup: true,
            },
            RuleRow {
                key: "gfwlist".into(),
                label: "海外代理名单 (GFWList)".into(),
                entries: "5842".into(),
                updated_at: "12-21 12:00".into(),
                has_backup: false,
            },
            RuleRow {
                key: "chnroute".into(),
                label: "大陆 IPv4 网段 (chnroute)".into(),
                entries: "4218".into(),
                updated_at: "12-21 12:00".into(),
                has_backup: true,
            },
        ]))));
        win.show().expect("show software window");

        let dump_dir = std::env::var("SLINT_DUMP_DIR").ok();
        if let Some(ref dir) = dump_dir {
            let _ = std::fs::create_dir_all(dir);
        }

        let render_shot = |name: &str, w: u32, h: u32, expect_dark: bool| {
            sw_window.set_size(PhysicalSize::new(w, h));
            slint::platform::update_timers_and_animations();
            let mut buf = vec![Rgb8Pixel::new(0, 0, 0); (w * h) as usize];
            sw_window.draw_if_needed(|renderer| {
                renderer.render(&mut buf, w as usize);
            });
            assert!(
                buf.iter().any(|p| p.r > 15 || p.g > 15 || p.b > 15),
                "rendered frame {name} should not be blank"
            );
            if expect_dark {
                assert!(
                    buf.iter()
                        .any(|p| p.r >= 12 && p.r <= 36 && p.g >= 12 && p.g <= 36),
                    "rendered dark frame {name} should use libraries.dev obsidian studio dark palette"
                );
            } else {
                assert!(
                    buf.iter().any(|p| p.r >= 245 && p.g >= 245 && p.b >= 245),
                    "rendered light frame {name} should use libraries.dev paper light palette"
                );
            }
            if let Some(ref dir) = dump_dir {
                let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
                ppm.reserve((w * h * 3) as usize);
                for p in &buf {
                    ppm.push(p.r);
                    ppm.push(p.g);
                    ppm.push(p.b);
                }
                let _ = std::fs::write(format!("{dir}/{name}.ppm"), ppm);
            }
        };

        // Verify default acceleration form values for new HTTPS nodes
        assert_eq!(win.get_form_concurrency_idx(), 1);
        assert!(!win.get_form_no_pq());
        assert_eq!(win.get_form_host_ip().as_str(), "");

        // Verify populate_node_form_for_edit + delete-while-editing cleanup on MainWindow
        let sample_edit_node = NodeConfig {
            id: "n2".to_string(),
            remark: "JP-Tokyo-QUIC".to_string(),
            protocol: "quic".to_string(),
            server: "jp02.example.com".to_string(),
            port: 8443,
            username: "studio-user".to_string(),
            password: "studio-password".to_string(),
            padding: false,
            uot_version: 1,
            insecure_concurrency: 2,
            extra_headers: "X-Test: 1".to_string(),
            host_resolver_ip: "203.0.113.10".to_string(),
            no_post_quantum: true,
        };
        win.set_qr_visible(true);
        win.set_selected_detail_id("n2".into());
        populate_node_form_for_edit(&win, &sample_edit_node);
        assert_eq!(win.get_editing_node_id().as_str(), "n2");
        assert_eq!(win.get_form_remark().as_str(), "JP-Tokyo-QUIC");
        assert_eq!(win.get_form_server().as_str(), "jp02.example.com");
        assert_eq!(win.get_form_port().as_str(), "8443");
        assert_eq!(win.get_form_protocol().as_str(), "quic");
        assert_eq!(win.get_form_protocol_idx(), 1);
        assert_eq!(win.get_form_uot().as_str(), "1");
        assert_eq!(win.get_form_uot_idx(), 1);
        assert!(!win.get_form_padding());
        assert_eq!(win.get_form_concurrency_idx(), 1);
        assert!(win.get_form_no_pq());
        assert_eq!(win.get_form_host_ip().as_str(), "203.0.113.10");
        assert!(win.get_show_add_drawer());
        assert_eq!(win.get_add_drawer_mode(), 1);
        assert!(!win.get_qr_visible());

        // Deleting a DIFFERENT node keeps editing state intact
        cleanup_ui_after_node_delete(&win, "n3");
        assert_eq!(win.get_editing_node_id().as_str(), "n2");
        assert!(win.get_show_add_drawer());

        // Deleting the node currently being edited clears editing_node_id, resets form & closes drawer
        cleanup_ui_after_node_delete(&win, "n2");
        assert_eq!(win.get_editing_node_id().as_str(), "");
        assert_eq!(win.get_selected_detail_id().as_str(), "");
        assert_eq!(win.get_form_server().as_str(), "");
        assert_eq!(win.get_form_port().as_str(), "443");
        assert_eq!(win.get_form_concurrency_idx(), 1);
        assert!(!win.get_form_no_pq());
        assert_eq!(win.get_form_host_ip().as_str(), "");
        assert!(!win.get_show_add_drawer());

        // Desktop 720x540 — libraries.dev Light Studio Mode (Home + Edit Drawer + Config + Data + Settings)
        win.set_is_android(false);
        win.set_opt_show_tray_speed(true);
        win.set_theme_mode(1);
        assert!(!win.get_is_dark());
        win.set_active_tab(0);
        win.set_selected_detail_id("n1".into());
        win.set_show_add_drawer(false);
        render_shot("desktop_light_720_tab0_home", 720, 540, false);

        win.set_selected_detail_id("".into());
        populate_node_form_for_edit(&win, &sample_edit_node);
        render_shot("desktop_light_720_tab0_edit_drawer", 720, 540, false);
        reset_node_form(&win);

        win.set_active_tab(1);
        render_shot("desktop_light_720_tab1_config", 720, 540, false);

        win.set_active_tab(2);
        render_shot("desktop_light_720_tab2_data", 720, 540, false);

        win.set_active_tab(3);
        win.set_update_section_open(false);
        win.set_backup_section_open(false);
        render_shot("desktop_light_720_tab3_settings", 720, 540, false);
        render_shot("desktop_light_720_tab3_settings_full", 720, 1020, false);

        // Desktop 720x540 — libraries.dev Dark Studio Mode (Home + Edit Drawer + Config + Data + Settings)
        win.set_theme_mode(2);
        assert!(win.get_is_dark());
        win.set_active_tab(0);
        win.set_selected_detail_id("n1".into());
        win.set_show_add_drawer(false);
        render_shot("desktop_dark_720_tab0_home", 720, 540, true);

        win.set_selected_detail_id("".into());
        populate_node_form_for_edit(&win, &sample_edit_node);
        render_shot("desktop_dark_720_tab0_edit_drawer", 720, 540, true);
        reset_node_form(&win);

        win.set_active_tab(1);
        render_shot("desktop_dark_720_tab1_config", 720, 540, true);

        win.set_active_tab(2);
        render_shot("desktop_dark_720_tab2_data", 720, 540, true);

        win.set_active_tab(3);
        win.set_update_section_open(false);
        win.set_backup_section_open(false);
        render_shot("desktop_dark_720_tab3_settings", 720, 540, true);
        render_shot("desktop_dark_720_tab3_settings_full", 720, 1020, true);

        // Mobile 360x680 (Android compact mode) — Light & Dark
        win.set_is_android(true);
        win.set_theme_mode(1);
        win.set_active_tab(0);
        win.set_selected_detail_id("n2".into());
        win.set_show_add_drawer(false);
        render_shot("mobile_light_360_tab0_home", 360, 680, false);

        win.set_selected_detail_id("".into());
        populate_node_form_for_edit(&win, &sample_edit_node);
        render_shot("mobile_light_360_tab0_edit_drawer", 360, 680, false);
        reset_node_form(&win);

        win.set_active_tab(1);
        render_shot("mobile_light_360_tab1_config", 360, 680, false);

        win.set_active_tab(2);
        render_shot("mobile_light_360_tab2_data", 360, 680, false);

        win.set_active_tab(3);
        render_shot("mobile_light_360_tab3_settings", 360, 680, false);

        win.set_theme_mode(2);
        win.set_active_tab(0);
        win.set_selected_detail_id("n2".into());
        render_shot("mobile_dark_360_tab0_home", 360, 680, true);

        // Verify immediate persistence of `toggle-close-to-tray` without calling `save-settings`
        let tmp_dir = std::env::temp_dir().join(format!(
            "naive_ui_close_tray_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ctrl = EngineController::new(tmp_dir.clone());
        let rt = Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
        struct DummyBridge;
        impl PlatformBridge for DummyBridge {
            fn is_android(&self) -> bool {
                false
            }
            fn start_proxy(&self, _: Arc<EngineController>) -> Result<(), String> {
                Ok(())
            }
            fn stop_proxy(&self, _: Arc<EngineController>) {}
            fn trigger_app_ota(&self, _: String) -> Result<String, String> {
                Ok(String::new())
            }
        }
        let (wired_win, timer) =
            build_main_window(ctrl.clone(), rt, Arc::new(DummyBridge)).unwrap();
        assert!(ctrl.config().close_to_tray);
        assert!(wired_win.get_opt_close_to_tray());

        wired_win.invoke_toggle_close_to_tray(false);
        assert!(!ctrl.config().close_to_tray);
        assert!(!wired_win.get_opt_close_to_tray());
        assert!(!naive_core::config::AppConfig::load_or_default(&tmp_dir).close_to_tray);

        wired_win.invoke_toggle_close_to_tray(true);
        assert!(ctrl.config().close_to_tray);
        assert!(wired_win.get_opt_close_to_tray());
        assert!(naive_core::config::AppConfig::load_or_default(&tmp_dir).close_to_tray);

        timer.stop();
        drop(wired_win);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
