slint::include_modules!();

use naive_core::config::{DnsMode, NodeConfig, PerAppMode, ProxyMode, RoutingMode};
use naive_core::controller::EngineController;
use naive_core::log_buf::LogCategory;
use naive_core::updater::{
    check_versions, list_rule_metas, rollback_single_rule, update_all_enabled_rules,
    update_single_rule,
};
use naive_core::uri::{format_naive_uri, generate_node_id, parse_import_text, render_qr_rgba};
use slint::{ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel};
use std::fs;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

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
}

pub fn build_main_window(
    ctrl: Arc<EngineController>,
    rt: Arc<tokio::runtime::Runtime>,
    bridge: Arc<dyn PlatformBridge>,
) -> Result<(MainWindow, slint::Timer), slint::PlatformError> {
    let win = MainWindow::new()?;
    win.set_is_android(bridge.is_android());
    win.set_app_version(SharedString::from(format!("v{}", env!("CARGO_PKG_VERSION"))));

    sync_static_ui(&win, &ctrl);
    sync_live_ui(&win, &ctrl);

    // 1. Master ON/OFF toggle
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let b = bridge.clone();
        let r = rt.clone();
        win.on_toggle_master(move || {
            let running = c.is_running_sync();
            let w2 = w.clone();
            let c2 = c.clone();
            let b2 = b.clone();
            r.spawn(async move {
                let msg = if running {
                    b2.stop_proxy(c2.clone());
                    "总开关已关闭，系统网络已恢复直连。".to_string()
                } else {
                    match b2.start_proxy(c2.clone()) {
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
                        win.set_toast_message(SharedString::from(format!(
                            "已实时切换分流模式：{}",
                            mode.as_str()
                        )));
                    }
                    Err(e) => win.set_toast_message(SharedString::from(format!("切换失败：{e}"))),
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
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let rep = c2.probe_connectivity().await;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        let fmt = |ok: bool, ms: u64, d: String| {
                            if ok {
                                format!("正常 {ms}ms")
                            } else {
                                format!("失败 ({d})")
                            }
                        };
                        win.set_probe_cn(fmt(rep.direct_cn.ok, rep.direct_cn.latency_ms, rep.direct_cn.detail).into());
                        win.set_probe_tcp(fmt(rep.proxy_tcp.ok, rep.proxy_tcp.latency_ms, rep.proxy_tcp.detail).into());
                        win.set_probe_uot(fmt(rep.proxy_uot.ok, rep.proxy_uot.latency_ms, rep.proxy_uot.detail).into());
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

    // 5. Add manual node
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_add_manual_node(move || {
            let Some(win) = w.upgrade() else { return };
            let server = win.get_form_server().trim().to_string();
            if server.is_empty() {
                win.set_toast_message("请填写服务器域名或 IP".into());
                return;
            }
            let port = win.get_form_port().trim().parse::<u16>().unwrap_or(443);
            let proto = {
                let p = win.get_form_protocol().trim().to_ascii_lowercase();
                if p == "quic" { "quic" } else { "https" }.to_string()
            };
            let uot = win.get_form_uot().trim().parse::<u8>().unwrap_or(2).min(2);
            let remark = {
                let r = win.get_form_remark().trim().to_string();
                if r.is_empty() { format!("{server}:{port}") } else { r }
            };
            let node = NodeConfig {
                id: generate_node_id(0),
                remark,
                protocol: proto,
                server,
                port,
                username: win.get_form_username().to_string(),
                password: win.get_form_password().to_string(),
                padding: win.get_form_padding(),
                uot_version: uot,
                insecure_concurrency: 1,
                extra_headers: String::new(),
                host_resolver_ip: String::new(),
                no_post_quantum: false,
            };
            let id = node.id.clone();
            let _ = c.update_config(|cfg| {
                if cfg.active_node_id.is_empty() {
                    cfg.active_node_id = id;
                }
                cfg.nodes.push(node);
            });
            win.set_form_remark("".into());
            win.set_form_server("".into());
            win.set_form_password("".into());
            sync_static_ui(&win, &c);
            win.set_toast_message("节点已保存！".into());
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
            let _ = c.update_config(|cfg| {
                for n in parsed {
                    if cfg.active_node_id.is_empty() {
                        cfg.active_node_id = n.id.clone();
                    }
                    cfg.nodes.push(n);
                }
            });
            win.set_import_text("".into());
            sync_static_ui(&win, &c);
            win.set_toast_message(format!("成功导入 {count} 个节点！").into());
        });
    }

    // 7. Node actions (primary, backup, test, QR, delete)
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_select_primary_node(move |id| {
            let _ = c.update_config(|cfg| cfg.active_node_id = id.to_string());
            if let Some(win) = w.upgrade() {
                sync_static_ui(&win, &c);
                win.set_toast_message("已切换为主节点（重启总开关后生效）。".into());
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_select_backup_node(move |id| {
            let _ = c.update_config(|cfg| {
                cfg.backup_node_id = id.to_string();
                cfg.failover_enabled = true;
            });
            if let Some(win) = w.upgrade() {
                sync_static_ui(&win, &c);
                win.set_toast_message("已设为故障转移备用节点并开启主备切换。".into());
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_test_node(move |id| {
            let w2 = w.clone();
            let c2 = c.clone();
            let id_s = id.to_string();
            r.spawn(async move {
                let res = c2.test_node_latency(&id_s).await;
                let msg = if res.ok {
                    format!("节点测速正常：{} ms", res.latency_ms)
                } else {
                    format!("节点测速失败：{}", res.detail)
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
        win.on_show_node_qr(move |id| {
            let Some(win) = w.upgrade() else { return };
            let cfg = c.config();
            if let Some(node) = cfg.nodes.iter().find(|n| n.id == id.as_str()) {
                let uri = format_naive_uri(node);
                if let Ok((qw, qh, rgba)) = render_qr_rgba(&uri, 5) {
                    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(qw, qh);
                    buf.make_mut_bytes().copy_from_slice(&rgba);
                    win.set_qr_image(Image::from_rgba8(buf));
                    win.set_qr_title(node.display_label().into());
                    win.set_qr_uri(uri.into());
                    win.set_qr_visible(true);
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_delete_node(move |id| {
            let _ = c.update_config(|cfg| {
                cfg.nodes.retain(|n| n.id != id.as_str());
                if cfg.active_node_id == id.as_str() {
                    cfg.active_node_id = cfg.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
                }
                if cfg.backup_node_id == id.as_str() {
                    cfg.backup_node_id.clear();
                }
            });
            if let Some(win) = w.upgrade() {
                sync_static_ui(&win, &c);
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
            let _ = c.update_config(|cfg| {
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
                if let Ok(p) = win.get_opt_mixed_port().trim().parse::<u16>() {
                    if p > 0 {
                        cfg.mixed_port = p;
                    }
                }
                cfg.dns.cn_servers = win
                    .get_opt_cn_dns()
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect();
                cfg.dns.remote_servers = win
                    .get_opt_remote_dns()
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect();
                cfg.android_per_app.mode = match win.get_opt_per_app_mode().trim() {
                    "bypass-selected" => PerAppMode::BypassSelected,
                    "proxy-only-selected" => PerAppMode::ProxyOnlySelected,
                    _ => PerAppMode::AllApps,
                };
                cfg.android_per_app.packages = win
                    .get_opt_per_app_packages()
                    .split(|ch| ch == ',' || ch == '\n' || ch == ';')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            });
            c.reload_rules_live();
            win.set_toast_message("设置已保存！若切换了代理/DNS模式请重启总开关生效。".into());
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
                    win.set_toast_message("已导出跨端统一 JSON 备份，可复制到其他设备导入。".into());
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
            match naive_core::config::AppConfig::import_backup_json(&txt, c.data_dir(), c.rules_dir()) {
                Ok(new_cfg) => {
                    let _ = c.update_config(|cfg| *cfg = new_cfg);
                    c.reload_rules_live();
                    sync_static_ui(&win, &c);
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
            let w2 = w.clone();
            let c2 = c.clone();
            let k = key.to_string();
            r.spawn(async move {
                let cfg = c2.config();
                let res = update_single_rule(&k, &cfg, c2.rules_dir(), c2.is_running_sync(), c2.logs()).await;
                c2.reload_rules_live();
                let msg = match res {
                    Ok(n) => format!("规则 [{k}] 更新完成：{n} 条并已热重载"),
                    Err(e) => format!("规则 [{k}] 更新失败：{e}"),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        sync_static_ui(&win, &c2);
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
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let cfg = c2.config();
                let (ok, fail) = update_all_enabled_rules(&cfg, c2.rules_dir(), c2.is_running_sync(), c2.logs()).await;
                c2.reload_rules_live();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        sync_static_ui(&win, &c2);
                        win.set_toast_message(format!("黑白名单更新完成：成功 {ok}，失败 {fail}").into());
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
            let _ = fs::create_dir_all(rdir);
            let _ = fs::write(rdir.join("custom_direct.txt"), win.get_custom_direct().as_str());
            let _ = fs::write(rdir.join("custom_proxy.txt"), win.get_custom_proxy().as_str());
            let _ = fs::write(rdir.join("custom_block.txt"), win.get_custom_block().as_str());
            let rw = win.get_remote_whitelist_url().trim().to_string();
            let rb = win.get_remote_blacklist_url().trim().to_string();
            let rk = win.get_remote_blocklist_url().trim().to_string();
            let _ = c.update_config(|cfg| {
                cfg.rules.enable_remote_whitelist = !rw.is_empty();
                cfg.rules.url_remote_whitelist = rw;
                cfg.rules.enable_remote_blacklist = !rb.is_empty();
                cfg.rules.url_remote_blacklist = rb;
                cfg.rules.enable_remote_blocklist = !rk.is_empty();
                cfg.rules.url_remote_blocklist = rk;
            });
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
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let cfg = c2.config();
                let res = check_versions(&cfg, c2.naive_version(), c2.is_running_sync()).await;
                let info = format!(
                    "平台: {} | 客户端: {} → 最新 {} | Naive 内核: {} → 最新 {}",
                    res.platform_tag, res.app_local, res.app_latest, res.naive_local, res.naive_latest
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
        win.on_update_naive_core(move || {
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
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
                            let _ = c2.update_config(|cc| cc.naive_bin_path = p.to_string_lossy().into_owned());
                            "naive 内核已更新并校验通过！".to_string()
                        }
                        Err(e) => format!("naive 内核更新失败：{e}"),
                    }
                };
                #[cfg(target_os = "android")]
                let msg = "Android 遵循 W^X 安全规范，请点击「下载并安装新版 APK」同步最新 naive 内核。".to_string();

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
        win.on_update_app_ota(move || {
            let w2 = w.clone();
            let c2 = c.clone();
            let b2 = b.clone();
            r.spawn(async move {
                let cfg = c2.config();
                let res = check_versions(&cfg, c2.naive_version(), c2.is_running_sync()).await;
                let url = if res.app_download_url.is_empty() {
                    format!("https://github.com/{}/releases/latest", cfg.update.github_repo)
                } else {
                    res.app_download_url
                };
                let msg = match b2.trigger_app_ota(url) {
                    Ok(m) => m,
                    Err(e) => format!("更新触发失败：{e}"),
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
            let _ = c.update_config(|cfg| {
                cfg.update.github_repo = win.get_upd_github_repo().trim().to_string();
                cfg.update.github_proxy = win.get_upd_github_proxy().trim().to_string();
                cfg.update.use_local_proxy = win.get_upd_use_local_proxy();
            });
            win.set_toast_message("更新源设置已保存！".into());
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_switch_log_tab(move |tab| {
            if let Some(win) = w.upgrade() {
                let cat = tab_to_log_cat(tab);
                win.set_log_text(c.logs().get_text(cat).into());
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
        timer.start(slint::TimerMode::Repeated, Duration::from_millis(1500), move || {
            if let Some(win) = w.upgrade() {
                sync_live_ui(&win, &c);
            }
        });
    }

    Ok((win, timer))
}

fn tab_to_log_cat(tab: i32) -> LogCategory {
    match tab {
        1 => LogCategory::Naive,
        2 => LogCategory::Updater,
        _ => LogCategory::Router,
    }
}

pub fn sync_static_ui(win: &MainWindow, ctrl: &EngineController) {
    let cfg = ctrl.config();
    win.set_routing_mode(cfg.routing_mode.as_str().into());
    win.set_proxy_mode(
        match cfg.proxy_mode {
            ProxyMode::SystemProxy => "系统代理 (免提权)",
            ProxyMode::Tun => "TUN 虚拟网卡",
        }
        .into(),
    );

    let rows: Vec<NodeRow> = cfg
        .nodes
        .iter()
        .map(|n| NodeRow {
            id: n.id.clone().into(),
            remark: n.display_label().into(),
            endpoint: format!("{}:{}", n.server, n.port).into(),
            protocol: n.protocol.to_ascii_uppercase().into(),
            uot: if n.uot_version == 0 {
                "UDP关闭".into()
            } else {
                format!("UoT v{}", n.uot_version).into()
            },
            is_active: n.id == cfg.active_node_id,
            is_backup: cfg.failover_enabled && n.id == cfg.backup_node_id,
            latency: "".into(),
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

    win.set_opt_tun_mode(cfg.proxy_mode == ProxyMode::Tun);
    win.set_opt_ipv6(cfg.ipv6);
    win.set_opt_udp(cfg.udp_enabled);
    win.set_opt_block_quic(cfg.block_quic_udp443);
    win.set_opt_failover(cfg.failover_enabled);
    win.set_opt_fakeip(cfg.dns.mode == DnsMode::Fakeip);
    win.set_opt_filter_aaaa(cfg.dns.filter_proxy_aaaa);
    win.set_opt_adblock_dns(cfg.dns.adblock_enabled);
    win.set_opt_allow_lan(cfg.allow_lan);
    win.set_opt_close_to_tray(cfg.close_to_tray);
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
    win.set_opt_per_app_packages(cfg.android_per_app.packages.join(",").into());

    let rdir = ctrl.rules_dir();
    win.set_custom_direct(fs::read_to_string(rdir.join("custom_direct.txt")).unwrap_or_default().into());
    win.set_custom_proxy(fs::read_to_string(rdir.join("custom_proxy.txt")).unwrap_or_default().into());
    win.set_custom_block(fs::read_to_string(rdir.join("custom_block.txt")).unwrap_or_default().into());
    win.set_remote_whitelist_url(cfg.rules.url_remote_whitelist.into());
    win.set_remote_blacklist_url(cfg.rules.url_remote_blacklist.into());
    win.set_remote_blocklist_url(cfg.rules.url_remote_blocklist.into());

    win.set_upd_github_repo(cfg.update.github_repo.into());
    win.set_upd_github_proxy(cfg.update.github_proxy.into());
    win.set_upd_use_local_proxy(cfg.update.use_local_proxy);
}

pub fn sync_live_ui(win: &MainWindow, ctrl: &EngineController) {
    let snap = ctrl.snapshot();
    win.set_proxy_running(snap.running);
    win.set_naive_running(snap.naive_running);
    win.set_active_node_label(snap.active_node_label.into());
    win.set_failover_label(if snap.using_backup { "备用节点接管" } else { "主节点在线" }.into());
    win.set_naive_version(snap.naive_version.into());
    win.set_traffic_summary(
        format!("↑ {}   ↓ {}", fmt_bytes(snap.tx_bytes), fmt_bytes(snap.rx_bytes)).into(),
    );
    win.set_conn_summary(
        format!(
            "TCP: {}  |  UDP: {}  |  运行时长: {}s",
            snap.active_tcp, snap.active_udp, snap.uptime_secs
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
    if win.get_active_tab() == 5 {
        let cat = tab_to_log_cat(win.get_log_tab());
        win.set_log_text(ctrl.logs().get_text(cat).into());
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
