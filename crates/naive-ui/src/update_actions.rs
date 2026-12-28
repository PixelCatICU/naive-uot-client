use crate::node_form::reset_node_form;
use crate::state_sync::{clear_cached_latencies, sync_live_ui, sync_static_ui};
use crate::{AtomicResetGuard, MainWindow, PlatformBridge};
use naive_core::config::{DnsMode, PerAppMode, ProxyMode};
use naive_core::controller::EngineController;
use naive_core::updater::check_versions;
use slint::ComponentHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub(crate) fn wire_update_and_settings_callbacks(
    win: &MainWindow,
    ctrl: &Arc<EngineController>,
    rt: &Arc<tokio::runtime::Runtime>,
    bridge: &Arc<dyn PlatformBridge>,
) {
    let updating_core = Arc::new(AtomicBool::new(false));
    let updating_app = Arc::new(AtomicBool::new(false));

    // Android Per-App picker hook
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

    // Save settings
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

    // Instant Dock / taskbar hide-on-close toggle (window close always stays running in status bar)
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

    // Instant status-bar live speed display toggle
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

    // JSON backup export / import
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
                    clear_cached_latencies();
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

    // Version check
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
                let cfg = c2.effective_config();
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

    // Naive core update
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
                    let cfg = c2.effective_config();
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

    // Desktop / Android App OTA update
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
                    let cfg = c2.effective_config();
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
                                    let _ = std::fs::remove_dir_all(&staged_dir);
                                    format!("客户端更新失败：{e}")
                                }
                            }
                        }
                        Err(e) => format!("客户端更新失败：{e}"),
                    }
                };
                #[cfg(target_os = "android")]
                let msg = {
                    let cfg = c2.effective_config();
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

    // Save update source settings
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
}
