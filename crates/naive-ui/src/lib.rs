slint::include_modules!();

mod format;
mod node_actions;
mod node_form;
mod rule_actions;
mod state_sync;
mod update_actions;

pub use state_sync::{sync_live_ui, sync_static_ui};

use format::{
    format_logs_for_tab, load_theme_mode, routing_mode_to_index, routing_mode_zh, save_theme_mode,
};
use naive_core::config::RoutingMode;
use naive_core::controller::EngineController;
use slint::{ComponentHandle, SharedString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct AtomicResetGuard(pub(crate) Arc<AtomicBool>);

impl Drop for AtomicResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Platform-specific hooks implemented separately by Desktop (macOS/Win/Linux) and Android.
pub trait PlatformBridge: Send + Sync + 'static {
    fn is_android(&self) -> bool;
    /// Called when user clicks the master ON switch.
    fn start_proxy(&self, ctrl: Arc<EngineController>) -> Result<(), String>;
    /// Called when user clicks the master OFF switch.
    fn stop_proxy(&self, ctrl: Arc<EngineController>);
    /// Hot-swap upstream node without tearing down TUN/VPN interface or re-prompting elevation.
    fn hot_swap_node(&self, ctrl: Arc<EngineController>) -> Result<(), String> {
        self.stop_proxy(ctrl.clone());
        self.start_proxy(ctrl)
    }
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

    // Persist user theme mode preference (0=auto, 1=light, 2=dark)
    {
        let c = ctrl.clone();
        win.on_theme_mode_changed(move |mode| {
            save_theme_mode(c.data_dir(), mode);
        });
    }

    let toggling = Arc::new(AtomicBool::new(false));

    // Master ON/OFF toggle (run on dedicated OS thread so PlatformBridge::block_on never panics inside Tokio)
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

    // Quick routing mode switch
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

    // Delegate domain callbacks to focused submodules
    node_actions::wire_node_callbacks(&win, &ctrl, &rt, &bridge, &toggling);
    rule_actions::wire_rule_callbacks(&win, &ctrl, &rt);
    update_actions::wire_update_and_settings_callbacks(&win, &ctrl, &rt, &bridge);

    // Log viewer controls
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

    // Periodic 2s live status & log refresh timer (diff-only; zero repaints when unchanged)
    let timer = slint::Timer::default();
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(2000),
            move || {
                if let Some(win) = w.upgrade() {
                    sync_live_ui(&win, &c);
                }
            },
        );
    }

    Ok((win, timer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_form::{
        cleanup_ui_after_node_delete, populate_node_form_for_edit, reset_node_form,
    };
    use naive_core::config::NodeConfig;
    use slint::{ModelRc, VecModel};
    use std::rc::Rc;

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
        win.set_live_down_val("83.40".into());
        win.set_live_down_unit("MB/s".into());
        win.set_live_up_val("12.60".into());
        win.set_live_up_unit("MB/s".into());
        let sample_wave: Vec<SpeedSample> = [
            (2, 1),
            (4, 1),
            (3, 1),
            (5, 2),
            (7, 2),
            (6, 1),
            (4, 1),
            (3, 1),
            (5, 2),
            (8, 2),
            (7, 3),
            (5, 2),
            (4, 1),
            (6, 2),
            (5, 1),
            (3, 1),
            (4, 2),
            (6, 2),
            (8, 3),
            (7, 2),
            (5, 2),
            (6, 1),
            (4, 1),
            (7, 2),
        ]
        .into_iter()
        .map(|(down_level, up_level)| SpeedSample {
            down_level,
            up_level,
        })
        .collect();
        win.set_speed_samples(ModelRc::from(Rc::new(VecModel::from(sample_wave))));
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
        let scale: u32 = std::env::var("SLINT_SCALE")
            .ok()
            .and_then(|s| s.parse().ok())
            .map(|v: u32| v.clamp(1, 3))
            .unwrap_or(1);
        sw_window.dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged {
            scale_factor: scale as f32,
        });

        let render_shot = |name: &str, w: u32, h: u32, expect_dark: bool| {
            let pw = w * scale;
            let ph = h * scale;
            sw_window.set_size(PhysicalSize::new(pw, ph));
            slint::platform::update_timers_and_animations();
            let mut buf = vec![Rgb8Pixel::new(0, 0, 0); (pw * ph) as usize];
            sw_window.draw_if_needed(|renderer| {
                renderer.render(&mut buf, pw as usize);
            });
            assert!(
                buf.iter().any(|p| p.r > 15 || p.g > 15 || p.b > 15),
                "rendered frame {name} should not be blank"
            );
            if expect_dark {
                assert!(
                    buf.iter()
                        .any(|p| p.r >= 12 && p.r <= 36 && p.g >= 12 && p.g <= 36),
                    "rendered dark frame {name} should use U60 warm obsidian dark palette"
                );
            } else {
                assert!(
                    buf.iter().any(|p| p.r >= 238 && p.g >= 236 && p.b >= 230),
                    "rendered light frame {name} should use U60 warm matte paper light palette"
                );
            }
            if let Some(ref dir) = dump_dir {
                let mut ppm = format!("P6\n{pw} {ph}\n255\n").into_bytes();
                ppm.reserve((pw * ph * 3) as usize);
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

        // Desktop 720x540 — U60 Light Matte Paper Mode (Home + Edit Drawer + Config + Data + Settings)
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

        // Desktop 720x540 — U60 Dark Obsidian Mode (Home + Edit Drawer + Config + Data + Settings)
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

        win.set_active_tab(1);
        render_shot("mobile_dark_360_tab1_config", 360, 680, true);

        win.set_active_tab(2);
        render_shot("mobile_dark_360_tab2_data", 360, 680, true);

        win.set_active_tab(3);
        render_shot("mobile_dark_360_tab3_settings", 360, 680, true);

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
