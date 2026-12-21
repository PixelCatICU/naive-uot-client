#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod sysproxy;
mod tray;
mod tun_desktop;

use naive_core::config::{default_data_dir, ProxyMode, RoutingMode};
use naive_core::controller::EngineController;
use naive_ui::{build_main_window, sync_live_ui, PlatformBridge};
use slint::{CloseRequestResponse, ComponentHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tun_desktop::open_desktop_tun;

struct DesktopBridge {
    rt: Arc<tokio::runtime::Runtime>,
    tun_stop: Mutex<Option<Arc<AtomicBool>>>,
}

impl PlatformBridge for DesktopBridge {
    fn is_android(&self) -> bool {
        false
    }

    fn start_proxy(&self, ctrl: Arc<EngineController>) -> Result<(), String> {
        let cfg = ctrl.config();
        let mut tun_channels = None;
        if cfg.proxy_mode == ProxyMode::Tun {
            let (rx, tx, stop) = open_desktop_tun(cfg.tun_mtu)?.split();
            tun_channels = Some((rx, tx));
            *self.tun_stop.lock().unwrap() = Some(stop);
        }

        let res = self.rt.block_on(ctrl.start_with_tun(tun_channels));
        if res.is_ok() && cfg.proxy_mode == ProxyMode::SystemProxy {
            let _ = sysproxy::enable_system_proxy(cfg.mixed_port);
        }
        res
    }

    fn stop_proxy(&self, ctrl: Arc<EngineController>) {
        sysproxy::disable_system_proxy();
        if let Some(flag) = self.tun_stop.lock().unwrap().take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.rt.block_on(ctrl.stop());
    }

    fn trigger_app_ota(&self, download_url: String) -> Result<String, String> {
        sysproxy::open_browser_url(&download_url)?;
        Ok(format!("已在浏览器打开下载页：{download_url}"))
    }
}

fn main() {
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build Tokio runtime"),
    );

    let data_dir = default_data_dir();
    let ctrl = EngineController::new(data_dir);
    let bridge = Arc::new(DesktopBridge {
        rt: rt.clone(),
        tun_stop: Mutex::new(None),
    });

    let (win, _live_timer) =
        build_main_window(ctrl.clone(), rt.clone(), bridge.clone()).expect("build Slint MainWindow");

    // Close-to-tray behavior: hides GUI window while keeping proxy + tray running (~8-15MB RAM)
    {
        let c = ctrl.clone();
        let b = bridge.clone();
        win.window().on_close_requested(move || {
            if c.config().close_to_tray {
                CloseRequestResponse::HideWindow
            } else {
                b.stop_proxy(c.clone());
                CloseRequestResponse::HideWindow
            }
        });
    }

    // Native System Tray & menu event polling
    let tray_opt = tray::create_system_tray().ok();
    let tray_timer = slint::Timer::default();
    if let Some(t) = tray_opt {
        let w = win.as_weak();
        let c = ctrl.clone();
        let b = bridge.clone();
        let r = rt.clone();
        tray_timer.start(slint::TimerMode::Repeated, Duration::from_millis(120), move || {
            while let Some(ev) = tray::try_recv_menu_event() {
                if ev.id == t.id_show {
                    if let Some(win) = w.upgrade() {
                        let _ = win.show();
                    }
                } else if ev.id == t.id_toggle {
                    let c2 = c.clone();
                    let b2 = b.clone();
                    let w2 = w.clone();
                    r.spawn(async move {
                        if c2.is_running_sync() {
                            b2.stop_proxy(c2.clone());
                        } else {
                            let _ = b2.start_proxy(c2.clone());
                        }
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(win) = w2.upgrade() {
                                sync_live_ui(&win, &c2);
                            }
                        });
                    });
                } else if ev.id == t.id_bypass_cn {
                    let _ = c.set_routing_mode_live(RoutingMode::BypassCn);
                } else if ev.id == t.id_global {
                    let _ = c.set_routing_mode_live(RoutingMode::Global);
                } else if ev.id == t.id_proxy_foreign {
                    let _ = c.set_routing_mode_live(RoutingMode::ProxyForeign);
                } else if ev.id == t.id_quit {
                    b.stop_proxy(c.clone());
                    let _ = slint::quit_event_loop();
                }
            }
        });
    }

    let _ = win.show();
    let _ = slint::run_event_loop_until_quit();
    bridge.stop_proxy(ctrl);
}
