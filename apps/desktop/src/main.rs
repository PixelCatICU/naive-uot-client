#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod sysproxy;
mod tray;
mod tun_desktop;

use naive_core::config::{default_data_dir, ProxyMode, RoutingMode};
use naive_core::controller::EngineController;
use naive_core::log_buf::LogCategory;
use naive_ui::{build_main_window, sync_live_ui, sync_static_ui, MainWindow, PlatformBridge};
use slint::{CloseRequestResponse, ComponentHandle};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tun_desktop::{open_desktop_tun, DesktopTunGuard};

type GuiSlot = Rc<RefCell<Option<(MainWindow, slint::Timer)>>>;

thread_local! {
    /// Main-thread handle to the active GUI window & live refresh timer, enabling
    /// `slint::invoke_from_event_loop` callbacks to safely drop or update the window
    /// without requiring `MainWindow` to be `Send`.
    static MAIN_GUI_SLOT: RefCell<Option<GuiSlot>> = const { RefCell::new(None) };
}

static GUI_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Show existing GUI window or lazily recreate `(MainWindow, slint::Timer)` after close-to-tray destruction.
fn open_or_show_main_window(
    gui_slot: &GuiSlot,
    ctrl: &Arc<EngineController>,
    rt: &Arc<tokio::runtime::Runtime>,
    bridge: &Arc<DesktopBridge>,
    has_tray: &Rc<Cell<bool>>,
) -> Result<(), slint::PlatformError> {
    if let Some((ref win, _)) = *gui_slot.borrow() {
        sync_live_ui(win, ctrl);
        let _ = win.show();
        return Ok(());
    }

    let (win, live_timer) = build_main_window(ctrl.clone(), rt.clone(), bridge.clone())?;
    let my_gen = GUI_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;

    // Close-to-tray behavior: when close_to_tray is enabled AND tray exists, hide the window
    // and destroy `(MainWindow, live_timer)` on the next event-loop tick to free Slint's widget
    // tree, software framebuffer, and UI timer while keeping the proxy & tray running cleanly.
    {
        let c = ctrl.clone();
        let b = bridge.clone();
        let ht = has_tray.clone();
        win.window().on_close_requested(move || {
            if c.config().close_to_tray && ht.get() {
                let _ = slint::invoke_from_event_loop(move || {
                    if GUI_GENERATION.load(Ordering::Acquire) != my_gen {
                        return;
                    }
                    MAIN_GUI_SLOT.with(|cell| {
                        if let Some(slot) = cell.borrow().as_ref() {
                            if let Some((w, timer)) = slot.borrow_mut().take() {
                                timer.stop();
                                let _ = w.hide();
                                drop(timer);
                                drop(w);
                            }
                        }
                    });
                });
                CloseRequestResponse::HideWindow
            } else {
                b.stop_proxy(c.clone());
                let _ = slint::quit_event_loop();
                CloseRequestResponse::HideWindow
            }
        });
    }

    let _ = win.show();
    *gui_slot.borrow_mut() = Some((win, live_timer));
    Ok(())
}

struct DesktopBridge {
    rt: Arc<tokio::runtime::Runtime>,
    tun_guard: Mutex<Option<DesktopTunGuard>>,
    sysproxy_active: AtomicBool,
}

impl DesktopBridge {
    /// Safely bridge async work from ANY thread (Slint UI thread, std::thread, or Tokio worker).
    fn run_blocking<F: Future>(&self, fut: F) -> F::Output {
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| h.block_on(fut))
        } else {
            self.rt.block_on(fut)
        }
    }
}

impl PlatformBridge for DesktopBridge {
    fn is_android(&self) -> bool {
        false
    }

    fn start_proxy(&self, ctrl: Arc<EngineController>) -> Result<(), String> {
        // Ensure any previous TUN or system proxy state is cleaned up before starting
        self.stop_proxy(ctrl.clone());

        let cfg = ctrl.config();
        let mut tun_channels = None;
        if cfg.proxy_mode == ProxyMode::Tun {
            let (rx, tx, guard) = open_desktop_tun(cfg.tun_mtu)?.split();
            tun_channels = Some((rx, tx));
            *self.tun_guard.lock().unwrap() = Some(guard);
        }

        let res = self.run_blocking(ctrl.start_with_tun(tun_channels));
        if res.is_err() {
            // Roll back TUN interface/threads if engine failed to start
            if let Some(guard) = self.tun_guard.lock().unwrap().take() {
                guard.stop_and_join();
            }
            return res;
        }

        if cfg.proxy_mode == ProxyMode::SystemProxy {
            match sysproxy::enable_system_proxy(cfg.mixed_port) {
                Ok(()) => {
                    self.sysproxy_active.store(true, Ordering::Release);
                }
                Err(e) => {
                    ctrl.logs().push(
                        LogCategory::Router,
                        format!("系统代理自动配置失败（可手动配置 127.0.0.1:{}）：{e}", cfg.mixed_port),
                    );
                }
            }
        }
        Ok(())
    }

    fn stop_proxy(&self, ctrl: Arc<EngineController>) {
        if self.sysproxy_active.swap(false, Ordering::AcqRel)
            || ctrl.config().proxy_mode == ProxyMode::SystemProxy
        {
            sysproxy::disable_system_proxy();
        }
        let guard = self.tun_guard.lock().unwrap().take();
        if let Some(ref g) = guard {
            g.signal_stop();
        }
        self.run_blocking(ctrl.stop());
        if let Some(g) = guard {
            g.stop_and_join();
        }
    }

    fn trigger_app_ota(&self, download_url: String) -> Result<String, String> {
        sysproxy::open_browser_url(&download_url)?;
        Ok(format!("已在浏览器打开下载页：{download_url}"))
    }
}

fn spawn_signal_cleanup(
    rt: &tokio::runtime::Runtime,
    ctrl: Arc<EngineController>,
    bridge: Arc<DesktopBridge>,
) {
    rt.spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sigint = signal(SignalKind::interrupt()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                _ = async {
                    if let Some(ref mut s) = sigint {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        bridge.stop_proxy(ctrl);
        let _ = slint::invoke_from_event_loop(|| {
            let _ = slint::quit_event_loop();
        });
    });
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
        tun_guard: Mutex::new(None),
        sysproxy_active: AtomicBool::new(false),
    });

    spawn_signal_cleanup(&rt, ctrl.clone(), bridge.clone());

    let gui_slot: GuiSlot = Rc::new(RefCell::new(None));
    MAIN_GUI_SLOT.with(|cell| {
        *cell.borrow_mut() = Some(gui_slot.clone());
    });
    let has_tray = Rc::new(Cell::new(false));

    // Build MainWindow first so Slint/winit initializes AppKit/Win32/GTK before creating the OS tray.
    open_or_show_main_window(&gui_slot, &ctrl, &rt, &bridge, &has_tray)
        .expect("build Slint MainWindow");

    // Native System Tray & menu event polling
    let init_cfg = ctrl.config();
    let tray_opt = tray::create_system_tray(init_cfg.routing_mode, init_cfg.show_tray_speed).ok();
    has_tray.set(tray_opt.is_some());

    let tray_timer = slint::Timer::default();
    if let Some(t) = tray_opt {
        let gui = gui_slot.clone();
        let ht = has_tray.clone();
        let c = ctrl.clone();
        let b = bridge.clone();
        let r = rt.clone();
        tray_timer.start(slint::TimerMode::Repeated, Duration::from_millis(120), move || {
            let (running, bytes_up, bytes_down) = c.traffic_counters_sync();
            let cfg_now = c.config();
            t.sync_state(
                running,
                cfg_now.routing_mode,
                cfg_now.show_tray_speed,
                bytes_up,
                bytes_down,
            );
            while let Some(ev) = tray::try_recv_menu_event() {
                if ev.id == t.id_show {
                    let _ = open_or_show_main_window(&gui, &c, &r, &b, &ht);
                } else if ev.id == t.id_toggle {
                    let c2 = c.clone();
                    let b2 = b.clone();
                    r.spawn_blocking(move || {
                        let msg = if c2.is_running_sync() {
                            b2.stop_proxy(c2.clone());
                            "总开关已关闭，系统网络已恢复直连。".to_string()
                        } else {
                            match b2.start_proxy(c2.clone()) {
                                Ok(()) => "代理服务已启动！".to_string(),
                                Err(e) => format!("启动失败：{e}"),
                            }
                        };
                        let _ = slint::invoke_from_event_loop(move || {
                            MAIN_GUI_SLOT.with(|cell| {
                                if let Some(slot) = cell.borrow().as_ref() {
                                    if let Some((ref win, _)) = *slot.borrow() {
                                        win.set_toast_message(msg.into());
                                        sync_live_ui(win, &c2);
                                    }
                                }
                            });
                        });
                    });
                } else if ev.id == t.id_toggle_speed {
                    let next_show = !c.config().show_tray_speed;
                    match c.update_config(|cfg| cfg.show_tray_speed = next_show) {
                        Ok(updated) => {
                            let (running, bytes_up, bytes_down) = c.traffic_counters_sync();
                            t.sync_state(
                                running,
                                updated.routing_mode,
                                updated.show_tray_speed,
                                bytes_up,
                                bytes_down,
                            );
                            if let Some((ref win, _)) = *gui.borrow() {
                                sync_static_ui(win, &c);
                                win.set_toast_message(
                                    if updated.show_tray_speed {
                                        "已开启状态栏实时网速显示"
                                    } else {
                                        "已关闭状态栏实时网速显示"
                                    }
                                    .into(),
                                );
                            }
                        }
                        Err(e) => {
                            t.sync_speed_checkbox(c.config().show_tray_speed);
                            if let Some((ref win, _)) = *gui.borrow() {
                                win.set_toast_message(format!("保存状态栏网速设置失败：{e}").into());
                            }
                        }
                    }
                } else if ev.id == t.id_bypass_cn
                    || ev.id == t.id_global
                    || ev.id == t.id_proxy_foreign
                {
                    let mode = if ev.id == t.id_global {
                        RoutingMode::Global
                    } else if ev.id == t.id_proxy_foreign {
                        RoutingMode::ProxyForeign
                    } else {
                        RoutingMode::BypassCn
                    };
                    if c.set_routing_mode_live(mode).is_ok() {
                        let (running, bytes_up, bytes_down) = c.traffic_counters_sync();
                        let show_speed = c.config().show_tray_speed;
                        t.sync_state(running, mode, show_speed, bytes_up, bytes_down);
                        if let Some((ref win, _)) = *gui.borrow() {
                            win.set_routing_mode(mode.as_str().into());
                            win.set_toast_message(
                                format!("已通过托盘切换分流模式：{}", mode.as_str()).into(),
                            );
                        }
                    }
                } else if ev.id == t.id_quit {
                    b.stop_proxy(c.clone());
                    let _ = slint::quit_event_loop();
                }
            }
        });
    }

    let _ = slint::run_event_loop_until_quit();
    tray_timer.stop();
    if let Some((w, timer)) = gui_slot.borrow_mut().take() {
        timer.stop();
        let _ = w.hide();
    }
    MAIN_GUI_SLOT.with(|cell| {
        *cell.borrow_mut() = None;
    });
    bridge.stop_proxy(ctrl);
}
