#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod single_instance;
mod sysproxy;
mod tray;
mod tun;

use naive_core::config::{default_data_dir, ProxyMode, RoutingMode};
use naive_core::controller::EngineController;
use naive_core::log_buf::LogCategory;
use naive_ui::{build_main_window, sync_live_ui, sync_static_ui, MainWindow, PlatformBridge};
use slint::{CloseRequestResponse, ComponentHandle};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tray::TrayHandles;
use tray_icon::menu::MenuEvent;
use tun::{open_desktop_tun, DesktopTunGuard, DesktopTunOpen};

type GuiSlot = Rc<RefCell<Option<(MainWindow, slint::Timer)>>>;

struct TrayActionCtx {
    tray: Rc<TrayHandles>,
    gui: GuiSlot,
    has_tray: Rc<Cell<bool>>,
    ctrl: Arc<EngineController>,
    bridge: Arc<DesktopBridge>,
    rt: Arc<tokio::runtime::Runtime>,
    proxy_busy: Arc<AtomicBool>,
}

struct AtomicResetGuard(Arc<AtomicBool>);

impl Drop for AtomicResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

thread_local! {
    /// Main-thread handle to the active GUI window & live refresh timer, enabling
    /// `slint::invoke_from_event_loop` callbacks to safely drop or update the window
    /// without requiring `MainWindow` to be `Send`.
    static MAIN_GUI_SLOT: RefCell<Option<GuiSlot>> = const { RefCell::new(None) };

    /// Main-thread handle to the active tray & controller context for event-driven menu callbacks.
    static MAIN_TRAY_CTX: RefCell<Option<TrayActionCtx>> = const { RefCell::new(None) };

    /// Main-thread handle to the Windows single-instance mutex so UAC elevated relaunch can
    /// release ownership cleanly right before quitting the outgoing process.
    static SINGLE_INSTANCE_GUARD: RefCell<Option<single_instance::SingleInstanceGuard>> =
        const { RefCell::new(None) };
}

static GUI_GENERATION: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "macos")]
mod macos_dock {
    use std::ffi::{c_char, c_void};

    /// `NSApplicationActivationPolicyRegular` (0): normal Dock icon + menu bar.
    const NS_APPLICATION_ACTIVATION_POLICY_REGULAR: isize = 0;
    /// `NSApplicationActivationPolicyAccessory` (1): hidden from Dock while top status bar stays active.
    const NS_APPLICATION_ACTIVATION_POLICY_ACCESSORY: isize = 1;

    #[link(name = "AppKit", kind = "framework")]
    #[link(name = "objc", kind = "dylib")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }

    unsafe fn shared_ns_application() -> *mut c_void {
        let cls = objc_getClass(c"NSApplication".as_ptr());
        if cls.is_null() {
            return std::ptr::null_mut();
        }
        let sel_shared = sel_registerName(c"sharedApplication".as_ptr());
        let msg_shared: extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const ());
        msg_shared(cls, sel_shared)
    }

    /// Bring the macOS application to the foreground (safe on AppKit main thread).
    pub fn activate_app_foreground() {
        unsafe {
            let app = shared_ns_application();
            if app.is_null() {
                return;
            }
            let sel_activate = sel_registerName(c"activateIgnoringOtherApps:".as_ptr());
            let msg_activate: extern "C" fn(*mut c_void, *mut c_void, i8) =
                std::mem::transmute(objc_msgSend as *const ());
            msg_activate(app, sel_activate, 1);
        }
    }

    /// Switch macOS Dock (`任务栏`) visibility between `Regular` (`0`, Dock + foreground)
    /// and `Accessory` (`1`, hidden from Dock while `NSStatusItem` menu bar stays active).
    ///
    /// Must be called on the macOS AppKit main thread.
    pub fn set_macos_dock_visible(visible: bool) {
        unsafe {
            let app = shared_ns_application();
            if app.is_null() {
                return;
            }
            let policy = if visible {
                NS_APPLICATION_ACTIVATION_POLICY_REGULAR
            } else {
                NS_APPLICATION_ACTIVATION_POLICY_ACCESSORY
            };
            let sel_set_policy = sel_registerName(c"setActivationPolicy:".as_ptr());
            let msg_set_policy: extern "C" fn(*mut c_void, *mut c_void, isize) -> i8 =
                std::mem::transmute(objc_msgSend as *const ());
            let _ = msg_set_policy(app, sel_set_policy, policy);
            if visible {
                activate_app_foreground();
            }
        }
    }
}

/// Show existing GUI window or lazily recreate `(MainWindow, slint::Timer)` after closing to background.
fn open_or_show_main_window(
    gui_slot: &GuiSlot,
    ctrl: &Arc<EngineController>,
    rt: &Arc<tokio::runtime::Runtime>,
    bridge: &Arc<DesktopBridge>,
    has_tray: &Rc<Cell<bool>>,
) -> Result<(), slint::PlatformError> {
    #[cfg(target_os = "macos")]
    macos_dock::set_macos_dock_visible(true);

    if let Some((ref win, _)) = *gui_slot.borrow() {
        sync_live_ui(win, ctrl);
        let _ = win.show();
        #[cfg(target_os = "macos")]
        macos_dock::activate_app_foreground();
        return Ok(());
    }

    let (win, live_timer) = build_main_window(ctrl.clone(), rt.clone(), bridge.clone())?;
    let my_gen = GUI_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;

    // Closing the main window (`×` / `Cmd+W`) NEVER quits the app or stops the proxy when the
    // system tray exists: it always hides & destroys `(MainWindow, live_timer)` to free GUI
    // memory while keeping the proxy engine & status bar running in the background. Only the
    // tray "退出并还原系统代理" action (or OS signals / no-tray fallback) stops & exits.
    // On macOS, `close_to_tray` controls whether the Dock icon also hides (`Accessory` policy).
    {
        let c = ctrl.clone();
        let b = bridge.clone();
        let ht = has_tray.clone();
        win.window().on_close_requested(move || {
            if ht.get() {
                #[cfg(target_os = "macos")]
                let hide_dock = c.config().close_to_tray;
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
                                naive_core::mem::release_unused_memory_to_os();
                            }
                        }
                    });
                    #[cfg(target_os = "macos")]
                    if hide_dock {
                        macos_dock::set_macos_dock_visible(false);
                    }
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
    #[cfg(target_os = "macos")]
    macos_dock::activate_app_foreground();
    *gui_slot.borrow_mut() = Some((win, live_timer));
    Ok(())
}

/// Synchronize tray visual state and (only when `config_revision` changed) rebuild the node submenu.
fn sync_tray_snapshot(tray: &TrayHandles, ctrl: &EngineController) {
    let (running, routing_mode, show_tray_speed, config_rev, bytes_up, bytes_down) =
        ctrl.tray_snapshot_sync();
    tray.sync_state(
        running,
        routing_mode,
        show_tray_speed,
        bytes_up,
        bytes_down,
    );
    if tray.needs_nodes_sync(config_rev) {
        let (active_id, nodes) = ctrl.tray_nodes_snapshot();
        tray.sync_nodes(config_rev, &active_id, &nodes);
    }
}

/// Event-driven handler invoked on the Slint UI thread whenever any tray menu item is activated.
fn handle_tray_menu_event(ev: MenuEvent) {
    MAIN_TRAY_CTX.with(|cell| {
        let borrow = cell.borrow();
        let Some(ctx) = borrow.as_ref() else {
            return;
        };
        let t = &ctx.tray;
        let gui = &ctx.gui;
        let ht = &ctx.has_tray;
        let c = &ctx.ctrl;
        let b = &ctx.bridge;
        let r = &ctx.rt;

        if ev.id == t.id_show {
            let _ = open_or_show_main_window(gui, c, r, b, ht);
        } else if ev.id == t.id_toggle {
            if ctx
                .proxy_busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                if let Some((ref win, _)) = *gui.borrow() {
                    win.set_toast_message("代理操作正在进行中，请稍候…".into());
                }
                return;
            }
            let c2 = c.clone();
            let b2 = b.clone();
            let busy = ctx.proxy_busy.clone();
            r.spawn_blocking(move || {
                let _busy_guard = AtomicResetGuard(busy);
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
                    MAIN_TRAY_CTX.with(|cell| {
                        if let Some(tctx) = cell.borrow().as_ref() {
                            sync_tray_snapshot(&tctx.tray, &tctx.ctrl);
                        }
                    });
                });
            });
        } else if ev.id == t.id_toggle_speed {
            let next_show = !c.config().show_tray_speed;
            match c.update_config(|cfg| cfg.show_tray_speed = next_show) {
                Ok(updated) => {
                    sync_tray_snapshot(t, c);
                    if let Some((ref win, _)) = *gui.borrow() {
                        sync_static_ui(win, c);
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
                // Unconditionally re-assert checkmarks because AppKit auto-toggles CheckMenuItem on click.
                t.sync_mode_checkmarks(mode);
                sync_tray_snapshot(t, c);
                if let Some((ref win, _)) = *gui.borrow() {
                    win.set_routing_mode(mode.as_str().into());
                    win.set_toast_message(
                        format!(
                            "已通过托盘切换分流模式：{}",
                            tray::routing_mode_tray_label(mode)
                        )
                        .into(),
                    );
                }
            } else {
                t.sync_mode_checkmarks(c.config().routing_mode);
            }
        } else if ev.id == t.id_quit {
            b.stop_proxy(c.clone());
            let _ = slint::quit_event_loop();
        } else if let Some(target_node_id) = t.node_id_for_menu_id(&ev.id) {
            let prev_active = c.config().active_node_id.clone();
            if prev_active == target_node_id {
                // Already active: restore checkmark after AppKit auto-toggle.
                t.set_active_node_checked(&target_node_id);
                return;
            }
            let is_running = c.is_running_sync();
            let busy_guard = if is_running {
                if ctx
                    .proxy_busy
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    t.set_active_node_checked(&prev_active);
                    if let Some((ref win, _)) = *gui.borrow() {
                        win.set_toast_message("代理正在切换中，请稍候…".into());
                    }
                    return;
                }
                Some(AtomicResetGuard(ctx.proxy_busy.clone()))
            } else {
                if ctx.proxy_busy.load(Ordering::Acquire) {
                    t.set_active_node_checked(&prev_active);
                    if let Some((ref win, _)) = *gui.borrow() {
                        win.set_toast_message("代理操作正在进行中，请稍候…".into());
                    }
                    return;
                }
                None
            };

            match c.update_config(|cfg| {
                cfg.active_node_id = target_node_id.clone();
                if cfg.backup_node_id == target_node_id {
                    cfg.backup_node_id.clear();
                }
            }) {
                Ok(updated) => {
                    let rev = c.config_revision();
                    let (active_id, nodes) = c.tray_nodes_snapshot();
                    t.sync_nodes(rev, &active_id, &nodes);
                    let node_label = updated
                        .active_node()
                        .map(|n| n.display_label())
                        .unwrap_or_else(|| target_node_id.clone());

                    if let Some((ref win, _)) = *gui.borrow() {
                        sync_static_ui(win, c);
                        sync_live_ui(win, c);
                    }

                    if let Some(busy_guard) = busy_guard {
                        if let Some((ref win, _)) = *gui.borrow() {
                            win.set_toast_message(format!("正在热切换至节点：{node_label}…").into());
                        }
                        let c2 = c.clone();
                        let b2 = b.clone();
                        r.spawn_blocking(move || {
                            let _busy_guard = busy_guard;
                            let msg = match b2.hot_swap_node(c2.clone()) {
                                Ok(()) => format!("已无感热切换节点：{node_label}"),
                                Err(e) => format!("切换节点失败：{e}"),
                            };
                            let _ = slint::invoke_from_event_loop(move || {
                                MAIN_GUI_SLOT.with(|cell| {
                                    if let Some(slot) = cell.borrow().as_ref() {
                                        if let Some((ref win, _)) = *slot.borrow() {
                                            win.set_toast_message(msg.into());
                                            sync_static_ui(win, &c2);
                                            sync_live_ui(win, &c2);
                                        }
                                    }
                                });
                                MAIN_TRAY_CTX.with(|cell| {
                                    if let Some(tctx) = cell.borrow().as_ref() {
                                        sync_tray_snapshot(&tctx.tray, &tctx.ctrl);
                                    }
                                });
                            });
                        });
                    } else if let Some((ref win, _)) = *gui.borrow() {
                        win.set_toast_message(format!("已选择节点：{node_label}").into());
                    }
                }
                Err(e) => {
                    drop(busy_guard);
                    t.set_active_node_checked(&prev_active);
                    if let Some((ref win, _)) = *gui.borrow() {
                        win.set_toast_message(format!("保存节点切换失败：{e}").into());
                    }
                }
            }
        }
    });
}

struct DesktopBridge {
    rt: Arc<tokio::runtime::Runtime>,
    data_dir: PathBuf,
    lifecycle_lock: Mutex<()>,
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

    fn stop_proxy_locked(&self, ctrl: Arc<EngineController>) {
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
}

impl PlatformBridge for DesktopBridge {
    fn is_android(&self) -> bool {
        false
    }

    fn start_proxy(&self, ctrl: Arc<EngineController>) -> Result<(), String> {
        let _life = self.lifecycle_lock.lock().unwrap();
        // Ensure any previous TUN or system proxy state is cleaned up before starting
        self.stop_proxy_locked(ctrl.clone());

        let cfg = ctrl.config();
        let mut tun_channels = None;
        let mut outbound_ifindex = 0u32;
        let mut so_mark = 0u32;
        if cfg.proxy_mode == ProxyMode::Tun {
            let bypass_ips = self.run_blocking(ctrl.collect_tun_bypass_ips());
            match open_desktop_tun(cfg.tun_mtu, &bypass_ips, &self.data_dir)? {
                DesktopTunOpen::Opened(handle) => {
                    let (rx, tx, guard, ifindex, mark) = handle.split();
                    tun_channels = Some((rx, tx));
                    outbound_ifindex = ifindex;
                    so_mark = mark;
                    *self.tun_guard.lock().unwrap() = Some(guard);
                }
                #[cfg(target_os = "windows")]
                DesktopTunOpen::ElevatedRelaunched => {
                    let _ = slint::invoke_from_event_loop(|| {
                        SINGLE_INSTANCE_GUARD.with(|cell| {
                            if let Some(ref mut g) = *cell.borrow_mut() {
                                g.release();
                            }
                        });
                        let _ = slint::quit_event_loop();
                    });
                    return Ok(());
                }
            }
        }

        let res = self.run_blocking(ctrl.start_with_tun_opts(
            tun_channels,
            outbound_ifindex,
            so_mark,
        ));
        if res.is_err() {
            // Roll back TUN interface/threads & helper routes/DNS if engine failed to start
            if let Some(guard) = self.tun_guard.lock().unwrap().take() {
                guard.stop_and_join();
            }
            return res;
        }

        if cfg.proxy_mode == ProxyMode::SystemProxy {
            let active_port = ctrl.effective_mixed_port();
            match sysproxy::enable_system_proxy(active_port) {
                Ok(()) => {
                    self.sysproxy_active.store(true, Ordering::Release);
                }
                Err(e) => {
                    ctrl.logs().push(
                        LogCategory::Router,
                        format!(
                            "系统代理自动配置失败（可手动配置 127.0.0.1:{active_port}）：{e}"
                        ),
                    );
                }
            }
        }
        Ok(())
    }

    fn stop_proxy(&self, ctrl: Arc<EngineController>) {
        let _life = self.lifecycle_lock.lock().unwrap();
        self.stop_proxy_locked(ctrl);
    }

    fn hot_swap_node(&self, ctrl: Arc<EngineController>) -> Result<(), String> {
        let _life = self.lifecycle_lock.lock().unwrap();
        if !ctrl.is_running_sync() {
            return Ok(());
        }
        let tun_active = self.tun_guard.lock().unwrap().is_some();
        if tun_active {
            let bypass_ips = self.run_blocking(ctrl.collect_tun_bypass_ips());
            let (bypass_res, helper_dead) = {
                let guard_slot = self.tun_guard.lock().unwrap();
                if let Some(ref guard) = *guard_slot {
                    let r = guard.add_bypass_ips(&bypass_ips);
                    let dead = r.is_err() && guard.is_helper_disconnected();
                    (r, dead)
                } else {
                    (Ok(()), false)
                }
            };
            if let Err(e) = bypass_res {
                if helper_dead {
                    self.stop_proxy_locked(ctrl);
                }
                return Err(e);
            }
        }
        let res = self.run_blocking(ctrl.hot_swap_upstream());
        if res.is_err() {
            // Immediately restore OS TUN routes/DNS and system proxy on any hot-swap error
            // so host connectivity is never left blackholed.
            self.stop_proxy_locked(ctrl);
        }
        res
    }

    fn trigger_app_ota(&self, download_url: String) -> Result<String, String> {
        sysproxy::open_browser_url(&download_url)?;
        Ok(format!("已在浏览器打开下载页：{download_url}"))
    }

    fn apply_desktop_app_update(
        &self,
        ctrl: Arc<EngineController>,
        staged: naive_core::updater::StagedAppUpdate,
    ) -> Result<String, String> {
        self.stop_proxy(ctrl);
        naive_core::updater::spawn_self_update_and_relaunch(&staged)?;
        let _ = slint::invoke_from_event_loop(|| {
            let _ = slint::quit_event_loop();
        });
        Ok(format!("正在安装 {} 并自动重启...", staged.version))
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

fn parse_desktop_cli_flags(args: &[String]) -> (Option<PathBuf>, bool) {
    let mut data_dir = None;
    let mut auto_start = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                if let Some(val) = args.get(i + 1) {
                    if !val.is_empty() && !val.contains('\0') {
                        data_dir = Some(PathBuf::from(val));
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--auto-start" => {
                auto_start = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (data_dir, auto_start)
}

fn main() {
    // Early CLI dispatch for privileged TUN helper BEFORE Tokio / Slint / AppKit / Tray init,
    // keeping the elevated helper ultra-tiny (~2 MB RSS) with zero GUI initialization.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--tun-helper") {
        let code = tun::run_tun_helper_cli(&args);
        std::process::exit(code);
    }

    let (cli_data_dir, auto_start) = parse_desktop_cli_flags(&args);

    // On Windows, enforce single-instance execution so double-clicking the app never spawns
    // a duplicate process colliding on 127.0.0.1:<mixed_port> (WSAEADDRINUSE / os error 10048).
    // If another instance is already running, wake its window and exit cleanly.
    let Some(mut single_inst) = single_instance::SingleInstanceGuard::acquire(auto_start) else {
        return;
    };

    let worker_threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(4);
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .enable_all()
            .build()
            .expect("build Tokio runtime"),
    );

    let data_dir = cli_data_dir.unwrap_or_else(default_data_dir);
    let ctrl = EngineController::new(data_dir.clone());
    let bridge = Arc::new(DesktopBridge {
        rt: rt.clone(),
        data_dir,
        lifecycle_lock: Mutex::new(()),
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

    // Native System Tray: event-driven menu clicks + 1 Hz (1000ms) speed/state sync timer.
    let init_cfg = ctrl.config();
    let tray_opt = match tray::create_system_tray(init_cfg.routing_mode, init_cfg.show_tray_speed) {
        Ok(t) => Some(Rc::new(t)),
        Err(e) => {
            ctrl.logs().push(
                LogCategory::Router,
                format!("系统托盘图标初始化失败：{e}"),
            );
            None
        }
    };
    has_tray.set(tray_opt.is_some());

    // Start Windows single-instance wakeup listener so subsequent launches restore this window.
    {
        let c_wake = ctrl.clone();
        let b_wake = bridge.clone();
        let r_wake = rt.clone();
        single_inst.start_wakeup_listener(move || {
            let c2 = c_wake.clone();
            let b2 = b_wake.clone();
            let r2 = r_wake.clone();
            let _ = slint::invoke_from_event_loop(move || {
                MAIN_GUI_SLOT.with(|cell| {
                    if let Some(slot) = cell.borrow().as_ref() {
                        let ht = MAIN_TRAY_CTX.with(|tc| {
                            tc.borrow()
                                .as_ref()
                                .map(|ctx| ctx.has_tray.clone())
                                .unwrap_or_else(|| Rc::new(Cell::new(false)))
                        });
                        let _ = open_or_show_main_window(slot, &c2, &r2, &b2, &ht);
                    }
                });
            });
        });
    }
    SINGLE_INSTANCE_GUARD.with(|cell| {
        *cell.borrow_mut() = Some(single_inst);
    });

    let tray_timer = slint::Timer::default();
    if let Some(t) = tray_opt {
        sync_tray_snapshot(&t, &ctrl);

        MAIN_TRAY_CTX.with(|cell| {
            *cell.borrow_mut() = Some(TrayActionCtx {
                tray: t.clone(),
                gui: gui_slot.clone(),
                has_tray: has_tray.clone(),
                ctrl: ctrl.clone(),
                bridge: bridge.clone(),
                rt: rt.clone(),
                proxy_busy: Arc::new(AtomicBool::new(false)),
            });
        });

        tray::set_menu_event_handler(move |ev| {
            let _ = slint::invoke_from_event_loop(move || {
                handle_tray_menu_event(ev);
            });
        });

        #[cfg(not(target_os = "macos"))]
        tray::set_tray_icon_event_handler(move |ev| {
            let should_show = matches!(
                ev,
                tray_icon::TrayIconEvent::Click {
                    button: tray_icon::MouseButton::Left,
                    button_state: tray_icon::MouseButtonState::Up,
                    ..
                } | tray_icon::TrayIconEvent::DoubleClick {
                    button: tray_icon::MouseButton::Left,
                    ..
                }
            );
            if should_show {
                let _ = slint::invoke_from_event_loop(|| {
                    MAIN_TRAY_CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow().as_ref() {
                            let _ = open_or_show_main_window(
                                &ctx.gui,
                                &ctx.ctrl,
                                &ctx.rt,
                                &ctx.bridge,
                                &ctx.has_tray,
                            );
                        }
                    });
                });
            }
        });

        let c = ctrl.clone();
        // macOS renders live speed directly in the menu bar at 1 Hz; Windows/Linux only
        // update the hover tooltip so 3s cadence cuts Shell_NotifyIconW IPC by 3x.
        let tray_tick = if cfg!(target_os = "macos") {
            Duration::from_millis(1000)
        } else {
            Duration::from_millis(3000)
        };
        tray_timer.start(
            slint::TimerMode::Repeated,
            tray_tick,
            move || {
                sync_tray_snapshot(&t, &c);
            },
        );
    }

    if auto_start {
        let c = ctrl.clone();
        let b = bridge.clone();
        rt.spawn_blocking(move || {
            let msg = match b.start_proxy(c.clone()) {
                Ok(()) => "代理服务已启动！".to_string(),
                Err(e) => format!("自动启动代理失败：{e}"),
            };
            let _ = slint::invoke_from_event_loop(move || {
                MAIN_GUI_SLOT.with(|cell| {
                    if let Some(slot) = cell.borrow().as_ref() {
                        if let Some((ref win, _)) = *slot.borrow() {
                            win.set_toast_message(msg.into());
                            sync_live_ui(win, &c);
                        }
                    }
                });
                MAIN_TRAY_CTX.with(|cell| {
                    if let Some(tctx) = cell.borrow().as_ref() {
                        sync_tray_snapshot(&tctx.tray, &tctx.ctrl);
                    }
                });
            });
        });
    }

    let _ = slint::run_event_loop_until_quit();
    tray_timer.stop();
    MAIN_TRAY_CTX.with(|cell| {
        *cell.borrow_mut() = None;
    });
    if let Some((w, timer)) = gui_slot.borrow_mut().take() {
        timer.stop();
        let _ = w.hide();
    }
    MAIN_GUI_SLOT.with(|cell| {
        *cell.borrow_mut() = None;
    });
    bridge.stop_proxy(ctrl);
    SINGLE_INSTANCE_GUARD.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn parse_desktop_cli_flags_parses_data_dir_and_auto_start() {
        let (dir, auto) = parse_desktop_cli_flags(&[
            "naive-uot-client".into(),
            "--data-dir".into(),
            "/tmp/custom-data".into(),
            "--auto-start".into(),
        ]);
        assert_eq!(dir, Some(PathBuf::from("/tmp/custom-data")));
        assert!(auto);

        let (dir2, auto2) = parse_desktop_cli_flags(&["naive-uot-client".into()]);
        assert_eq!(dir2, None);
        assert!(!auto2);
    }
}
