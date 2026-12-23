//! Android Rust entrypoint (`libnaive_android.so`) hosting the unified Slint 1.x UI
//! + JNI bridge to Kotlin `NaiveVpnService`, `MainActivity`, QR scanner, Per-App selector, and APK OTA.

use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jint, jstring};
use jni::{JNIEnv, JavaVM};
use naive_core::config::PerAppMode;
use naive_core::controller::EngineController;
use naive_core::uri::parse_import_text;
#[cfg(target_os = "android")]
use naive_ui::build_main_window;
use naive_ui::{sync_live_ui, sync_static_ui, MainWindow, PlatformBridge};
#[cfg(target_os = "android")]
use slint::ComponentHandle;
use slint::Weak;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::mpsc;

static ENGINE: OnceLock<Arc<EngineController>> = OnceLock::new();
static RUNTIME: OnceLock<Arc<tokio::runtime::Runtime>> = OnceLock::new();
static JAVA_VM: OnceLock<JavaVM> = OnceLock::new();
static ACTIVITY_REF: OnceLock<Mutex<Option<GlobalRef>>> = OnceLock::new();
static MAIN_WIN: OnceLock<Mutex<Option<Weak<MainWindow>>>> = OnceLock::new();
static TUN_BRIDGE: OnceLock<Mutex<Option<TunBridgeHandle>>> = OnceLock::new();
static TUN_LIFECYCLE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

struct TunBridgeHandle {
    stop: Arc<AtomicBool>,
    reader: Option<std::thread::JoinHandle<()>>,
    writer: Option<std::thread::JoinHandle<()>>,
}

fn get_rt() -> Arc<tokio::runtime::Runtime> {
    RUNTIME
        .get_or_init(|| {
            let workers = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2);
            Arc::new(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(workers)
                    .enable_all()
                    .build()
                    .expect("Tokio runtime"),
            )
        })
        .clone()
}

/// Safely drive a future to completion from any thread (outside or inside Tokio runtime).
fn block_on_rt<F: std::future::Future>(fut: F) -> F::Output {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        get_rt().block_on(fut)
    }
}

fn get_engine(data_dir: PathBuf) -> Arc<EngineController> {
    ENGINE
        .get_or_init(|| EngineController::new(data_dir))
        .clone()
}

fn lifecycle_lock() -> &'static Mutex<()> {
    TUN_LIFECYCLE_LOCK.get_or_init(|| Mutex::new(()))
}

fn tun_bridge_slot() -> &'static Mutex<Option<TunBridgeHandle>> {
    TUN_BRIDGE.get_or_init(|| Mutex::new(None))
}

fn clear_jni_exception(env: &mut JNIEnv) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
    }
}

fn get_jstring(env: &mut JNIEnv, s: &JString) -> Option<String> {
    match env.get_string(s) {
        Ok(js) => Some(js.into()),
        Err(_) => {
            clear_jni_exception(env);
            None
        }
    }
}

fn notify_ui_live(ctrl: Arc<EngineController>, toast: Option<String>) {
    if let Some(m) = MAIN_WIN.get() {
        let weak_opt = m.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(weak) = weak_opt {
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    sync_live_ui(&w, &ctrl);
                    if let Some(msg) = toast {
                        w.set_toast_message(msg.into());
                    }
                }
            });
        }
    }
}

fn notify_ui_toast(msg: String) {
    if let Some(m) = MAIN_WIN.get() {
        let weak_opt = m.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(weak) = weak_opt {
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    w.set_toast_message(msg.into());
                }
            });
        }
    }
}

/// Stop EngineController and wait for both TUN reader/writer threads to exit so `Arc<OwnedFd>`
/// closes the duplicated TUN fd strictly AFTER both threads finish. Caller must hold `lifecycle_lock`.
fn stop_tun_engine_locked() {
    let prev = tun_bridge_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(ref handle) = prev {
        handle.stop.store(true, Ordering::Release);
    }
    // Stopping EngineController aborts `run_tun_stack`, dropping `in_rx` and `out_tx`,
    // which immediately wakes both reader (if blocked on in_tx) and writer (blocked on out_rx).
    if let Some(ctrl) = ENGINE.get() {
        block_on_rt(ctrl.stop());
    }
    if let Some(mut handle) = prev {
        if let Some(r) = handle.reader.take() {
            let _ = r.join();
        }
        if let Some(w) = handle.writer.take() {
            let _ = w.join();
        }
    }
}

fn dup_tun_fd_nonblock(tun_fd: jint) -> Option<OwnedFd> {
    if tun_fd < 0 {
        return None;
    }
    // Duplicate with CLOEXEC so child `libnaive.so` processes never inherit the TUN fd.
    let dup_raw = unsafe {
        let fd = libc::fcntl(tun_fd, libc::F_DUPFD_CLOEXEC, 0);
        if fd >= 0 {
            fd
        } else {
            let fd2 = libc::dup(tun_fd);
            if fd2 >= 0 {
                let _ = libc::fcntl(fd2, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            fd2
        }
    };
    if dup_raw < 0 {
        return None;
    }
    let owned = unsafe { OwnedFd::from_raw_fd(dup_raw) };
    let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
    if flags >= 0 {
        let _ = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }
    Some(owned)
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct AndroidBridge;

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
impl AndroidBridge {
    fn clone_activity_ref(&self) -> Result<GlobalRef, String> {
        let guard = ACTIVITY_REF
            .get()
            .and_then(|m| m.lock().ok())
            .ok_or("Activity not attached")?;
        guard
            .as_ref()
            .cloned()
            .ok_or_else(|| "MainActivity not active".to_string())
    }

    fn call_activity_void(&self, method: &str) -> Result<(), String> {
        let vm = JAVA_VM.get().ok_or("JavaVM not initialized")?;
        let act = self.clone_activity_ref()?;
        let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
        let res = env.call_method(act.as_obj(), method, "()V", &[]);
        if let Err(e) = res {
            clear_jni_exception(&mut env);
            return Err(format!("JNI {method} failed: {e}"));
        }
        Ok(())
    }

    fn call_activity_str(&self, method: &str, arg: &str) -> Result<(), String> {
        let vm = JAVA_VM.get().ok_or("JavaVM not initialized")?;
        let act = self.clone_activity_ref()?;
        let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
        let jarg = match env.new_string(arg) {
            Ok(s) => s,
            Err(e) => {
                clear_jni_exception(&mut env);
                return Err(e.to_string());
            }
        };
        let res = env.call_method(
            act.as_obj(),
            method,
            "(Ljava/lang/String;)V",
            &[JValue::Object(&jarg)],
        );
        if let Err(e) = res {
            clear_jni_exception(&mut env);
            return Err(format!("JNI {method} failed: {e}"));
        }
        Ok(())
    }
}

impl PlatformBridge for AndroidBridge {
    fn is_android(&self) -> bool {
        true
    }

    fn start_proxy(&self, ctrl: Arc<EngineController>) -> Result<(), String> {
        if ctrl.config().active_node().is_none() {
            return Err("请先在「节点管理」添加并选择一个可用节点".to_string());
        }
        // Ask MainActivity to prepare & start NaiveVpnService (which calls back nativeStartTunEngine)
        self.call_activity_void("requestStartVpn")
    }

    fn stop_proxy(&self, _ctrl: Arc<EngineController>) {
        {
            let _guard = lifecycle_lock().lock().unwrap_or_else(|e| e.into_inner());
            stop_tun_engine_locked();
        }
        let _ = self.call_activity_void("requestStopVpn");
    }

    fn hot_swap_node(&self, ctrl: Arc<EngineController>) -> Result<(), String> {
        let res = {
            let _guard = lifecycle_lock().lock().unwrap_or_else(|e| e.into_inner());
            if !ctrl.is_running_sync() {
                return Ok(());
            }
            let res = block_on_rt(ctrl.hot_swap_upstream());
            if res.is_err() {
                stop_tun_engine_locked();
            }
            res
        };
        if let Err(e) = res {
            let _ = self.call_activity_void("requestStopVpn");
            return Err(e);
        }
        Ok(())
    }

    fn request_qr_scan(&self) -> Result<(), String> {
        self.call_activity_void("launchQrScanner")
    }

    fn request_app_picker(&self) -> Result<(), String> {
        self.call_activity_void("launchPerAppPicker")
    }

    fn trigger_app_ota(&self, download_url: String) -> Result<String, String> {
        let path_part = download_url.split(['?', '#']).next().unwrap_or("");
        let is_apk = path_part.to_ascii_lowercase().ends_with(".apk");
        self.call_activity_str("triggerApkOta", &download_url)?;
        if is_apk {
            Ok("正在下载新版 APK，完成后将自动唤起系统安装界面...".to_string())
        } else {
            Ok("未匹配到直链 APK，已在浏览器打开 Releases 页面...".to_string())
        }
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub fn android_main(app: slint::android::AndroidApp) {
    let data_dir = app
        .internal_data_path()
        .unwrap_or_else(|| PathBuf::from("/data/data/icu.pixelcat.naiveuot/files"));
    slint::android::init(app).expect("init slint android");

    let rt = get_rt();
    let ctrl = get_engine(data_dir);
    let bridge = Arc::new(AndroidBridge);

    let (win, _timer) = build_main_window(ctrl, rt, bridge).expect("build Slint MainWindow");
    let slot = MAIN_WIN.get_or_init(|| Mutex::new(None));
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(win.as_weak());

    let _ = win.run();
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeAttachActivity(
    mut env: JNIEnv,
    _cls: JClass,
    activity: JObject,
    data_dir: JString,
    native_lib_dir: JString,
) {
    if let Ok(vm) = env.get_java_vm() {
        let _ = JAVA_VM.set(vm);
    }
    match env.new_global_ref(&activity) {
        Ok(global) => {
            let slot = ACTIVITY_REF.get_or_init(|| Mutex::new(None));
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(global);
        }
        Err(_) => clear_jni_exception(&mut env),
    }
    if let (Some(d_str), Some(n_str)) = (
        get_jstring(&mut env, &data_dir),
        get_jstring(&mut env, &native_lib_dir),
    ) {
        let ctrl = get_engine(PathBuf::from(d_str));
        let lib_naive = PathBuf::from(n_str).join("libnaive.so");
        let lib_naive_str = lib_naive.to_string_lossy().into_owned();
        if ctrl.config().naive_bin_path != lib_naive_str {
            let _ = ctrl.update_config(|c| {
                c.naive_bin_path = lib_naive_str;
            });
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeDetachActivity(
    mut env: JNIEnv,
    _cls: JClass,
    activity: JObject,
) {
    if let Some(slot) = ACTIVITY_REF.get() {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        let should_clear = match guard.as_ref() {
            Some(existing) => match env.is_same_object(existing.as_obj(), &activity) {
                Ok(same) => same,
                Err(_) => {
                    clear_jni_exception(&mut env);
                    false
                }
            },
            None => false,
        };
        if should_clear {
            *guard = None;
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeStartTunEngine(
    mut env: JNIEnv,
    _cls: JClass,
    tun_fd: jint,
    data_dir: JString,
    naive_bin: JString,
) -> jint {
    let Some(d_str) = get_jstring(&mut env, &data_dir) else {
        return -1;
    };
    let Some(nb_str) = get_jstring(&mut env, &naive_bin) else {
        return -1;
    };

    let ctrl = get_engine(PathBuf::from(d_str));
    if ctrl.config().naive_bin_path != nb_str {
        let _ = ctrl.update_config(|c| c.naive_bin_path = nb_str);
    }
    let mtu = ctrl.config().tun_mtu.clamp(1280, 9000);

    let _guard = lifecycle_lock().lock().unwrap_or_else(|e| e.into_inner());
    // Always stop and join any previous TUN threads cleanly before opening a new one.
    stop_tun_engine_locked();

    let Some(owned_fd) = dup_tun_fd_nonblock(tun_fd) else {
        notify_ui_live(ctrl, Some("启动失败：无法复制 Android TUN 文件描述符".to_string()));
        return -2;
    };
    let tun_fd_arc = Arc::new(owned_fd);

    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let stop = Arc::new(AtomicBool::new(false));

    let stop_r = stop.clone();
    let fd_r = tun_fd_arc.clone();
    let reader = std::thread::spawn(move || {
        let mut buf = vec![0u8; mtu + 128];
        let raw_fd = fd_r.as_raw_fd();
        while !stop_r.load(Ordering::Acquire) {
            let mut pfd = libc::pollfd {
                fd: raw_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let pr = unsafe { libc::poll(&mut pfd, 1, 50) };
            if pr < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if pr == 0 {
                continue;
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                break;
            }
            if (pfd.revents & libc::POLLIN) == 0 {
                continue;
            }
            let n = unsafe { libc::read(raw_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                if in_tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                    break;
                }
            } else if n == 0 {
                break;
            } else {
                let kind = std::io::Error::last_os_error().kind();
                if matches!(
                    kind,
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) {
                    continue;
                }
                break;
            }
        }
        // `fd_r` drops here; kernel fd closes only when BOTH reader and writer have exited.
    });

    let stop_w = stop.clone();
    let fd_w = tun_fd_arc;
    let writer = std::thread::spawn(move || {
        let raw_fd = fd_w.as_raw_fd();
        while !stop_w.load(Ordering::Acquire) {
            let Some(pkt) = out_rx.blocking_recv() else {
                break;
            };
            if pkt.is_empty() {
                continue;
            }
            let mut attempts = 0u8;
            while !stop_w.load(Ordering::Acquire) && attempts < 4 {
                let n = unsafe {
                    libc::write(raw_fd, pkt.as_ptr() as *const libc::c_void, pkt.len())
                };
                if n >= 0 {
                    break;
                }
                match std::io::Error::last_os_error().kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock => {
                        attempts += 1;
                        let mut pfd = libc::pollfd {
                            fd: raw_fd,
                            events: libc::POLLOUT,
                            revents: 0,
                        };
                        let _ = unsafe { libc::poll(&mut pfd, 1, 20) };
                    }
                    _ => return,
                }
            }
        }
        // `fd_w` drops here.
    });

    *tun_bridge_slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(TunBridgeHandle {
        stop,
        reader: Some(reader),
        writer: Some(writer),
    });

    let res = block_on_rt(ctrl.start_with_tun(Some((in_rx, out_tx))));
    match res {
        Ok(()) => {
            notify_ui_live(ctrl, Some("代理服务已启动！".to_string()));
            0
        }
        Err(e) => {
            stop_tun_engine_locked();
            notify_ui_live(ctrl, Some(format!("启动失败：{e}")));
            -3
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeStopTunEngine(
    _env: JNIEnv,
    _cls: JClass,
) {
    {
        let _guard = lifecycle_lock().lock().unwrap_or_else(|e| e.into_inner());
        stop_tun_engine_locked();
    }
    if let Some(ctrl) = ENGINE.get() {
        notify_ui_live(ctrl.clone(), None);
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeGetPerAppConfigJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let json = ENGINE
        .get()
        .map(|c| {
            let cfg = c.config();
            serde_json::to_string(&cfg.android_per_app).unwrap_or_else(|_| "{}".to_string())
        })
        .unwrap_or_else(|| "{}".to_string());
    match env.new_string(json) {
        Ok(s) => s.into_raw(),
        Err(_) => {
            clear_jni_exception(&mut env);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeGetVpnConfigJson(
    mut env: JNIEnv,
    _cls: JClass,
    data_dir: JString,
) -> jstring {
    let cfg = if let Some(d_str) = get_jstring(&mut env, &data_dir) {
        get_engine(PathBuf::from(d_str)).config()
    } else if let Some(ctrl) = ENGINE.get() {
        ctrl.config()
    } else {
        naive_core::config::AppConfig::default()
    };
    let active_node = cfg
        .active_node()
        .map(|n| n.display_label())
        .unwrap_or_default();
    let payload = serde_json::json!({
        "ipv6": cfg.ipv6,
        "tun_mtu": cfg.tun_mtu.clamp(1280, 9000),
        "active_node": active_node,
        "per_app": cfg.android_per_app,
    });
    match env.new_string(payload.to_string()) {
        Ok(s) => s.into_raw(),
        Err(_) => {
            clear_jni_exception(&mut env);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeOnQrScanned(
    mut env: JNIEnv,
    _cls: JClass,
    content: JString,
) {
    let Some(text) = get_jstring(&mut env, &content) else {
        return;
    };
    let Some(ctrl) = ENGINE.get() else { return };
    let nodes = parse_import_text(&text);
    if nodes.is_empty() {
        notify_ui_toast("未识别出有效的 NaiveProxy 节点二维码".to_string());
        return;
    }
    let count = nodes.len();
    if let Err(e) = ctrl.update_config(|cfg| {
        for n in nodes {
            if cfg.active_node_id.is_empty() {
                cfg.active_node_id = n.id.clone();
            }
            cfg.nodes.push(n);
        }
    }) {
        notify_ui_toast(format!("扫码保存节点失败：{e}"));
        return;
    }
    if let Some(m) = MAIN_WIN.get() {
        let weak_opt = m.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(weak) = weak_opt {
            let c2 = ctrl.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    sync_static_ui(&w, &c2);
                    sync_live_ui(&w, &c2);
                    w.set_toast_message(format!("扫码成功导入 {count} 个节点！").into());
                }
            });
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeOnAppsSelected(
    mut env: JNIEnv,
    _cls: JClass,
    mode_str: JString,
    csv_packages: JString,
) {
    let Some(m_txt) = get_jstring(&mut env, &mode_str) else {
        return;
    };
    let Some(c_txt) = get_jstring(&mut env, &csv_packages) else {
        return;
    };
    let Some(ctrl) = ENGINE.get() else { return };
    if let Err(e) = ctrl.update_config(|cfg| {
        cfg.android_per_app.mode = match m_txt.as_str() {
            "bypass-selected" => PerAppMode::BypassSelected,
            "proxy-only-selected" => PerAppMode::ProxyOnlySelected,
            _ => PerAppMode::AllApps,
        };
        cfg.android_per_app.packages = c_txt
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }) {
        notify_ui_toast(format!("保存分应用配置失败：{e}"));
        return;
    }
    if let Some(m) = MAIN_WIN.get() {
        let weak_opt = m.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(weak) = weak_opt {
            let c2 = ctrl.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    sync_static_ui(&w, &c2);
                    w.set_toast_message("Android 分应用代理列表已更新！（重启总开关生效）".into());
                }
            });
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeOnVpnPermissionDenied(
    _env: JNIEnv,
    _cls: JClass,
) {
    notify_ui_toast("未授予 VPN 权限，代理未启动。".to_string());
}
