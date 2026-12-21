//! Android Rust entrypoint (`libnaive_android.so`) hosting the unified Slint 1.x UI
//! + JNI bridge to Kotlin `NaiveVpnService`, `MainActivity`, QR scanner, Per-App selector, and APK OTA.

use jni::objects::{JClass, JObject, JString, JValue};
use jni::sys::jint;
use jni::{JNIEnv, JavaVM};
use naive_core::config::PerAppMode;
use naive_core::controller::EngineController;
use naive_core::uri::parse_import_text;
use naive_ui::{build_main_window, sync_live_ui, sync_static_ui, MainWindow, PlatformBridge};
use slint::{ComponentHandle, Weak};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::mpsc;

static ENGINE: OnceLock<Arc<EngineController>> = OnceLock::new();
static RUNTIME: OnceLock<Arc<tokio::runtime::Runtime>> = OnceLock::new();
static JAVA_VM: OnceLock<JavaVM> = OnceLock::new();
static ACTIVITY_REF: OnceLock<Mutex<Option<jni::objects::GlobalRef>>> = OnceLock::new();
static MAIN_WIN: OnceLock<Mutex<Option<Weak<MainWindow>>>> = OnceLock::new();
static TUN_STOP: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();

fn get_rt() -> Arc<tokio::runtime::Runtime> {
    RUNTIME
        .get_or_init(|| {
            Arc::new(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("Tokio runtime"),
            )
        })
        .clone()
}

fn get_engine(data_dir: PathBuf) -> Arc<EngineController> {
    ENGINE
        .get_or_init(|| EngineController::new(data_dir))
        .clone()
}

struct AndroidBridge;

impl AndroidBridge {
    fn call_activity_void(&self, method: &str) -> Result<(), String> {
        let vm = JAVA_VM.get().ok_or("JavaVM not initialized")?;
        let guard = ACTIVITY_REF
            .get()
            .and_then(|m| m.lock().ok())
            .ok_or("Activity not attached")?;
        let Some(ref act) = *guard else {
            return Err("MainActivity not active".to_string());
        };
        let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
        env.call_method(act.as_obj(), method, "()V", &[])
            .map_err(|e| format!("JNI {method} failed: {e}"))?;
        Ok(())
    }

    fn call_activity_str(&self, method: &str, arg: &str) -> Result<(), String> {
        let vm = JAVA_VM.get().ok_or("JavaVM not initialized")?;
        let guard = ACTIVITY_REF
            .get()
            .and_then(|m| m.lock().ok())
            .ok_or("Activity not attached")?;
        let Some(ref act) = *guard else {
            return Err("MainActivity not active".to_string());
        };
        let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
        let jarg = env.new_string(arg).map_err(|e| e.to_string())?;
        env.call_method(
            act.as_obj(),
            method,
            "(Ljava/lang/String;)V",
            &[JValue::Object(&jarg)],
        )
        .map_err(|e| format!("JNI {method} failed: {e}"))?;
        Ok(())
    }
}

impl PlatformBridge for AndroidBridge {
    fn is_android(&self) -> bool {
        true
    }

    fn start_proxy(&self, _ctrl: Arc<EngineController>) -> Result<(), String> {
        // Ask MainActivity to prepare & start NaiveVpnService (which will call back nativeStartTunEngine)
        self.call_activity_void("requestStartVpn")
    }

    fn stop_proxy(&self, ctrl: Arc<EngineController>) {
        let _ = self.call_activity_void("requestStopVpn");
        if let Some(m) = TUN_STOP.get() {
            if let Some(flag) = m.lock().unwrap().take() {
                flag.store(true, Ordering::Relaxed);
            }
        }
        get_rt().block_on(ctrl.stop());
    }

    fn request_qr_scan(&self) -> Result<(), String> {
        self.call_activity_void("launchQrScanner")
    }

    fn request_app_picker(&self) -> Result<(), String> {
        self.call_activity_void("launchPerAppPicker")
    }

    fn trigger_app_ota(&self, download_url: String) -> Result<String, String> {
        self.call_activity_str("triggerApkOta", &download_url)?;
        Ok("正在下载新版 APK，完成后将自动唤起系统安装界面...".to_string())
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
    let _ = MAIN_WIN.get_or_init(|| Mutex::new(None));
    *MAIN_WIN.get().unwrap().lock().unwrap() = Some(win.as_weak());

    let _ = win.run();
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeAttachActivity(
    env: JNIEnv,
    _cls: JClass,
    activity: JObject,
    mut data_dir: JString,
    mut native_lib_dir: JString,
) {
    if let Ok(vm) = env.get_java_vm() {
        let _ = JAVA_VM.set(vm);
    }
    if let Ok(global) = env.new_global_ref(activity) {
        let slot = ACTIVITY_REF.get_or_init(|| Mutex::new(None));
        *slot.lock().unwrap() = Some(global);
    }
    let mut env = env;
    if let (Ok(d), Ok(nlib)) = (
        env.get_string(&mut data_dir),
        env.get_string(&mut native_lib_dir),
    ) {
        let d_str: String = d.into();
        let n_str: String = nlib.into();
        let ctrl = get_engine(PathBuf::from(d_str));
        let lib_naive = PathBuf::from(n_str).join("libnaive.so");
        let _ = ctrl.update_config(|c| {
            c.naive_bin_path = lib_naive.to_string_lossy().into_owned();
        });
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeStartTunEngine(
    mut env: JNIEnv,
    _cls: JClass,
    tun_fd: jint,
    mut data_dir: JString,
    mut naive_bin: JString,
) -> jint {
    let Ok(d) = env.get_string(&mut data_dir) else {
        return -1;
    };
    let Ok(nb) = env.get_string(&mut naive_bin) else {
        return -1;
    };
    let d_str: String = d.into();
    let nb_str: String = nb.into();

    let ctrl = get_engine(PathBuf::from(d_str));
    let _ = ctrl.update_config(|c| c.naive_bin_path = nb_str);
    let mtu = ctrl.config().tun_mtu;

    // Duplicate fd so Rust owns its lifecycle cleanly alongside VpnService ParcelFileDescriptor
    let dup_fd = unsafe { libc::dup(tun_fd) };
    if dup_fd < 0 {
        return -2;
    }

    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let stop = Arc::new(AtomicBool::new(false));
    let slot = TUN_STOP.get_or_init(|| Mutex::new(None));
    *slot.lock().unwrap() = Some(stop.clone());

    let stop_r = stop.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; mtu + 128];
        while !stop_r.load(Ordering::Relaxed) {
            let n = unsafe { libc::read(dup_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                if in_tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                    break;
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        unsafe { libc::close(dup_fd) };
    });

    let stop_w = stop.clone();
    std::thread::spawn(move || {
        while !stop_w.load(Ordering::Relaxed) {
            let Some(pkt) = out_rx.blocking_recv() else {
                break;
            };
            let _ = unsafe { libc::write(dup_fd, pkt.as_ptr() as *const libc::c_void, pkt.len()) };
        }
    });

    let res = get_rt().block_on(ctrl.start_with_tun(Some((in_rx, out_tx))));
    if let Some(m) = MAIN_WIN.get() {
        if let Some(weak) = m.lock().unwrap().clone() {
            let c2 = ctrl.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    sync_live_ui(&w, &c2);
                }
            });
        }
    }
    if res.is_ok() { 0 } else { -3 }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeStopTunEngine(
    _env: JNIEnv,
    _cls: JClass,
) {
    if let Some(m) = TUN_STOP.get() {
        if let Some(flag) = m.lock().unwrap().take() {
            flag.store(true, Ordering::Relaxed);
        }
    }
    if let Some(ctrl) = ENGINE.get() {
        get_rt().block_on(ctrl.stop());
    }
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeGetPerAppConfigJson(
    env: JNIEnv,
    _cls: JClass,
) -> jni::sys::jstring {
    let json = ENGINE
        .get()
        .map(|c| {
            let cfg = c.config();
            serde_json::to_string(&cfg.android_per_app).unwrap_or_else(|_| "{}".to_string())
        })
        .unwrap_or_else(|| "{}".to_string());
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_icu_pixelcat_naiveuot_NativeBridge_nativeOnQrScanned(
    mut env: JNIEnv,
    _cls: JClass,
    mut content: JString,
) {
    let Ok(s) = env.get_string(&mut content) else { return };
    let text: String = s.into();
    let Some(ctrl) = ENGINE.get() else { return };
    let nodes = parse_import_text(&text);
    if nodes.is_empty() {
        return;
    }
    let count = nodes.len();
    let _ = ctrl.update_config(|cfg| {
        for n in nodes {
            if cfg.active_node_id.is_empty() {
                cfg.active_node_id = n.id.clone();
            }
            cfg.nodes.push(n);
        }
    });
    if let Some(m) = MAIN_WIN.get() {
        if let Some(weak) = m.lock().unwrap().clone() {
            let c2 = ctrl.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    sync_static_ui(&w, &c2);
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
    mut mode_str: JString,
    mut csv_packages: JString,
) {
    let Ok(ms) = env.get_string(&mut mode_str) else { return };
    let Ok(cs) = env.get_string(&mut csv_packages) else { return };
    let m_txt: String = ms.into();
    let c_txt: String = cs.into();
    let Some(ctrl) = ENGINE.get() else { return };
    let _ = ctrl.update_config(|cfg| {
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
    });
    if let Some(m) = MAIN_WIN.get() {
        if let Some(weak) = m.lock().unwrap().clone() {
            let c2 = ctrl.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    sync_static_ui(&w, &c2);
                    w.set_toast_message("Android 分应用代理列表已更新！".into());
                }
            });
        }
    }
}
