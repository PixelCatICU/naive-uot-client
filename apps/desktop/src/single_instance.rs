//! Windows single-instance guard with existing-window wakeup IPC.
//!
//! Prevents launching duplicate `naive-uot-client.exe` processes (which would otherwise
//! collide on the local proxy port with `WSAEADDRINUSE / os error 10048`), and instead
//! brings the already-running instance's window to the foreground.

#[cfg(target_os = "windows")]
mod imp {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::thread::JoinHandle;

    const ERROR_ALREADY_EXISTS: u32 = 183;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_ABANDONED: u32 = 0x0000_0080;
    const WM_CLOSE: u32 = 0x0010;
    const WM_DESTROY: u32 = 0x0002;
    const WM_SHOW_EXISTING: u32 = 0x8001; // WM_APP + 1
    const MSGFLT_ALLOW: u32 = 1;
    const HWND_MESSAGE: *mut c_void = (-3isize) as *mut c_void;

    const MUTEX_NAME: &str = "Local\\icu.pixelcat.naiveuot.single_instance.v1";
    const IPC_CLASS_NAME: &str = "NaiveUoT_SingleInstance_IPC_v1";

    type WakeCallback = Arc<dyn Fn() + Send + Sync + 'static>;
    static WAKE_CALLBACK: OnceLock<WakeCallback> = OnceLock::new();

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct Msg {
        hwnd: *mut c_void,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            lp_mutex_attributes: *mut c_void,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn ReleaseMutex(h_mutex: *mut c_void) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(lp_wnd_class: *const WndClassW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: *mut c_void,
            h_menu: *mut c_void,
            h_instance: *mut c_void,
            lp_param: *mut c_void,
        ) -> *mut c_void;
        fn FindWindowExW(
            h_wnd_parent: *mut c_void,
            h_wnd_child_after: *mut c_void,
            lpsz_class: *const u16,
            lpsz_window: *const u16,
        ) -> *mut c_void;
        fn PostMessageW(h_wnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn ChangeWindowMessageFilterEx(
            h_wnd: *mut c_void,
            message: u32,
            action: u32,
            p_change_filter_struct: *mut c_void,
        ) -> i32;
        fn GetMessageW(
            lp_msg: *mut Msg,
            h_wnd: *mut c_void,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn DefWindowProcW(h_wnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn DestroyWindow(h_wnd: *mut c_void) -> i32;
        fn PostQuitMessage(n_exit_code: i32);
    }

    fn encode_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn ipc_wnd_proc(
        hwnd: *mut c_void,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_SHOW_EXISTING => {
                if let Some(cb) = WAKE_CALLBACK.get() {
                    cb();
                }
                0
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }

    fn notify_existing_instance() {
        let cls = encode_wide_null(IPC_CLASS_NAME);
        unsafe {
            let hwnd = FindWindowExW(
                HWND_MESSAGE,
                std::ptr::null_mut(),
                cls.as_ptr(),
                std::ptr::null(),
            );
            if !hwnd.is_null() {
                let _ = PostMessageW(hwnd, WM_SHOW_EXISTING, 0, 0);
            }
        }
    }

    pub struct SingleInstanceGuard {
        mutex: *mut c_void,
        owned: AtomicBool,
        ipc_hwnd: Arc<AtomicIsize>,
        ipc_thread: Option<JoinHandle<()>>,
    }

    impl SingleInstanceGuard {
        /// Acquire the Windows single-instance mutex.
        /// When `wait_for_previous` is true (e.g. UAC `--auto-start` relaunch), waits up to 6s
        /// for the outgoing non-elevated instance to release the mutex and local ports.
        /// Returns `None` if another instance is already active (after signaling it to show).
        pub fn acquire(wait_for_previous: bool) -> Option<Self> {
            let name = encode_wide_null(MUTEX_NAME);
            unsafe {
                let handle = CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr());
                if handle.is_null() {
                    // Fail open rather than blocking app launch if mutex creation fails unexpectedly.
                    return Some(Self {
                        mutex: std::ptr::null_mut(),
                        owned: AtomicBool::new(false),
                        ipc_hwnd: Arc::new(AtomicIsize::new(0)),
                        ipc_thread: None,
                    });
                }
                let _already = GetLastError() == ERROR_ALREADY_EXISTS;
                let wait_ms = if wait_for_previous { 6000 } else { 0 };
                let wait_res = WaitForSingleObject(handle, wait_ms);
                if wait_res == WAIT_OBJECT_0 || wait_res == WAIT_ABANDONED {
                    Some(Self {
                        mutex: handle,
                        owned: AtomicBool::new(true),
                        ipc_hwnd: Arc::new(AtomicIsize::new(0)),
                        ipc_thread: None,
                    })
                } else {
                    let _ = CloseHandle(handle);
                    if !wait_for_previous {
                        notify_existing_instance();
                    }
                    None
                }
            }
        }

        /// Spawn the lightweight hidden IPC message window so future launches wake this instance.
        pub fn start_wakeup_listener<F>(&mut self, on_wake: F)
        where
            F: Fn() + Send + Sync + 'static,
        {
            let _ = WAKE_CALLBACK.set(Arc::new(on_wake));
            let hwnd_slot = self.ipc_hwnd.clone();
            let join = std::thread::Builder::new()
                .name("naive-ipc-wnd".to_string())
                .spawn(move || {
                    let cls = encode_wide_null(IPC_CLASS_NAME);
                    unsafe {
                        let hinst = GetModuleHandleW(std::ptr::null());
                        let wc = WndClassW {
                            style: 0,
                            lpfn_wnd_proc: Some(ipc_wnd_proc),
                            cb_cls_extra: 0,
                            cb_wnd_extra: 0,
                            h_instance: hinst,
                            h_icon: std::ptr::null_mut(),
                            h_cursor: std::ptr::null_mut(),
                            hbr_background: std::ptr::null_mut(),
                            lpsz_menu_name: std::ptr::null(),
                            lpsz_class_name: cls.as_ptr(),
                        };
                        let _ = RegisterClassW(&wc);
                        let hwnd = CreateWindowExW(
                            0,
                            cls.as_ptr(),
                            std::ptr::null(),
                            0,
                            0,
                            0,
                            0,
                            0,
                            HWND_MESSAGE,
                            std::ptr::null_mut(),
                            hinst,
                            std::ptr::null_mut(),
                        );
                        if hwnd.is_null() {
                            return;
                        }
                        // Allow non-elevated second launches to wake an elevated TUN-mode instance.
                        let _ = ChangeWindowMessageFilterEx(
                            hwnd,
                            WM_SHOW_EXISTING,
                            MSGFLT_ALLOW,
                            std::ptr::null_mut(),
                        );
                        hwnd_slot.store(hwnd as isize, Ordering::Release);

                        let mut msg: Msg = std::mem::zeroed();
                        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                            let _ = TranslateMessage(&msg);
                            let _ = DispatchMessageW(&msg);
                        }
                        hwnd_slot.store(0, Ordering::Release);
                    }
                })
                .ok();
            self.ipc_thread = join;
        }

        /// Release the mutex & IPC window early (must be called on the main thread that acquired
        /// the mutex, e.g. right as this process exits for an elevated UAC relaunch).
        pub fn release(&mut self) {
            let raw_hwnd = self.ipc_hwnd.swap(0, Ordering::AcqRel);
            if raw_hwnd != 0 {
                unsafe {
                    let _ = PostMessageW(raw_hwnd as *mut c_void, WM_CLOSE, 0, 0);
                }
            }
            if let Some(t) = self.ipc_thread.take() {
                let _ = t.join();
            }
            if !self.mutex.is_null() {
                unsafe {
                    if self.owned.swap(false, Ordering::AcqRel) {
                        let _ = ReleaseMutex(self.mutex);
                    }
                    let _ = CloseHandle(self.mutex);
                }
                self.mutex = std::ptr::null_mut();
            }
        }
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            self.release();
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    pub struct SingleInstanceGuard;

    impl SingleInstanceGuard {
        pub fn acquire(_wait_for_previous: bool) -> Option<Self> {
            Some(Self)
        }

        pub fn start_wakeup_listener<F>(&mut self, _on_wake: F)
        where
            F: Fn() + Send + Sync + 'static,
        {
        }

        #[allow(dead_code)]
        pub fn release(&mut self) {}
    }
}

pub use imp::SingleInstanceGuard;
