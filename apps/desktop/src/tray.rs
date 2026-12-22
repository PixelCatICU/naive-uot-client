//! Native OS system tray (macOS menu bar / Windows taskbar tray / Linux AppIndicator).

use naive_core::config::RoutingMode;
use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[cfg(any(target_os = "macos", test))]
const MACOS_ICON_SIZE: u32 = 36;
#[cfg(target_os = "macos")]
const MACOS_SPEED_WIDTH: u32 = 160;
#[cfg(target_os = "macos")]
const MACOS_SPEED_HEIGHT: u32 = 36;

#[derive(Clone, Copy)]
struct SpeedSample {
    at: Instant,
    tx_bytes: u64,
    rx_bytes: u64,
}

struct SpeedTracker {
    prev: Option<SpeedSample>,
    last_tx_bps: u64,
    last_rx_bps: u64,
}

impl SpeedTracker {
    fn new() -> Self {
        Self {
            prev: None,
            last_tx_bps: 0,
            last_rx_bps: 0,
        }
    }

    fn reset(&mut self) {
        self.prev = None;
        self.last_tx_bps = 0;
        self.last_rx_bps = 0;
    }

    /// Record `(now, tx_bytes, rx_bytes)` while running and return freshly computed `(tx_bps, rx_bps)`
    /// on the initial baseline and every ~500ms (2 Hz) thereafter.
    fn update(&mut self, now: Instant, tx_bytes: u64, rx_bytes: u64) -> Option<(u64, u64)> {
        match self.prev {
            None => {
                self.prev = Some(SpeedSample {
                    at: now,
                    tx_bytes,
                    rx_bytes,
                });
                self.last_tx_bps = 0;
                self.last_rx_bps = 0;
                Some((0, 0))
            }
            Some(prev) => {
                let elapsed = now.saturating_duration_since(prev.at);
                if elapsed < Duration::from_millis(480) {
                    return None;
                }
                let secs = elapsed.as_secs_f64().max(0.001);
                let dt_tx = tx_bytes.saturating_sub(prev.tx_bytes);
                let dt_rx = rx_bytes.saturating_sub(prev.rx_bytes);
                let tx_bps = (dt_tx as f64 / secs).round() as u64;
                let rx_bps = (dt_rx as f64 / secs).round() as u64;
                self.prev = Some(SpeedSample {
                    at: now,
                    tx_bytes,
                    rx_bytes,
                });
                self.last_tx_bps = tx_bps;
                self.last_rx_bps = rx_bps;
                Some((tx_bps, rx_bps))
            }
        }
    }

    fn current_bps(&self) -> (u64, u64) {
        (self.last_tx_bps, self.last_rx_bps)
    }
}

/// Format a single per-second byte rate for stacked 2-line monospace menu bar display
/// (e.g. `0.0K/s`, `0.5K/s`, `47.0K/s`, `1006.0K/s`, `1.4M/s`, `2.5G/s`).
pub fn format_tray_speed_stacked(bps: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    if bps == 0 {
        return "0.0K/s".to_string();
    }
    if bps < 1024 {
        let kb = (bps as f64 / KIB).max(0.1);
        return format!("{kb:.1}K/s");
    }

    let v = bps as f64;
    if v < MIB {
        let kb = v / KIB;
        if kb >= 1023.95 {
            return "1.0M/s".to_string();
        }
        return format!("{kb:.1}K/s");
    }
    if v < GIB {
        let mb = v / MIB;
        if mb >= 1023.95 {
            return "1.0G/s".to_string();
        }
        return format!("{mb:.1}M/s");
    }
    let gb = v / GIB;
    format!("{gb:.1}G/s")
}

/// Format stacked upload (top) and download (bottom) lines (`47.0K/s↑`, `1.4M/s↓`).
pub fn format_tray_speed_stacked_lines(tx_bps: u64, rx_bps: u64) -> (String, String) {
    (
        format!("{}↑", format_tray_speed_stacked(tx_bps)),
        format!("{}↓", format_tray_speed_stacked(rx_bps)),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrayVisualState {
    running: bool,
    show_speed: bool,
    up_line: String,
    down_line: String,
}

pub struct TrayHandles {
    tray: TrayIcon,
    item_toggle: MenuItem,
    item_toggle_speed: CheckMenuItem,
    item_bypass_cn: CheckMenuItem,
    item_global: CheckMenuItem,
    item_proxy_foreign: CheckMenuItem,
    pub id_show: MenuId,
    pub id_toggle: MenuId,
    pub id_toggle_speed: MenuId,
    pub id_bypass_cn: MenuId,
    pub id_global: MenuId,
    pub id_proxy_foreign: MenuId,
    pub id_quit: MenuId,
    last_running: Cell<Option<bool>>,
    last_mode: Cell<Option<RoutingMode>>,
    last_show_speed: Cell<Option<bool>>,
    last_visual: RefCell<Option<TrayVisualState>>,
    speed_tracker: RefCell<SpeedTracker>,
}

impl TrayHandles {
    pub fn sync_speed_checkbox(&self, checked: bool) {
        self.last_show_speed.set(Some(checked));
        self.item_toggle_speed.set_checked(checked);
    }

    pub fn sync_state(
        &self,
        running: bool,
        mode: RoutingMode,
        show_tray_speed: bool,
        bytes_up: u64,
        bytes_down: u64,
    ) {
        let running_changed = self.last_running.get() != Some(running);
        if running_changed {
            self.last_running.set(Some(running));
            let label = if running {
                "关闭代理 (运行中)"
            } else {
                "开启代理 (已停止)"
            };
            self.item_toggle.set_text(label);
            if !running {
                self.speed_tracker.borrow_mut().reset();
            }
            #[cfg(not(target_os = "macos"))]
            if let Ok(icon) = build_tray_icon(running) {
                let _ = self.tray.set_icon(Some(icon));
            }
        }

        let show_speed_changed = self.last_show_speed.get() != Some(show_tray_speed);
        if show_speed_changed {
            self.last_show_speed.set(Some(show_tray_speed));
            self.item_toggle_speed.set_checked(show_tray_speed);
        }

        let next_visual = if running {
            let newly_sampled =
                self.speed_tracker
                    .borrow_mut()
                    .update(Instant::now(), bytes_up, bytes_down);
            if show_tray_speed {
                if running_changed || show_speed_changed || newly_sampled.is_some() {
                    let (tx_bps, rx_bps) = newly_sampled
                        .unwrap_or_else(|| self.speed_tracker.borrow().current_bps());
                    let (up_line, down_line) = format_tray_speed_stacked_lines(tx_bps, rx_bps);
                    Some(TrayVisualState {
                        running: true,
                        show_speed: true,
                        up_line,
                        down_line,
                    })
                } else {
                    None
                }
            } else {
                Some(TrayVisualState {
                    running: true,
                    show_speed: false,
                    up_line: String::new(),
                    down_line: String::new(),
                })
            }
        } else {
            Some(TrayVisualState {
                running: false,
                show_speed: false,
                up_line: String::new(),
                down_line: String::new(),
            })
        };

        if let Some(visual) = next_visual {
            let mut last_visual = self.last_visual.borrow_mut();
            if last_visual.as_ref() != Some(&visual) {
                #[cfg(target_os = "macos")]
                {
                    self.tray.set_title(Some(""));
                    let icon_res = if visual.running && visual.show_speed {
                        build_tray_speed_icon_macos(&visual.up_line, &visual.down_line)
                    } else {
                        build_tray_icon(visual.running)
                    };
                    if let Ok(icon) = icon_res {
                        let _ = self.tray.set_icon(Some(icon));
                        self.tray.set_icon_as_template(true);
                    }
                }

                let tooltip = if visual.running && visual.show_speed {
                    format!(
                        "NaiveProxy UoT Client - 运行中 ({}  {})",
                        visual.up_line, visual.down_line
                    )
                } else if visual.running {
                    "NaiveProxy UoT Client - 运行中".to_string()
                } else {
                    "NaiveProxy UoT Client - 已停止".to_string()
                };
                let _ = self.tray.set_tooltip(Some(&tooltip));
                *last_visual = Some(visual);
            }
        }

        if self.last_mode.get() != Some(mode) {
            self.last_mode.set(Some(mode));
            self.item_bypass_cn.set_checked(mode == RoutingMode::BypassCn);
            self.item_global.set_checked(mode == RoutingMode::Global);
            self.item_proxy_foreign
                .set_checked(mode == RoutingMode::ProxyForeign);
        }
    }
}

pub fn create_system_tray(
    initial_mode: RoutingMode,
    initial_show_speed: bool,
) -> Result<TrayHandles, String> {
    let menu = Menu::new();
    let item_show = MenuItem::new("显示主窗口", true, None);
    let item_toggle = MenuItem::new("开启代理 (已停止)", true, None);
    let item_toggle_speed = CheckMenuItem::new("显示状态栏网速", true, initial_show_speed, None);
    let item_bypass_cn =
        CheckMenuItem::new("模式：绕过大陆", true, initial_mode == RoutingMode::BypassCn, None);
    let item_global =
        CheckMenuItem::new("模式：全局上网", true, initial_mode == RoutingMode::Global, None);
    let item_proxy_foreign = CheckMenuItem::new(
        "模式：仅代理外网 (GFWList)",
        true,
        initial_mode == RoutingMode::ProxyForeign,
        None,
    );
    let item_quit = MenuItem::new("退出并还原系统代理", true, None);

    let _ = menu.append(&item_show);
    let _ = menu.append(&item_toggle);
    let _ = menu.append(&item_toggle_speed);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_bypass_cn);
    let _ = menu.append(&item_global);
    let _ = menu.append(&item_proxy_foreign);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_quit);

    let icon = build_tray_icon(false)?;
    let builder = TrayIconBuilder::new()
        .with_tooltip("NaiveProxy UoT Client - 已停止")
        .with_menu(Box::new(menu))
        .with_icon(icon);
    #[cfg(target_os = "macos")]
    let builder = builder.with_title("").with_icon_as_template(true);
    let tray = builder
        .build()
        .map_err(|e| format!("create tray icon failed: {e}"))?;

    let id_show = item_show.id().clone();
    let id_toggle = item_toggle.id().clone();
    let id_toggle_speed = item_toggle_speed.id().clone();
    let id_bypass_cn = item_bypass_cn.id().clone();
    let id_global = item_global.id().clone();
    let id_proxy_foreign = item_proxy_foreign.id().clone();
    let id_quit = item_quit.id().clone();

    Ok(TrayHandles {
        tray,
        item_toggle,
        item_toggle_speed,
        item_bypass_cn,
        item_global,
        item_proxy_foreign,
        id_show,
        id_toggle,
        id_toggle_speed,
        id_bypass_cn,
        id_global,
        id_proxy_foreign,
        id_quit,
        last_running: Cell::new(Some(false)),
        last_mode: Cell::new(Some(initial_mode)),
        last_show_speed: Cell::new(Some(initial_show_speed)),
        last_visual: RefCell::new(Some(TrayVisualState {
            running: false,
            show_speed: false,
            up_line: String::new(),
            down_line: String::new(),
        })),
        speed_tracker: RefCell::new(SpeedTracker::new()),
    })
}

pub fn try_recv_menu_event() -> Option<MenuEvent> {
    MenuEvent::receiver().try_recv().ok()
}

fn build_tray_icon(running: bool) -> Result<Icon, String> {
    let (rgba, width, height) = render_tray_rgba(running);
    Icon::from_rgba(rgba, width, height).map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
fn build_tray_speed_icon_macos(up_line: &str, down_line: &str) -> Result<Icon, String> {
    let (rgba, width, height) = render_tray_speed_rgba_macos(up_line, down_line);
    Icon::from_rgba(rgba, width, height).map_err(|e| e.to_string())
}

/// Renders the compact tray icon:
/// - macOS: 36x36 (`18x18pt @2x` Retina) monochrome template pixels (`set_icon_as_template(true)`).
/// - Windows/Linux: 32x32 matte `#121212` obsidian squircle badge with pure-white kinetic zigzag.
fn render_tray_rgba(running: bool) -> (Vec<u8>, u32, u32) {
    #[cfg(target_os = "macos")]
    {
        render_tray_rgba_macos(running)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let (rgba, size) = render_tray_rgba_color(running);
        (rgba, size, size)
    }
}

fn render_supersampled_rect<F>(width: usize, height: usize, sample: F) -> Vec<u8>
where
    F: Fn(f32, f32) -> (f32, f32, f32, f32),
{
    const SS: usize = 4;
    let mut rgba = vec![0u8; width * height * 4];

    for py in 0..height {
        for px in 0..width {
            let mut acc_r = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_b = 0.0f32;
            let mut acc_a = 0.0f32;

            for sy in 0..SS {
                for sx in 0..SS {
                    let x = px as f32 + (sx as f32 + 0.5) / SS as f32;
                    let y = py as f32 + (sy as f32 + 0.5) / SS as f32;
                    let (r, g, b, a) = sample(x, y);
                    acc_r += r * a;
                    acc_g += g * a;
                    acc_b += b * a;
                    acc_a += a;
                }
            }

            let inv = 1.0 / (SS * SS) as f32;
            let out_a = (acc_a * inv).clamp(0.0, 1.0);
            let off = (py * width + px) * 4;
            if out_a > 1e-4 {
                rgba[off] = ((acc_r * inv / out_a) * 255.0).round().clamp(0.0, 255.0) as u8;
                rgba[off + 1] = ((acc_g * inv / out_a) * 255.0).round().clamp(0.0, 255.0) as u8;
                rgba[off + 2] = ((acc_b * inv / out_a) * 255.0).round().clamp(0.0, 255.0) as u8;
                rgba[off + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    rgba
}

/// Exact `libraries.dev` kinetic zigzag polyline vertices:
/// `M21.3352 10.3354 L6.89079 13.3354 L18.0019 7.33536 L1.33524 9.33536 L19.3352 1.33536 L1.33524 4.33536 L9.33524 1.33536`
const LIBDEV_ZIGZAG_RAW: [(f32, f32); 7] = [
    (21.3352, 10.3354),
    (6.89079, 13.3354),
    (18.0019, 7.33536),
    (1.33524, 9.33536),
    (19.3352, 1.33536),
    (1.33524, 4.33536),
    (9.33524, 1.33536),
];

/// Pre-transformed continuous kinetic zigzag polyline with exact Euclidean rounded-cap/join distance.
#[derive(Clone, Copy)]
struct KineticZigzag {
    pts: [(f32, f32); 7],
}

impl KineticZigzag {
    fn centered(cx: f32, cy: f32, scale: f32) -> Self {
        // Bounding box of LIBDEV_ZIGZAG_RAW: x in [1.33524, 21.3352], y in [1.33536, 13.3354]
        const SRC_CX: f32 = 11.33522;
        const SRC_CY: f32 = 7.33538;
        let mut pts = [(0.0f32, 0.0f32); 7];
        for (i, &(rx, ry)) in LIBDEV_ZIGZAG_RAW.iter().enumerate() {
            pts[i] = (cx + (rx - SRC_CX) * scale, cy + (ry - SRC_CY) * scale);
        }
        Self { pts }
    }

    /// Unsigned Euclidean distance to the 6-segment polyline (taking the minimum over segments
    /// automatically yields circular rounded caps and circular rounded joins).
    #[inline]
    fn dist(&self, x: f32, y: f32) -> f32 {
        let mut best = f32::MAX;
        for w in self.pts.windows(2) {
            let d = sd_segment(x, y, w[0].0, w[0].1, w[1].0, w[1].1);
            if d < best {
                best = d;
            }
        }
        best
    }
}

#[inline]
fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let h = ((pax * bax + pay * bay) / (bax * bax + bay * bay)).clamp(0.0, 1.0);
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

/// macOS compact 36x36 (`18x18pt @2x` Retina) menu bar template icon (`rgb = 0,0,0` + smooth alpha).
/// Stopped renders a lighter kinetic zigzag stroke; running renders a bolder stroke + active dot.
#[cfg(any(target_os = "macos", test))]
fn render_tray_rgba_macos(running: bool) -> (Vec<u8>, u32, u32) {
    let size = MACOS_ICON_SIZE as usize;
    let zigzag = if running {
        KineticZigzag::centered(18.0, 16.5, 1.38)
    } else {
        KineticZigzag::centered(18.0, 18.0, 1.38)
    };
    let half_stroke = if running { 1.28 } else { 0.90 };

    let rgba = render_supersampled_rect(size, size, |x, y| {
        let on_stroke = zigzag.dist(x, y) <= half_stroke;
        let on_dot = if running {
            let dx = x - 29.5;
            let dy = y - 29.5;
            (dx * dx + dy * dy).sqrt() <= 2.95
        } else {
            false
        };
        let alpha = if on_stroke || on_dot { 1.0 } else { 0.0 };
        // macOS template images strictly use monochrome black pixels + alpha channel
        (0.0, 0.0, 0.0, alpha)
    });
    (rgba, MACOS_ICON_SIZE, MACOS_ICON_SIZE)
}

#[cfg(target_os = "macos")]
mod macos_text {
    use std::ffi::c_void;
    use std::ptr;

    type CFAllocatorRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFAttributedStringRef = *const c_void;
    type CTFontRef = *const c_void;
    type CTLineRef = *const c_void;
    type CGColorSpaceRef = *const c_void;
    type CGContextRef = *const c_void;
    type CFIndex = isize;
    type CGFloat = f64;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CG_IMAGE_ALPHA_NONE: u32 = 0;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGAffineTransform {
        a: CGFloat,
        b: CGFloat,
        c: CGFloat,
        d: CGFloat,
        tx: CGFloat,
        ty: CGFloat,
    }

    const CG_AFFINE_IDENTITY: CGAffineTransform = CGAffineTransform {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        tx: 0.0,
        ty: 0.0,
    };

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFAllocatorDefault: CFAllocatorRef;
        static kCFBooleanTrue: CFBooleanRef;
        static kCFTypeDictionaryKeyCallBacks: u8;
        static kCFTypeDictionaryValueCallBacks: u8;

        fn CFRelease(cf: CFTypeRef);
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: CFIndex,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFAttributedStringCreate(
            alloc: CFAllocatorRef,
            str_ref: CFStringRef,
            attributes: CFDictionaryRef,
        ) -> CFAttributedStringRef;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGColorSpaceCreateDeviceGray() -> CGColorSpaceRef;
        fn CGColorSpaceRelease(space: CGColorSpaceRef);
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: CGColorSpaceRef,
            bitmap_info: u32,
        ) -> CGContextRef;
        fn CGContextRelease(c: CGContextRef);
        fn CGContextSetAllowsAntialiasing(c: CGContextRef, allows: bool);
        fn CGContextSetShouldAntialias(c: CGContextRef, should: bool);
        fn CGContextSetAllowsFontSmoothing(c: CGContextRef, allows: bool);
        fn CGContextSetShouldSmoothFonts(c: CGContextRef, should: bool);
        fn CGContextSetAllowsFontSubpixelPositioning(c: CGContextRef, allows: bool);
        fn CGContextSetShouldSubpixelPositionFonts(c: CGContextRef, should: bool);
        fn CGContextSetGrayFillColor(c: CGContextRef, gray: CGFloat, alpha: CGFloat);
        fn CGContextSetTextPosition(c: CGContextRef, x: CGFloat, y: CGFloat);
        fn CGContextSetTextMatrix(c: CGContextRef, t: CGAffineTransform);
    }

    #[link(name = "CoreText", kind = "framework")]
    extern "C" {
        static kCTFontAttributeName: CFStringRef;
        static kCTForegroundColorFromContextAttributeName: CFStringRef;

        fn CTFontCreateWithName(
            name: CFStringRef,
            size: CGFloat,
            matrix: *const CGAffineTransform,
        ) -> CTFontRef;
        fn CTLineCreateWithAttributedString(attr_string: CFAttributedStringRef) -> CTLineRef;
        fn CTLineGetTypographicBounds(
            line: CTLineRef,
            ascent: *mut CGFloat,
            descent: *mut CGFloat,
            leading: *mut CGFloat,
        ) -> f64;
        fn CTLineDraw(line: CTLineRef, context: CGContextRef);
    }

    struct CfOwned(CFTypeRef);
    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    struct CgColorSpaceOwned(CGColorSpaceRef);
    impl Drop for CgColorSpaceOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CGColorSpaceRelease(self.0) };
            }
        }
    }

    struct CgContextOwned(CGContextRef);
    impl Drop for CgContextOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CGContextRelease(self.0) };
            }
        }
    }

    fn make_cf_string(s: &str) -> Option<CfOwned> {
        let ptr = unsafe {
            CFStringCreateWithBytes(
                kCFAllocatorDefault,
                s.as_ptr(),
                s.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        if ptr.is_null() {
            None
        } else {
            Some(CfOwned(ptr))
        }
    }

    fn create_mono_font(size: f64) -> Option<CfOwned> {
        for name in ["Menlo-Regular", "SFMono-Medium", "Menlo"] {
            if let Some(cf_name) = make_cf_string(name) {
                let font = unsafe { CTFontCreateWithName(cf_name.0, size, ptr::null()) };
                if !font.is_null() {
                    return Some(CfOwned(font));
                }
            }
        }
        None
    }

    pub(super) struct StackedTextLayout {
        pub width: usize,
        pub height: usize,
        pub right_edge_x: f64,
        pub font_size: f64,
        pub top_baseline_y: f64,
        pub bottom_baseline_y: f64,
    }

    /// Rasterize two right-aligned stacked monospace lines into an 8-bit grayscale coverage buffer
    /// (`width * height`, row 0 = top) using native macOS CoreGraphics + CoreText.
    pub(super) fn rasterize_stacked_lines(
        up_line: &str,
        down_line: &str,
        layout: StackedTextLayout,
    ) -> Vec<u8> {
        let mut gray = vec![0u8; layout.width * layout.height];
        let Some(font) = create_mono_font(layout.font_size) else {
            return gray;
        };

        unsafe {
            let space = CgColorSpaceOwned(CGColorSpaceCreateDeviceGray());
            if space.0.is_null() {
                return gray;
            }
            let ctx = CgContextOwned(CGBitmapContextCreate(
                gray.as_mut_ptr().cast::<c_void>(),
                layout.width,
                layout.height,
                8,
                layout.width,
                space.0,
                K_CG_IMAGE_ALPHA_NONE,
            ));
            if ctx.0.is_null() {
                return gray;
            }

            CGContextSetAllowsAntialiasing(ctx.0, true);
            CGContextSetShouldAntialias(ctx.0, true);
            CGContextSetAllowsFontSmoothing(ctx.0, true);
            CGContextSetShouldSmoothFonts(ctx.0, false);
            CGContextSetAllowsFontSubpixelPositioning(ctx.0, true);
            CGContextSetShouldSubpixelPositionFonts(ctx.0, true);
            CGContextSetGrayFillColor(ctx.0, 1.0, 1.0);
            CGContextSetTextMatrix(ctx.0, CG_AFFINE_IDENTITY);

            let keys: [*const c_void; 2] = [
                kCTFontAttributeName,
                kCTForegroundColorFromContextAttributeName,
            ];
            let values: [*const c_void; 2] = [font.0, kCFBooleanTrue];
            let attrs = CfOwned(CFDictionaryCreate(
                kCFAllocatorDefault,
                keys.as_ptr(),
                values.as_ptr(),
                2,
                ptr::addr_of!(kCFTypeDictionaryKeyCallBacks).cast::<c_void>(),
                ptr::addr_of!(kCFTypeDictionaryValueCallBacks).cast::<c_void>(),
            ));
            if attrs.0.is_null() {
                return gray;
            }

            for (text, baseline_y) in [
                (up_line, layout.top_baseline_y),
                (down_line, layout.bottom_baseline_y),
            ] {
                let Some(cf_text) = make_cf_string(text) else {
                    continue;
                };
                let attr_str =
                    CfOwned(CFAttributedStringCreate(kCFAllocatorDefault, cf_text.0, attrs.0));
                if attr_str.0.is_null() {
                    continue;
                }
                let line = CfOwned(CTLineCreateWithAttributedString(attr_str.0));
                if line.0.is_null() {
                    continue;
                }
                let mut ascent = 0.0f64;
                let mut descent = 0.0f64;
                let mut leading = 0.0f64;
                let line_width =
                    CTLineGetTypographicBounds(line.0, &mut ascent, &mut descent, &mut leading);
                let x = (layout.right_edge_x - line_width).max(38.0);
                CGContextSetTextPosition(ctx.0, x, baseline_y);
                CTLineDraw(line.0, ctx.0);
            }
            // Drop `ctx` before returning `gray` so CoreGraphics flushes all pixels.
            drop(ctx);
        }

        gray
    }
}

/// Renders the fixed-width 160x36 (`80x18pt @2x` Retina) macOS monochrome template composite:
/// - Left (`0..36`): clean bold `libraries.dev` continuous kinetic zigzag icon (no dot)
/// - Right (`40..158`): stacked 2-line right-aligned monospace speed (`{up}↑` / `{down}↓`)
#[cfg(target_os = "macos")]
pub(crate) fn render_tray_speed_rgba_macos(up_line: &str, down_line: &str) -> (Vec<u8>, u32, u32) {
    let w = MACOS_SPEED_WIDTH as usize;
    let h = MACOS_SPEED_HEIGHT as usize;

    let gray = macos_text::rasterize_stacked_lines(
        up_line,
        down_line,
        macos_text::StackedTextLayout {
            width: w,
            height: h,
            right_edge_x: 156.0,    // right-aligned anchor
            font_size: 16.5,        // 8.25pt @2x Menlo-Regular
            top_baseline_y: 20.5,   // top line baseline (CG bottom-up y)
            bottom_baseline_y: 3.5, // bottom line baseline (CG bottom-up y)
        },
    );

    let mut rgba = vec![0u8; w * h * 4];
    for (i, &cov) in gray.iter().enumerate() {
        rgba[i * 4 + 3] = cov;
    }

    // Composite 4x4 supersampled kinetic zigzag on left (0..36, centered vertically, clean bold stroke)
    let zigzag = KineticZigzag::centered(18.0, 18.0, 1.38);
    let half_stroke = 1.28;
    const SS: usize = 4;
    let inv = 1.0 / (SS * SS) as f32;
    for py in 0..h {
        for px in 0..MACOS_ICON_SIZE as usize {
            let mut acc = 0.0f32;
            for sy in 0..SS {
                for sx in 0..SS {
                    let x = px as f32 + (sx as f32 + 0.5) / SS as f32;
                    let y = py as f32 + (sy as f32 + 0.5) / SS as f32;
                    if zigzag.dist(x, y) <= half_stroke {
                        acc += 1.0;
                    }
                }
            }
            let icon_a = (acc * inv * 255.0).round().clamp(0.0, 255.0) as u8;
            if icon_a > 0 {
                let off = (py * w + px) * 4 + 3;
                rgba[off] = rgba[off].max(icon_a);
            }
        }
    }

    (rgba, MACOS_SPEED_WIDTH, MACOS_SPEED_HEIGHT)
}

#[cfg(any(not(target_os = "macos"), test))]
#[inline]
fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t.clamp(0.0, 1.0)
}

#[cfg(any(not(target_os = "macos"), test))]
#[inline]
fn lerp_rgb(c0: [f32; 3], c1: [f32; 3], t: f32) -> [f32; 3] {
    [
        lerp(c0[0], c1[0], t),
        lerp(c0[1], c1[1], t),
        lerp(c0[2], c1[2], t),
    ]
}

#[cfg(any(not(target_os = "macos"), test))]
#[inline]
fn blend_over(dst: [f32; 4], src: [f32; 4]) -> [f32; 4] {
    let sa = src[3];
    let da = dst[3];
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 1e-5 {
        return [0.0; 4];
    }
    [
        (src[0] * sa + dst[0] * da * (1.0 - sa)) / out_a,
        (src[1] * sa + dst[1] * da * (1.0 - sa)) / out_a,
        (src[2] * sa + dst[2] * da * (1.0 - sa)) / out_a,
        out_a,
    ]
}

#[cfg(any(not(target_os = "macos"), test))]
#[inline]
fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - (hx - r);
    let qy = (py - cy).abs() - (hy - r);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

/// Windows / Linux full-color tray icon: matte `#121212` obsidian squircle badge
/// carrying a crisp pure-white `libraries.dev` kinetic zigzag stroke, plus an emerald active dot
/// when running (strictly zero blue).
#[cfg(any(not(target_os = "macos"), test))]
fn render_tray_rgba_color(running: bool) -> (Vec<u8>, u32) {
    const SIZE: usize = 32;
    let zigzag = KineticZigzag::centered(16.0, 15.6, 1.02);
    let half_stroke = if running { 1.02 } else { 0.82 };

    let rgba = render_supersampled_rect(SIZE, SIZE, |x, y| {
        let mut color = [0.0f32; 4];

        // 1. Matte #121212 obsidian squircle badge (pure neutral monochrome, zero blue)
        let d_box = sd_rounded_box(x, y, 16.0, 16.0, 14.0, 14.0, 6.4);
        if d_box <= 0.0 {
            let diag_t = ((x - 2.0) + (y - 2.0)) / 56.0;
            let bg = if running {
                lerp_rgb(
                    [26.0 / 255.0, 26.0 / 255.0, 26.0 / 255.0], // #1a1a1a
                    [12.0 / 255.0, 12.0 / 255.0, 12.0 / 255.0], // #0c0c0c (centers around #121212)
                    diag_t,
                )
            } else {
                lerp_rgb(
                    [36.0 / 255.0, 36.0 / 255.0, 36.0 / 255.0], // #242424
                    [18.0 / 255.0, 18.0 / 255.0, 18.0 / 255.0], // #121212
                    diag_t,
                )
            };
            color = [bg[0], bg[1], bg[2], 1.0];

            // Crisp top inner specular rim (neutral white)
            if d_box > -1.1 {
                let top_t = ((30.0 - y) / 28.0).clamp(0.0, 1.0);
                let rim_a = lerp(0.04, 0.20, top_t);
                color = blend_over(color, [1.0, 1.0, 1.0, rim_a]);
            }

            // 2. Crisp pure-white continuous kinetic zigzag stroke
            if zigzag.dist(x, y) <= half_stroke {
                let stroke = if running {
                    [1.0, 1.0, 1.0, 1.0]
                } else {
                    [224.0 / 255.0, 224.0 / 255.0, 224.0 / 255.0, 1.0]
                };
                color = blend_over(color, stroke);
            }
        }

        // 3. Vibrant emerald status dot when running (zero blue)
        if running {
            let bx = x - 25.4;
            let by = y - 25.4;
            let d_dot = (bx * bx + by * by).sqrt();
            if d_dot <= 5.0 {
                // Matte obsidian cutout ring for crisp separation on light/dark taskbars
                color = [18.0 / 255.0, 18.0 / 255.0, 18.0 / 255.0, 1.0];
                if d_dot <= 3.5 {
                    let dot_t = ((bx + by + 7.0) / 14.0).clamp(0.0, 1.0);
                    let dot_rgb = lerp_rgb(
                        [52.0 / 255.0, 211.0 / 255.0, 153.0 / 255.0], // #34d399
                        [16.0 / 255.0, 185.0 / 255.0, 129.0 / 255.0], // #10b981
                        dot_t,
                    );
                    color = [dot_rgb[0], dot_rgb[1], dot_rgb[2], 1.0];
                }
            }
        }

        (color[0], color[1], color[2], color[3])
    });

    (rgba, SIZE as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_tray_speed_stacked_matches_reference_spec() {
        assert_eq!(format_tray_speed_stacked(0), "0.0K/s");
        assert_eq!(format_tray_speed_stacked(1), "0.1K/s");
        assert_eq!(format_tray_speed_stacked(512), "0.5K/s");
        assert_eq!(format_tray_speed_stacked(1023), "1.0K/s");
        assert_eq!(format_tray_speed_stacked(1024), "1.0K/s");

        assert_eq!(format_tray_speed_stacked(36 * 1024), "36.0K/s");
        assert_eq!(format_tray_speed_stacked(47 * 1024), "47.0K/s");
        assert_eq!(format_tray_speed_stacked(1006 * 1024), "1006.0K/s");
        assert_eq!(format_tray_speed_stacked(1024 * 1024 - 1), "1.0M/s");

        assert_eq!(
            format_tray_speed_stacked((1.4_f64 * 1024.0 * 1024.0).round() as u64),
            "1.4M/s"
        );
        assert_eq!(
            format_tray_speed_stacked((18.5_f64 * 1024.0 * 1024.0).round() as u64),
            "18.5M/s"
        );
        assert_eq!(format_tray_speed_stacked(128 * 1024 * 1024), "128.0M/s");
        assert_eq!(format_tray_speed_stacked(1024 * 1024 * 1024 - 1), "1.0G/s");

        assert_eq!(format_tray_speed_stacked(1024 * 1024 * 1024), "1.0G/s");
        assert_eq!(
            format_tray_speed_stacked((2.5_f64 * 1024.0 * 1024.0 * 1024.0).round() as u64),
            "2.5G/s"
        );

        assert_eq!(
            format_tray_speed_stacked_lines(47 * 1024, 1_468_006),
            ("47.0K/s↑".to_string(), "1.4M/s↓".to_string())
        );
        assert_eq!(
            format_tray_speed_stacked_lines(36 * 1024, 1006 * 1024),
            ("36.0K/s↑".to_string(), "1006.0K/s↓".to_string())
        );
    }

    #[test]
    fn speed_tracker_refreshes_at_500ms_cadence_and_handles_reset() {
        let mut tracker = SpeedTracker::new();
        let t0 = Instant::now();
        assert_eq!(tracker.update(t0, 1000, 2000), Some((0, 0)));
        // Under 480ms cadence: debounced
        assert_eq!(
            tracker.update(t0 + Duration::from_millis(300), 5000, 10000),
            None
        );
        // At 500ms: computes exact per-second rate (2x delta in 0.5s)
        assert_eq!(
            tracker.update(t0 + Duration::from_millis(500), 1000 + 23_552, 2000 + 734_003),
            Some((47_104, 1_468_006))
        );
        // Counter wrap / proxy restart (new bytes < previous bytes) saturates safely to 0
        assert_eq!(
            tracker.update(t0 + Duration::from_millis(1000), 100, 200),
            Some((0, 0))
        );
        tracker.reset();
        assert_eq!(tracker.current_bps(), (0, 0));
    }

    #[test]
    fn retina_tray_icons_render_distinct_states() {
        let (stopped, w1, h1) = render_tray_rgba(false);
        let (running, w2, h2) = render_tray_rgba(true);
        #[cfg(target_os = "macos")]
        {
            assert_eq!((w1, h1), (36, 36));
            assert_eq!((w2, h2), (36, 36));
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!((w1, h1), (32, 32));
            assert_eq!((w2, h2), (32, 32));
        }
        assert_eq!(stopped.len(), (w1 * h1 * 4) as usize);
        assert_eq!(running.len(), (w2 * h2 * 4) as usize);
        assert_ne!(stopped, running);
        assert!(build_tray_icon(false).is_ok());
        assert!(build_tray_icon(true).is_ok());
    }

    #[test]
    fn macos_template_icons_are_monochrome_black_with_distinct_coverage() {
        let (stopped, w1, h1) = render_tray_rgba_macos(false);
        let (running, w2, h2) = render_tray_rgba_macos(true);
        assert_eq!((w1, h1), (36, 36));
        assert_eq!((w2, h2), (36, 36));
        assert_ne!(stopped, running);

        let mut stopped_alpha_sum: u64 = 0;
        let mut running_alpha_sum: u64 = 0;
        for chunk in stopped.chunks_exact(4) {
            assert_eq!(chunk[0], 0, "template R must be 0");
            assert_eq!(chunk[1], 0, "template G must be 0");
            assert_eq!(chunk[2], 0, "template B must be 0");
            stopped_alpha_sum += u64::from(chunk[3]);
        }
        for chunk in running.chunks_exact(4) {
            assert_eq!(chunk[0], 0, "template R must be 0");
            assert_eq!(chunk[1], 0, "template G must be 0");
            assert_eq!(chunk[2], 0, "template B must be 0");
            running_alpha_sum += u64::from(chunk[3]);
        }
        // Thinner stopped zigzag should have less alpha coverage than bolder running zigzag + dot
        assert!(stopped_alpha_sum > 18_000);
        assert!(running_alpha_sum > stopped_alpha_sum);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_stacked_speed_icon_renders_valid_template_and_survives_1000_iterations() {
        let (a, w, h) = render_tray_speed_rgba_macos("47.0K/s↑", "1.4M/s↓");
        let (b, w2, h2) = render_tray_speed_rgba_macos("36.0K/s↑", "1006.0K/s↓");
        assert_eq!((w, h), (160, 36));
        assert_eq!((w2, h2), (160, 36));
        assert_eq!(a.len(), (160 * 36 * 4) as usize);
        assert_ne!(a, b);

        // Verify strictly monochrome black template RGBA + real ink in both left icon & right text regions
        let mut left_alpha: u64 = 0;
        let mut right_top_alpha: u64 = 0;
        let mut right_bottom_alpha: u64 = 0;
        for py in 0..h as usize {
            for px in 0..w as usize {
                let off = (py * w as usize + px) * 4;
                assert_eq!(a[off], 0);
                assert_eq!(a[off + 1], 0);
                assert_eq!(a[off + 2], 0);
                let alpha = u64::from(a[off + 3]);
                if px < 36 {
                    left_alpha += alpha;
                } else if py < (h as usize) / 2 {
                    right_top_alpha += alpha;
                } else {
                    right_bottom_alpha += alpha;
                }
            }
        }
        assert!(left_alpha > 20_000, "left zigzag icon should have crisp ink");
        assert!(
            right_top_alpha > 10_000,
            "top speed line should render visible glyphs"
        );
        assert!(
            right_bottom_alpha > 10_000,
            "bottom speed line should render visible glyphs"
        );
        assert!(build_tray_speed_icon_macos("47.0K/s↑", "1.4M/s↓").is_ok());

        // Stress loop to verify zero CoreFoundation crashes/leaks across 1000 renders
        for i in 0..1000u64 {
            let (up, down) = format_tray_speed_stacked_lines(i * 1024, i * 16_384);
            let (rgba, rw, rh) = render_tray_speed_rgba_macos(&up, &down);
            assert_eq!((rw, rh), (160, 36));
            assert_eq!(rgba.len(), 160 * 36 * 4);
        }
    }

    #[test]
    fn color_tray_icons_render_distinct_states_with_zero_blue() {
        let (stopped, s1) = render_tray_rgba_color(false);
        let (running, s2) = render_tray_rgba_color(true);
        assert_eq!(s1, 32);
        assert_eq!(s2, 32);
        assert_ne!(stopped, running);

        // Verify zero blue-dominant pixels in either state (matte obsidian + white + emerald only)
        for (label, buf) in [("stopped", &stopped), ("running", &running)] {
            for px in buf.chunks_exact(4) {
                if px[3] > 16 {
                    assert!(
                        !(px[2] > px[0].saturating_add(8) && px[2] > px[1].saturating_add(8)),
                        "{label} tray pixel must not be blue-dominant: rgba={px:?}"
                    );
                }
            }
        }
    }
}
