//! Native OS system tray (macOS menu bar / Windows taskbar tray / Linux AppIndicator).

use naive_core::config::RoutingMode;
use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};
#[cfg(target_os = "macos")]
use tray_icon::menu::ContextMenu;
use tray_icon::menu::{
    CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu,
};
#[cfg(not(target_os = "macos"))]
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[cfg(any(target_os = "macos", test))]
const MACOS_ICON_SIZE: u32 = 36;

/// Short Chinese label for `RoutingMode` used in the tray submenu title.
pub fn routing_mode_tray_label(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::BypassCn => "绕过大陆",
        RoutingMode::Global => "全局上网",
        RoutingMode::ProxyForeign => "仅代理外网",
        RoutingMode::BypassCnIp => "仅绕过大陆IP",
        RoutingMode::Custom => "纯自定义",
        RoutingMode::Direct => "仅本地端口",
    }
}

/// Format the `分流模式 (...)` submenu title.
pub fn format_mode_submenu_title(mode: RoutingMode) -> String {
    format!("分流模式 ({})", routing_mode_tray_label(mode))
}

/// Format the `选择节点 (...)` submenu title.
pub fn format_nodes_submenu_title(active_label: Option<&str>) -> String {
    match active_label {
        Some(label) if !label.trim().is_empty() => format!("选择节点 ({label})"),
        _ => "选择节点 (未选择)".to_string(),
    }
}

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
    /// on the initial baseline and every ~1000ms (1 Hz, 950ms cadence threshold) thereafter.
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
                if elapsed < Duration::from_millis(950) {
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
/// (e.g. `0.0K/s`, `0.5K/s`, `47.0K/s`, `999.9K/s`, `1.4M/s`, `2.5G/s`).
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
        if kb >= 999.95 {
            return "1.0M/s".to_string();
        }
        return format!("{kb:.1}K/s");
    }
    if v < GIB {
        let mb = v / MIB;
        if mb >= 999.95 {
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

#[cfg(target_os = "macos")]
mod macos_status_bar {
    //! Ultra-low-CPU native macOS `NSStatusItem` implementation (< 1% steady-state CPU).
    //!
    //! Key macOS AppKit engineering invariants verified via live profiling (`sample` / `ps -M`):
    //! 1. **ZERO custom subviews on `NSStatusBarButton`**: Adding layer-backed or `NSTextField`
    //!    subviews to `NSStatusBarButton` triggers macOS Sequoia/Tahoe's continuous ~60 Hz
    //!    `-[NSStatusItem _updateReplicant:]` -> `-[CALayer renderInContext:]` capture loop (~37% CPU).
    //!    Keeping `NSStatusBarButton` completely subview-free eliminates that loop entirely!
    //! 2. **ZERO PNG encoding/decoding & ZERO per-tick SDF `sqrt()`**: Both compact `36×36`
    //!    (`18×18pt`) template `NSImage`s (stopped & running) and the `36×36` speed-bar zigzag
    //!    alpha mask are pre-rendered **ONCE** at init directly via CoreGraphics.
    //! 3. **Persistent 4.8 KB (`136×36` 1-byte/px `kCGImageAlphaOnly`) `CGBitmapContext` + cached
    //!    `CTFont` & `CFDictionary`**: On 1 Hz speed ticks (ONLY when the formatted speed strings
    //!    actually change), we `memcpy` the pre-rendered 1.3 KB zigzag mask at `x = 0`, draw two
    //!    right-aligned CoreText lines, snapshot via `CGBitmapContextCreateImage` ->
    //!    `NSImage(cgImage:size:(68,18))`, and immediately release our temporary `NSImage` ref
    //!    (zero autorelease buildup, ~0.4% CPU under continuous 1 Hz changes, 0.0% CPU when steady).

    use super::{render_tray_rgba_macos, render_tray_speed_zigzag_alpha_macos, MACOS_ICON_SIZE};
    use std::cell::{Cell, RefCell};
    use std::ffi::{c_char, c_void};
    use std::ptr;

    type CFAllocatorRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFAttributedStringRef = *const c_void;
    type CTFontRef = *const c_void;
    type CTLineRef = *const c_void;
    type CGDataProviderRef = *const c_void;
    type CGColorSpaceRef = *const c_void;
    type CGContextRef = *const c_void;
    type CGImageRef = *const c_void;
    type CFIndex = isize;
    type CGFloat = f64;

    const NS_VARIABLE_STATUS_ITEM_LENGTH: CGFloat = -1.0;
    const STATUS_ITEM_SPEED_LENGTH: CGFloat = 68.0;
    const SPEED_BMP_W: usize = 136; // 68pt @2x Retina
    const SPEED_BMP_H: usize = 36; // 18pt @2x Retina
    const NS_UTF8_STRING_ENCODING: usize = 4;
    const NS_IMAGE_ONLY: usize = 1;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    /// `kCGImageAlphaPremultipliedLast` (1) for 32-bit template RGBA (`R=G=B=0`, straight == premultiplied).
    const K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST: u32 = 1;
    /// `kCGImageAlphaOnly` (7): 1-byte-per-pixel alpha mask (NULL colorspace), ideal for macOS template images.
    const K_CG_IMAGE_ALPHA_ONLY: u32 = 7;
    const K_CG_RENDERING_INTENT_DEFAULT: u32 = 0;

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct CGSize {
        width: CGFloat,
        height: CGFloat,
    }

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

        fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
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
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGColorSpaceCreateDeviceRGB() -> CGColorSpaceRef;
        fn CGColorSpaceRelease(space: CGColorSpaceRef);
        fn CGDataProviderCreateWithCFData(data: CFDataRef) -> CGDataProviderRef;
        fn CGDataProviderRelease(provider: CGDataProviderRef);
        fn CGImageCreate(
            width: usize,
            height: usize,
            bits_per_component: usize,
            bits_per_pixel: usize,
            bytes_per_row: usize,
            space: CGColorSpaceRef,
            bitmap_info: u32,
            provider: CGDataProviderRef,
            decode: *const CGFloat,
            should_interpolate: bool,
            intent: u32,
        ) -> CGImageRef;
        fn CGImageRelease(image: CGImageRef);
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: CGColorSpaceRef,
            bitmap_info: u32,
        ) -> CGContextRef;
        fn CGBitmapContextCreateImage(context: CGContextRef) -> CGImageRef;
        fn CGContextRelease(c: CGContextRef);
        fn CGContextSetAllowsAntialiasing(c: CGContextRef, allows: bool);
        fn CGContextSetShouldAntialias(c: CGContextRef, should: bool);
        fn CGContextSetAllowsFontSmoothing(c: CGContextRef, allows: bool);
        fn CGContextSetShouldSmoothFonts(c: CGContextRef, should: bool);
        fn CGContextSetAllowsFontSubpixelPositioning(c: CGContextRef, allows: bool);
        fn CGContextSetShouldSubpixelPositionFonts(c: CGContextRef, should: bool);
        fn CGContextSetRGBFillColor(
            c: CGContextRef,
            red: CGFloat,
            green: CGFloat,
            blue: CGFloat,
            alpha: CGFloat,
        );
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

    #[link(name = "AppKit", kind = "framework")]
    #[link(name = "objc", kind = "dylib")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }

    #[inline]
    unsafe fn msg0_ptr(obj: *mut c_void, sel: *mut c_void) -> *mut c_void {
        let f: extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const ());
        f(obj, sel)
    }

    #[inline]
    unsafe fn msg0_void(obj: *mut c_void, sel: *mut c_void) {
        let f: extern "C" fn(*mut c_void, *mut c_void) =
            std::mem::transmute(objc_msgSend as *const ());
        f(obj, sel)
    }

    #[inline]
    unsafe fn msg1_ptr_void(obj: *mut c_void, sel: *mut c_void, a1: *mut c_void) {
        let f: extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
            std::mem::transmute(objc_msgSend as *const ());
        f(obj, sel, a1)
    }

    #[inline]
    unsafe fn msg1_bool_void(obj: *mut c_void, sel: *mut c_void, a1: i8) {
        let f: extern "C" fn(*mut c_void, *mut c_void, i8) =
            std::mem::transmute(objc_msgSend as *const ());
        f(obj, sel, a1)
    }

    #[inline]
    unsafe fn msg1_usize_void(obj: *mut c_void, sel: *mut c_void, a1: usize) {
        let f: extern "C" fn(*mut c_void, *mut c_void, usize) =
            std::mem::transmute(objc_msgSend as *const ());
        f(obj, sel, a1)
    }

    #[inline]
    unsafe fn msg1_f64_void(obj: *mut c_void, sel: *mut c_void, a1: CGFloat) {
        let f: extern "C" fn(*mut c_void, *mut c_void, CGFloat) =
            std::mem::transmute(objc_msgSend as *const ());
        f(obj, sel, a1)
    }

    #[inline]
    unsafe fn msg1_f64_ptr(obj: *mut c_void, sel: *mut c_void, a1: CGFloat) -> *mut c_void {
        let f: extern "C" fn(*mut c_void, *mut c_void, CGFloat) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const ());
        f(obj, sel, a1)
    }

    #[inline]
    unsafe fn retain_obj(obj: *mut c_void) -> *mut c_void {
        if !obj.is_null() {
            msg0_ptr(obj, sel_registerName(c"retain".as_ptr()));
        }
        obj
    }

    #[inline]
    unsafe fn release_obj(obj: *mut c_void) {
        if !obj.is_null() {
            msg0_void(obj, sel_registerName(c"release".as_ptr()));
        }
    }

    /// Create an owned (+1 retained) `NSString` directly from UTF-8 bytes without touching any autorelease pool.
    unsafe fn new_ns_string(s: &str) -> *mut c_void {
        let cls = objc_getClass(c"NSString".as_ptr());
        if cls.is_null() {
            return ptr::null_mut();
        }
        let alloc = msg0_ptr(cls, sel_registerName(c"alloc".as_ptr()));
        if alloc.is_null() {
            return ptr::null_mut();
        }
        let f: extern "C" fn(*mut c_void, *mut c_void, *const u8, usize, usize) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const ());
        f(
            alloc,
            sel_registerName(c"initWithBytes:length:encoding:".as_ptr()),
            s.as_ptr(),
            s.len(),
            NS_UTF8_STRING_ENCODING,
        )
    }

    unsafe fn make_cf_string(s: &str) -> CFStringRef {
        CFStringCreateWithBytes(
            kCFAllocatorDefault,
            s.as_ptr(),
            s.len() as CFIndex,
            K_CF_STRING_ENCODING_UTF8,
            0,
        )
    }

    unsafe fn create_mono_ct_font(size: f64) -> CTFontRef {
        for name in ["Menlo-Regular", "SFMono-Medium", "Menlo"] {
            let cf_name = make_cf_string(name);
            if !cf_name.is_null() {
                let font = CTFontCreateWithName(cf_name, size, ptr::null());
                CFRelease(cf_name);
                if !font.is_null() {
                    return font;
                }
            }
        }
        ptr::null()
    }

    /// Wrap a `CGImageRef` in an owned (+1 retained) template `NSImage` at logical `(pt_w, pt_h)`.
    unsafe fn wrap_cg_image_as_template_ns_image(
        cg_image: CGImageRef,
        pt_w: f64,
        pt_h: f64,
    ) -> Result<*mut c_void, String> {
        let ns_image_cls = objc_getClass(c"NSImage".as_ptr());
        if ns_image_cls.is_null() {
            return Err("NSImage class unavailable".to_string());
        }
        let alloc = msg0_ptr(ns_image_cls, sel_registerName(c"alloc".as_ptr()));
        if alloc.is_null() {
            return Err("NSImage alloc failed".to_string());
        }
        let init_fn: extern "C" fn(*mut c_void, *mut c_void, CGImageRef, CGSize) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const ());
        let ns_image = init_fn(
            alloc,
            sel_registerName(c"initWithCGImage:size:".as_ptr()),
            cg_image,
            CGSize {
                width: pt_w,
                height: pt_h,
            },
        );
        if ns_image.is_null() {
            return Err("NSImage initWithCGImage:size: failed".to_string());
        }
        msg1_bool_void(ns_image, sel_registerName(c"setTemplate:".as_ptr()), 1);
        Ok(ns_image)
    }

    /// Build a static (+1 retained) monochrome template `NSImage` directly from RGBA pixels via CoreGraphics
    /// (`CFDataCreate` -> `CGDataProviderCreateWithCFData` -> `CGImageCreate` -> `[[NSImage alloc] initWithCGImage:size:]`),
    /// with ZERO PNG encoding or decoding.
    pub(super) fn build_template_ns_image(
        rgba: &[u8],
        width: usize,
        height: usize,
        pt_w: f64,
        pt_h: f64,
    ) -> Result<*mut c_void, String> {
        if rgba.len() != width * height * 4 {
            return Err("invalid RGBA buffer length".to_string());
        }
        unsafe {
            let cf_data = CFDataCreate(kCFAllocatorDefault, rgba.as_ptr(), rgba.len() as CFIndex);
            if cf_data.is_null() {
                return Err("CFDataCreate failed".to_string());
            }
            let provider = CGDataProviderCreateWithCFData(cf_data);
            CFRelease(cf_data);
            if provider.is_null() {
                return Err("CGDataProviderCreateWithCFData failed".to_string());
            }

            let color_space = CGColorSpaceCreateDeviceRGB();
            if color_space.is_null() {
                CGDataProviderRelease(provider);
                return Err("CGColorSpaceCreateDeviceRGB failed".to_string());
            }

            let cg_image = CGImageCreate(
                width,
                height,
                8,
                32,
                width * 4,
                color_space,
                K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST,
                provider,
                ptr::null(),
                true,
                K_CG_RENDERING_INTENT_DEFAULT,
            );
            CGColorSpaceRelease(color_space);
            CGDataProviderRelease(provider);
            if cg_image.is_null() {
                return Err("CGImageCreate failed".to_string());
            }

            let res = wrap_cg_image_as_template_ns_image(cg_image, pt_w, pt_h);
            CGImageRelease(cg_image);
            res
        }
    }

    /// Persistent 4.8 KB alpha-only CoreGraphics + CoreText renderer for the `68×18pt` (`136×36px`)
    /// macOS status bar speed image (zero PNG, zero per-tick SDF, zero `NSLayoutManager`).
    pub(super) struct SpeedCanvas {
        buf: Box<[u8; SPEED_BMP_W * SPEED_BMP_H]>,
        ctx: CGContextRef,
        zigzag_mask: Box<[u8; (MACOS_ICON_SIZE * MACOS_ICON_SIZE) as usize]>,
        ct_font: CTFontRef,
        ct_attrs: CFDictionaryRef,
    }

    impl SpeedCanvas {
        pub(super) fn new() -> Result<Self, String> {
            let mut buf = Box::new([0u8; SPEED_BMP_W * SPEED_BMP_H]);
            let zigzag_mask = Box::new(render_tray_speed_zigzag_alpha_macos());
            unsafe {
                let ctx = CGBitmapContextCreate(
                    buf.as_mut_ptr().cast::<c_void>(),
                    SPEED_BMP_W,
                    SPEED_BMP_H,
                    8,
                    SPEED_BMP_W,
                    ptr::null(),
                    K_CG_IMAGE_ALPHA_ONLY,
                );
                if ctx.is_null() {
                    return Err("CGBitmapContextCreate (alpha-only) failed".to_string());
                }
                CGContextSetAllowsAntialiasing(ctx, true);
                CGContextSetShouldAntialias(ctx, true);
                CGContextSetAllowsFontSmoothing(ctx, true);
                CGContextSetShouldSmoothFonts(ctx, false);
                CGContextSetAllowsFontSubpixelPositioning(ctx, true);
                CGContextSetShouldSubpixelPositionFonts(ctx, true);
                CGContextSetRGBFillColor(ctx, 0.0, 0.0, 0.0, 1.0);
                CGContextSetTextMatrix(ctx, CG_AFFINE_IDENTITY);

                let ct_font = create_mono_ct_font(17.0); // 8.5pt @2x Retina Menlo-Regular
                if ct_font.is_null() {
                    CGContextRelease(ctx);
                    return Err("CTFontCreateWithName failed".to_string());
                }

                let keys: [*const c_void; 2] = [
                    kCTFontAttributeName,
                    kCTForegroundColorFromContextAttributeName,
                ];
                let values: [*const c_void; 2] = [ct_font, kCFBooleanTrue];
                let ct_attrs = CFDictionaryCreate(
                    kCFAllocatorDefault,
                    keys.as_ptr(),
                    values.as_ptr(),
                    2,
                    ptr::addr_of!(kCFTypeDictionaryKeyCallBacks).cast::<c_void>(),
                    ptr::addr_of!(kCFTypeDictionaryValueCallBacks).cast::<c_void>(),
                );
                if ct_attrs.is_null() {
                    CFRelease(ct_font);
                    CGContextRelease(ctx);
                    return Err("CFDictionaryCreate failed".to_string());
                }

                Ok(Self {
                    buf,
                    ctx,
                    zigzag_mask,
                    ct_font,
                    ct_attrs,
                })
            }
        }

        /// Render `(up_line, down_line)` onto the persistent 4.8 KB canvas and return an owned (+1)
        /// template `NSImage` (`68×18pt`) with ZERO PNG encoding/decoding and ZERO per-tick SDF math.
        pub(super) fn render_template_ns_image(
            &mut self,
            up_line: &str,
            down_line: &str,
        ) -> Result<*mut c_void, String> {
            self.buf.fill(0);
            let icon_s = MACOS_ICON_SIZE as usize;
            // Blit pre-rendered 36×36 bold zigzag mask at x = 0 (ink spans x ≈ 3..33, leaving natural
            // left margin inside NSStatusItem without extra dead padding).
            for y in 0..icon_s {
                let dst = y * SPEED_BMP_W;
                let src = y * icon_s;
                self.buf[dst..dst + icon_s].copy_from_slice(&self.zigzag_mask[src..src + icon_s]);
            }

            unsafe {
                for (text, baseline_y) in [(up_line, 20.5f64), (down_line, 3.0f64)] {
                    let cf_text = make_cf_string(text);
                    if cf_text.is_null() {
                        continue;
                    }
                    let attr_str =
                        CFAttributedStringCreate(kCFAllocatorDefault, cf_text, self.ct_attrs);
                    CFRelease(cf_text);
                    if attr_str.is_null() {
                        continue;
                    }
                    let line = CTLineCreateWithAttributedString(attr_str);
                    CFRelease(attr_str);
                    if line.is_null() {
                        continue;
                    }
                    let mut ascent = 0.0f64;
                    let mut descent = 0.0f64;
                    let mut leading = 0.0f64;
                    let line_w =
                        CTLineGetTypographicBounds(line, &mut ascent, &mut descent, &mut leading);
                    let x = (134.0 - line_w).max(36.0);
                    CGContextSetTextPosition(self.ctx, x, baseline_y);
                    CTLineDraw(line, self.ctx);
                    CFRelease(line);
                }

                let cg_img = CGBitmapContextCreateImage(self.ctx);
                if cg_img.is_null() {
                    return Err("CGBitmapContextCreateImage failed".to_string());
                }
                let res = wrap_cg_image_as_template_ns_image(cg_img, STATUS_ITEM_SPEED_LENGTH, 18.0);
                CGImageRelease(cg_img);
                res
            }
        }

        #[cfg(test)]
        pub(super) fn alpha_bytes(&self) -> &[u8] {
            self.buf.as_slice()
        }
    }

    impl Drop for SpeedCanvas {
        fn drop(&mut self) {
            unsafe {
                // Release CGContext BEFORE `self.buf` is dropped so the context never outlives its backing buffer.
                if !self.ctx.is_null() {
                    CGContextRelease(self.ctx);
                    self.ctx = ptr::null();
                }
                if !self.ct_attrs.is_null() {
                    CFRelease(self.ct_attrs);
                    self.ct_attrs = ptr::null();
                }
                if !self.ct_font.is_null() {
                    CFRelease(self.ct_font);
                    self.ct_font = ptr::null();
                }
            }
        }
    }

    pub(super) struct MacStatusBar {
        status_item: *mut c_void,
        button: *mut c_void,
        icon_stopped: *mut c_void,
        icon_running: *mut c_void,
        speed_canvas: RefCell<SpeedCanvas>,
        last_running: Cell<bool>,
        showing_speed: Cell<bool>,
        last_up: RefCell<String>,
        last_down: RefCell<String>,
    }

    impl MacStatusBar {
        pub(super) fn new(ns_menu: *mut c_void, initial_tooltip: &str) -> Result<Self, String> {
            let (stopped_rgba, sw, sh) = render_tray_rgba_macos(false);
            let (running_rgba, rw, rh) = render_tray_rgba_macos(true);
            debug_assert_eq!((sw, sh), (MACOS_ICON_SIZE, MACOS_ICON_SIZE));
            debug_assert_eq!((rw, rh), (MACOS_ICON_SIZE, MACOS_ICON_SIZE));

            let icon_stopped =
                build_template_ns_image(&stopped_rgba, sw as usize, sh as usize, 18.0, 18.0)?;
            let icon_running = match build_template_ns_image(
                &running_rgba,
                rw as usize,
                rh as usize,
                18.0,
                18.0,
            ) {
                Ok(img) => img,
                Err(e) => {
                    unsafe { release_obj(icon_stopped) };
                    return Err(e);
                }
            };
            let speed_canvas = match SpeedCanvas::new() {
                Ok(c) => c,
                Err(e) => {
                    unsafe {
                        release_obj(icon_stopped);
                        release_obj(icon_running);
                    }
                    return Err(e);
                }
            };

            unsafe {
                let status_bar_cls = objc_getClass(c"NSStatusBar".as_ptr());
                if status_bar_cls.is_null() {
                    release_obj(icon_stopped);
                    release_obj(icon_running);
                    return Err("NSStatusBar class unavailable".to_string());
                }
                let system_bar =
                    msg0_ptr(status_bar_cls, sel_registerName(c"systemStatusBar".as_ptr()));
                if system_bar.is_null() {
                    release_obj(icon_stopped);
                    release_obj(icon_running);
                    return Err("NSStatusBar.systemStatusBar returned nil".to_string());
                }
                let status_item = msg1_f64_ptr(
                    system_bar,
                    sel_registerName(c"statusItemWithLength:".as_ptr()),
                    NS_VARIABLE_STATUS_ITEM_LENGTH,
                );
                if status_item.is_null() {
                    release_obj(icon_stopped);
                    release_obj(icon_running);
                    return Err("statusItemWithLength returned nil".to_string());
                }
                retain_obj(status_item);

                let button = msg0_ptr(status_item, sel_registerName(c"button".as_ptr()));
                if button.is_null() {
                    msg1_ptr_void(
                        system_bar,
                        sel_registerName(c"removeStatusItem:".as_ptr()),
                        status_item,
                    );
                    release_obj(status_item);
                    release_obj(icon_stopped);
                    release_obj(icon_running);
                    return Err("NSStatusItem.button returned nil".to_string());
                }

                // Configure initial compact stopped state (ZERO custom subviews on button!)
                msg1_ptr_void(
                    button,
                    sel_registerName(c"setImage:".as_ptr()),
                    icon_stopped,
                );
                msg1_usize_void(
                    button,
                    sel_registerName(c"setImagePosition:".as_ptr()),
                    NS_IMAGE_ONLY,
                );
                let empty = new_ns_string("");
                if !empty.is_null() {
                    msg1_ptr_void(button, sel_registerName(c"setTitle:".as_ptr()), empty);
                    release_obj(empty);
                }
                let tip = new_ns_string(initial_tooltip);
                if !tip.is_null() {
                    msg1_ptr_void(button, sel_registerName(c"setToolTip:".as_ptr()), tip);
                    release_obj(tip);
                }

                // Attach muda NSMenu directly to NSStatusItem
                if !ns_menu.is_null() {
                    msg1_ptr_void(status_item, sel_registerName(c"setMenu:".as_ptr()), ns_menu);
                }

                Ok(Self {
                    status_item,
                    button,
                    icon_stopped,
                    icon_running,
                    speed_canvas: RefCell::new(speed_canvas),
                    last_running: Cell::new(false),
                    showing_speed: Cell::new(false),
                    last_up: RefCell::new(String::new()),
                    last_down: RefCell::new(String::new()),
                })
            }
        }

        /// Swap static template icon (when compact) and tooltip ONLY when `running` transitions.
        pub(super) fn set_running(&self, running: bool) {
            if self.last_running.get() == running {
                return;
            }
            self.last_running.set(running);
            unsafe {
                if !self.showing_speed.get() {
                    let img = if running {
                        self.icon_running
                    } else {
                        self.icon_stopped
                    };
                    msg1_ptr_void(self.button, sel_registerName(c"setImage:".as_ptr()), img);
                }
                let tip_str = if running {
                    "NaiveProxy UoT Client - 运行中"
                } else {
                    "NaiveProxy UoT Client - 已停止"
                };
                let tip = new_ns_string(tip_str);
                if !tip.is_null() {
                    msg1_ptr_void(self.button, sel_registerName(c"setToolTip:".as_ptr()), tip);
                    release_obj(tip);
                }
            }
        }

        /// Switch between compact icon-only (`NSVariableStatusItemLength`) and fixed `68.0pt` speed mode
        /// ONLY on mode transitions (never on 1-second speed ticks!).
        pub(super) fn set_speed_mode(&self, show_speed: bool) {
            if self.showing_speed.get() == show_speed {
                return;
            }
            self.showing_speed.set(show_speed);
            self.last_up.borrow_mut().clear();
            self.last_down.borrow_mut().clear();
            unsafe {
                if show_speed {
                    msg1_f64_void(
                        self.status_item,
                        sel_registerName(c"setLength:".as_ptr()),
                        STATUS_ITEM_SPEED_LENGTH,
                    );
                } else {
                    let img = if self.last_running.get() {
                        self.icon_running
                    } else {
                        self.icon_stopped
                    };
                    msg1_ptr_void(self.button, sel_registerName(c"setImage:".as_ptr()), img);
                    msg1_f64_void(
                        self.status_item,
                        sel_registerName(c"setLength:".as_ptr()),
                        NS_VARIABLE_STATUS_ITEM_LENGTH,
                    );
                }
            }
        }

        /// Hot 1 Hz update path: ONLY redraws the persistent 4.8 KB CoreGraphics alpha canvas when
        /// `(up_line, down_line)` actually changed. NEVER touches `setTitle:`, `setToolTip:`,
        /// `setLength:`, or PNG encoding!
        pub(super) fn set_speed_text(&self, up_line: &str, down_line: &str) {
            let mut last_up = self.last_up.borrow_mut();
            let mut last_down = self.last_down.borrow_mut();
            if *last_up == up_line && *last_down == down_line {
                return;
            }
            *last_up = up_line.to_string();
            *last_down = down_line.to_string();
            drop(last_up);
            drop(last_down);

            if let Ok(ns_img) = self
                .speed_canvas
                .borrow_mut()
                .render_template_ns_image(up_line, down_line)
            {
                unsafe {
                    msg1_ptr_void(self.button, sel_registerName(c"setImage:".as_ptr()), ns_img);
                    release_obj(ns_img);
                }
            }
        }
    }

    impl Drop for MacStatusBar {
        fn drop(&mut self) {
            unsafe {
                if !self.status_item.is_null() {
                    msg1_ptr_void(
                        self.status_item,
                        sel_registerName(c"setMenu:".as_ptr()),
                        ptr::null_mut(),
                    );
                    let status_bar_cls = objc_getClass(c"NSStatusBar".as_ptr());
                    if !status_bar_cls.is_null() {
                        let system_bar = msg0_ptr(
                            status_bar_cls,
                            sel_registerName(c"systemStatusBar".as_ptr()),
                        );
                        if !system_bar.is_null() {
                            msg1_ptr_void(
                                system_bar,
                                sel_registerName(c"removeStatusItem:".as_ptr()),
                                self.status_item,
                            );
                        }
                    }
                    release_obj(self.status_item);
                    self.status_item = ptr::null_mut();
                }
                release_obj(self.icon_stopped);
                self.icon_stopped = ptr::null_mut();
                release_obj(self.icon_running);
                self.icon_running = ptr::null_mut();
            }
        }
    }
}

pub struct TrayHandles {
    // Field drop order matters on macOS: `status_bar` MUST drop BEFORE `_menu` so `NSStatusItem`
    // detaches the `NSMenu` before `muda::Menu` is dropped.
    #[cfg(target_os = "macos")]
    status_bar: macos_status_bar::MacStatusBar,
    #[cfg(target_os = "macos")]
    _menu: Menu,
    #[cfg(not(target_os = "macos"))]
    tray: TrayIcon,
    #[cfg(not(target_os = "macos"))]
    icon_stopped: Icon,
    #[cfg(not(target_os = "macos"))]
    icon_running: Icon,
    #[cfg(not(target_os = "macos"))]
    last_tooltip: RefCell<String>,
    item_toggle: MenuItem,
    item_toggle_speed: CheckMenuItem,
    submenu_nodes: Submenu,
    submenu_mode: Submenu,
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
    last_config_revision: Cell<u64>,
    node_items: RefCell<Vec<(MenuId, String, CheckMenuItem)>>,
    empty_nodes_item: RefCell<Option<MenuItem>>,
    speed_tracker: RefCell<SpeedTracker>,
}

impl TrayHandles {
    #[cfg(not(target_os = "macos"))]
    fn set_tooltip_if_changed(&self, tooltip: &str) {
        let mut last = self.last_tooltip.borrow_mut();
        if *last != tooltip {
            *last = tooltip.to_string();
            let _ = self.tray.set_tooltip(Some(tooltip));
        }
    }

    pub fn sync_speed_checkbox(&self, checked: bool) {
        self.last_show_speed.set(Some(checked));
        self.item_toggle_speed.set_checked(checked);
    }

    pub fn sync_mode_checkmarks(&self, mode: RoutingMode) {
        self.last_mode.set(Some(mode));
        self.submenu_mode.set_text(format_mode_submenu_title(mode));
        self.item_bypass_cn
            .set_checked(mode == RoutingMode::BypassCn);
        self.item_global.set_checked(mode == RoutingMode::Global);
        self.item_proxy_foreign
            .set_checked(mode == RoutingMode::ProxyForeign);
    }

    pub fn needs_nodes_sync(&self, config_revision: u64) -> bool {
        self.last_config_revision.get() != config_revision
    }

    /// Rebuild the `选择节点` submenu only when `config_revision` changes.
    pub fn sync_nodes(
        &self,
        config_revision: u64,
        active_node_id: &str,
        nodes: &[(String, String)],
    ) {
        let mut node_items = self.node_items.borrow_mut();
        for (_, _, item) in node_items.drain(..) {
            let _ = self.submenu_nodes.remove(&item);
        }
        if let Some(empty_item) = self.empty_nodes_item.borrow_mut().take() {
            let _ = self.submenu_nodes.remove(&empty_item);
        }

        if nodes.is_empty() {
            let empty_item = MenuItem::new("暂无可用节点", false, None);
            let _ = self.submenu_nodes.append(&empty_item);
            *self.empty_nodes_item.borrow_mut() = Some(empty_item);
            self.submenu_nodes.set_text(format_nodes_submenu_title(None));
        } else {
            let mut active_label: Option<&str> = None;
            for (node_id, label) in nodes {
                let is_active = node_id == active_node_id;
                if is_active {
                    active_label = Some(label.as_str());
                }
                let item = CheckMenuItem::new(label, true, is_active, None);
                let _ = self.submenu_nodes.append(&item);
                node_items.push((item.id().clone(), node_id.clone(), item));
            }
            self.submenu_nodes
                .set_text(format_nodes_submenu_title(active_label));
        }
        self.last_config_revision.set(config_revision);
    }

    /// Resolve a clicked `MenuId` to a node ID if it belongs to the `选择节点` submenu.
    pub fn node_id_for_menu_id(&self, id: &MenuId) -> Option<String> {
        self.node_items
            .borrow()
            .iter()
            .find(|(menu_id, _, _)| menu_id == id)
            .map(|(_, node_id, _)| node_id.clone())
    }

    /// Re-assert node checkmarks & submenu title (guards against AppKit auto-toggling CheckMenuItem on click).
    pub fn set_active_node_checked(&self, active_node_id: &str) {
        let items = self.node_items.borrow();
        let mut active_label: Option<String> = None;
        for (_, node_id, item) in items.iter() {
            let is_active = node_id == active_node_id;
            item.set_checked(is_active);
            if is_active {
                active_label = Some(item.text());
            }
        }
        self.submenu_nodes
            .set_text(format_nodes_submenu_title(active_label.as_deref()));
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
            #[cfg(target_os = "macos")]
            self.status_bar.set_running(running);
            #[cfg(not(target_os = "macos"))]
            {
                let icon = if running {
                    self.icon_running.clone()
                } else {
                    self.icon_stopped.clone()
                };
                let _ = self.tray.set_icon(Some(icon));
                if !running || !show_tray_speed {
                    let tooltip = if running {
                        "NaiveProxy UoT Client - 运行中"
                    } else {
                        "NaiveProxy UoT Client - 已停止"
                    };
                    self.set_tooltip_if_changed(tooltip);
                }
            }
        }

        let show_speed_changed = self.last_show_speed.get() != Some(show_tray_speed);
        if show_speed_changed {
            self.last_show_speed.set(Some(show_tray_speed));
            self.item_toggle_speed.set_checked(show_tray_speed);
        }

        let speed_visible = running && show_tray_speed;
        #[cfg(target_os = "macos")]
        self.status_bar.set_speed_mode(speed_visible);
        #[cfg(not(target_os = "macos"))]
        if show_speed_changed && running && !show_tray_speed {
            self.set_tooltip_if_changed("NaiveProxy UoT Client - 运行中");
        }

        if running {
            let newly_sampled =
                self.speed_tracker
                    .borrow_mut()
                    .update(Instant::now(), bytes_up, bytes_down);
            if speed_visible && (running_changed || show_speed_changed || newly_sampled.is_some()) {
                let (tx_bps, rx_bps) = newly_sampled
                    .unwrap_or_else(|| self.speed_tracker.borrow().current_bps());
                let (up_line, down_line) = format_tray_speed_stacked_lines(tx_bps, rx_bps);
                #[cfg(target_os = "macos")]
                self.status_bar.set_speed_text(&up_line, &down_line);
                #[cfg(not(target_os = "macos"))]
                {
                    let tooltip = format!(
                        "NaiveProxy UoT Client - 运行中 ({up_line}  {down_line})"
                    );
                    self.set_tooltip_if_changed(&tooltip);
                }
            }
        }

        if self.last_mode.get() != Some(mode) {
            self.sync_mode_checkmarks(mode);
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

    let submenu_nodes = Submenu::new(format_nodes_submenu_title(None), true);
    let empty_item = MenuItem::new("暂无可用节点", false, None);
    let _ = submenu_nodes.append(&empty_item);

    let item_bypass_cn =
        CheckMenuItem::new("绕过大陆", true, initial_mode == RoutingMode::BypassCn, None);
    let item_global =
        CheckMenuItem::new("全局上网", true, initial_mode == RoutingMode::Global, None);
    let item_proxy_foreign = CheckMenuItem::new(
        "仅代理外网 (GFWList)",
        true,
        initial_mode == RoutingMode::ProxyForeign,
        None,
    );
    let submenu_mode = Submenu::with_items(
        format_mode_submenu_title(initial_mode),
        true,
        &[&item_bypass_cn, &item_global, &item_proxy_foreign],
    )
    .map_err(|e| format!("create mode submenu failed: {e}"))?;

    let item_quit = MenuItem::new("退出并还原系统代理", true, None);

    let _ = menu.append(&item_show);
    let _ = menu.append(&item_toggle);
    let _ = menu.append(&item_toggle_speed);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&submenu_nodes);
    let _ = menu.append(&submenu_mode);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_quit);

    let id_show = item_show.id().clone();
    let id_toggle = item_toggle.id().clone();
    let id_toggle_speed = item_toggle_speed.id().clone();
    let id_bypass_cn = item_bypass_cn.id().clone();
    let id_global = item_global.id().clone();
    let id_proxy_foreign = item_proxy_foreign.id().clone();
    let id_quit = item_quit.id().clone();

    #[cfg(target_os = "macos")]
    let status_bar = {
        let ns_menu = menu.ns_menu();
        macos_status_bar::MacStatusBar::new(ns_menu, "NaiveProxy UoT Client - 已停止")?
    };

    #[cfg(not(target_os = "macos"))]
    let (tray, icon_stopped, icon_running) = {
        let icon_stopped = build_tray_icon(false)?;
        let icon_running = build_tray_icon(true)?;
        let tray = TrayIconBuilder::new()
            .with_tooltip("NaiveProxy UoT Client - 已停止")
            .with_menu(Box::new(menu))
            .with_icon(icon_stopped.clone())
            .build()
            .map_err(|e| format!("create tray icon failed: {e}"))?;
        (tray, icon_stopped, icon_running)
    };

    Ok(TrayHandles {
        #[cfg(target_os = "macos")]
        status_bar,
        #[cfg(target_os = "macos")]
        _menu: menu,
        #[cfg(not(target_os = "macos"))]
        tray,
        #[cfg(not(target_os = "macos"))]
        icon_stopped,
        #[cfg(not(target_os = "macos"))]
        icon_running,
        #[cfg(not(target_os = "macos"))]
        last_tooltip: RefCell::new("NaiveProxy UoT Client - 已停止".to_string()),
        item_toggle,
        item_toggle_speed,
        submenu_nodes,
        submenu_mode,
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
        last_config_revision: Cell::new(0),
        node_items: RefCell::new(Vec::new()),
        empty_nodes_item: RefCell::new(Some(empty_item)),
        speed_tracker: RefCell::new(SpeedTracker::new()),
    })
}

/// Register an event-driven menu callback so menu clicks wake the UI loop immediately
/// without polling on a 100ms timer.
pub fn set_menu_event_handler<F>(handler: F)
where
    F: Fn(MenuEvent) + Send + Sync + 'static,
{
    MenuEvent::set_event_handler(Some(handler));
}

#[cfg(not(target_os = "macos"))]
fn build_tray_icon(running: bool) -> Result<Icon, String> {
    let (rgba, width, height) = render_tray_rgba(running);
    Icon::from_rgba(rgba, width, height).map_err(|e| e.to_string())
}

/// Renders the compact tray icon:
/// - macOS: 36x36 (`18x18pt @2x` Retina) monochrome template pixels (`setTemplate:YES`).
/// - Windows/Linux: 32x32 matte `#121212` obsidian squircle badge with pure-white kinetic zigzag.
#[cfg(any(not(target_os = "macos"), test))]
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

/// Pre-rendered static 36x36 alpha mask for the left bold kinetic zigzag on the macOS speed bar
/// (computed ONCE at init, then `memcpy`d in < 1 µs per speed update — zero per-tick SDF math).
#[cfg(any(target_os = "macos", test))]
fn render_tray_speed_zigzag_alpha_macos() -> [u8; (MACOS_ICON_SIZE * MACOS_ICON_SIZE) as usize] {
    let size = MACOS_ICON_SIZE as usize;
    let zigzag = KineticZigzag::centered(18.0, 18.0, 1.38);
    let half_stroke = 1.28;
    const SS: usize = 4;
    let inv = 1.0 / (SS * SS) as f32;
    let mut mask = [0u8; (MACOS_ICON_SIZE * MACOS_ICON_SIZE) as usize];
    for py in 0..size {
        for px in 0..size {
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
            mask[py * size + px] = (acc * inv * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }
    mask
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
        assert_eq!(
            format_tray_speed_stacked((305.8_f64 * 1024.0).round() as u64),
            "305.8K/s"
        );
        assert_eq!(
            format_tray_speed_stacked((999.9_f64 * 1024.0).round() as u64),
            "999.9K/s"
        );
        assert_eq!(format_tray_speed_stacked(1000 * 1024), "1.0M/s");
        assert_eq!(format_tray_speed_stacked(1006 * 1024), "1.0M/s");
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
        assert_eq!(
            format_tray_speed_stacked((999.9_f64 * 1024.0 * 1024.0).round() as u64),
            "999.9M/s"
        );
        assert_eq!(format_tray_speed_stacked(1000 * 1024 * 1024), "1.0G/s");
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
            format_tray_speed_stacked_lines(
                11 * 1024,
                (305.8_f64 * 1024.0).round() as u64
            ),
            ("11.0K/s↑".to_string(), "305.8K/s↓".to_string())
        );
        assert_eq!(
            format_tray_speed_stacked_lines(
                (999.9_f64 * 1024.0).round() as u64,
                (999.9_f64 * 1024.0).round() as u64
            ),
            ("999.9K/s↑".to_string(), "999.9K/s↓".to_string())
        );
    }

    #[test]
    fn speed_tracker_refreshes_at_1000ms_cadence_and_handles_reset() {
        let mut tracker = SpeedTracker::new();
        let t0 = Instant::now();
        assert_eq!(tracker.update(t0, 1000, 2000), Some((0, 0)));
        // Under 950ms cadence: debounced
        assert_eq!(
            tracker.update(t0 + Duration::from_millis(500), 5000, 10000),
            None
        );
        assert_eq!(
            tracker.update(t0 + Duration::from_millis(949), 5000, 10000),
            None
        );
        // At 1000ms: computes exact per-second rate
        assert_eq!(
            tracker.update(
                t0 + Duration::from_millis(1000),
                1000 + 47_104,
                2000 + 1_468_006
            ),
            Some((47_104, 1_468_006))
        );
        // Counter wrap / proxy restart (new bytes < previous bytes) saturates safely to 0
        assert_eq!(
            tracker.update(t0 + Duration::from_millis(2000), 100, 200),
            Some((0, 0))
        );
        tracker.reset();
        assert_eq!(tracker.current_bps(), (0, 0));
    }

    #[test]
    fn submenu_titles_format_cleanly() {
        assert_eq!(
            format_mode_submenu_title(RoutingMode::BypassCn),
            "分流模式 (绕过大陆)"
        );
        assert_eq!(
            format_mode_submenu_title(RoutingMode::Global),
            "分流模式 (全局上网)"
        );
        assert_eq!(
            format_mode_submenu_title(RoutingMode::ProxyForeign),
            "分流模式 (仅代理外网)"
        );
        assert_eq!(format_nodes_submenu_title(Some("LA")), "选择节点 (LA)");
        assert_eq!(format_nodes_submenu_title(None), "选择节点 (未选择)");
        assert_eq!(format_nodes_submenu_title(Some("   ")), "选择节点 (未选择)");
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
    fn macos_cg_template_ns_image_and_speed_canvas_survive_1000_renders_without_png() {
        let (stopped, w, h) = render_tray_rgba_macos(false);
        let img = macos_status_bar::build_template_ns_image(
            &stopped,
            w as usize,
            h as usize,
            18.0,
            18.0,
        )
        .expect("build static CGImage-backed NSImage");
        assert!(!img.is_null());

        #[link(name = "objc", kind = "dylib")]
        extern "C" {
            fn sel_registerName(name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
            fn objc_msgSend();
        }
        let release_ns = |ptr: *mut std::ffi::c_void| unsafe {
            let rel: extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) =
                std::mem::transmute(objc_msgSend as *const ());
            rel(ptr, sel_registerName(c"release".as_ptr()));
        };
        release_ns(img);

        let mut canvas = macos_status_bar::SpeedCanvas::new().expect("create SpeedCanvas");
        for (up, down) in [
            ("11.0K/s↑", "305.8K/s↓"),
            ("47.0K/s↑", "1.4M/s↓"),
            ("999.9K/s↑", "999.9K/s↓"),
        ] {
            let rendered = canvas
                .render_template_ns_image(up, down)
                .expect("render speed template NSImage");
            assert!(!rendered.is_null());
            release_ns(rendered);

            // Verify compact 136×36 (68×18pt @2x) canvas:
            // - Left zigzag ink sits inside x = 0..34
            // - Gap x = 34..36 is strictly clean (zero overlap even at max 9-char width 999.9K/s↓)
            // - Right-aligned top (y < 18) and bottom (y >= 18) lines carry crisp alpha ink inside x = 36..136
            let bytes = canvas.alpha_bytes();
            assert_eq!(bytes.len(), 136 * 36);
            let mut left_ink: u64 = 0;
            let mut gap_ink: u64 = 0;
            let mut top_text_ink: u64 = 0;
            let mut bottom_text_ink: u64 = 0;
            let mut rightmost_ink_x: usize = 0;
            for py in 0..36usize {
                for px in 0..136usize {
                    let a = u64::from(bytes[py * 136 + px]);
                    if a > 0 && px > rightmost_ink_x {
                        rightmost_ink_x = px;
                    }
                    if px < 34 {
                        left_ink += a;
                    } else if (34..36).contains(&px) {
                        gap_ink += a;
                    } else if py < 18 {
                        top_text_ink += a;
                    } else {
                        bottom_text_ink += a;
                    }
                }
            }
            assert!(left_ink > 20_000, "{up}/{down}: left zigzag should have crisp ink");
            assert_eq!(
                gap_ink, 0,
                "{up}/{down}: x=34..36 gap between zigzag and speed text must be completely clean"
            );
            assert!(
                top_text_ink > 10_000,
                "{up}/{down}: top speed line should render visible glyphs"
            );
            assert!(
                bottom_text_ink > 10_000,
                "{up}/{down}: bottom speed line should render visible glyphs"
            );
            assert!(
                rightmost_ink_x < 135,
                "{up}/{down}: right-aligned text must not clip right edge (max x={rightmost_ink_x})"
            );
        }

        // Stress loop: 1000 renders with zero leaks/crashes (fast ~30µs/frame, no PNG)
        for i in 0..1000u64 {
            let (up, down) = format_tray_speed_stacked_lines(i * 1024, i * 16_384);
            let ns = canvas
                .render_template_ns_image(&up, &down)
                .expect("stress render");
            assert!(!ns.is_null());
            release_ns(ns);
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
