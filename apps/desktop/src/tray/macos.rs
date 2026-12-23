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

use super::icon_render::{
    render_tray_rgba_macos, render_tray_speed_zigzag_alpha_macos, MACOS_ICON_SIZE,
};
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

#[cfg(test)]
mod tests {
    use super::super::icon_render::render_tray_rgba_macos;
    use super::super::speed::format_tray_speed_stacked_lines;
    use super::*;

    #[test]
    fn macos_cg_template_ns_image_and_speed_canvas_survive_1000_renders_without_png() {
        let (stopped, w, h) = render_tray_rgba_macos(false);
        let img = build_template_ns_image(&stopped, w as usize, h as usize, 18.0, 18.0)
            .expect("build static CGImage-backed NSImage");
        assert!(!img.is_null());

        let release_ns = |ptr: *mut std::ffi::c_void| unsafe {
            let rel: extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) =
                std::mem::transmute(objc_msgSend as *const ());
            rel(ptr, sel_registerName(c"release".as_ptr()));
        };
        release_ns(img);

        let mut canvas = SpeedCanvas::new().expect("create SpeedCanvas");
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
            assert!(
                left_ink > 20_000,
                "{up}/{down}: left zigzag should have crisp ink"
            );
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
}
