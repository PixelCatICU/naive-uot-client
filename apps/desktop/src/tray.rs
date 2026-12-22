//! Native OS system tray (macOS menu bar / Windows taskbar tray / Linux AppIndicator).

use naive_core::config::RoutingMode;
use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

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
    /// on the initial baseline and every ~1 second thereafter.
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

/// Format a single per-second byte rate into compact, low-jitter tray text (`0K`, `512B`, `12K`, `1.4M`, `2.5G`).
pub fn format_tray_speed(bps: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    if bps == 0 {
        return "0K".to_string();
    }
    if bps < 1024 {
        return format!("{bps}B");
    }

    let v = bps as f64;
    if v < MIB {
        let kb = v / KIB;
        if kb.round() >= 1024.0 {
            return "1.0M".to_string();
        }
        return format!("{kb:.0}K");
    }
    if v < GIB {
        let mb = v / MIB;
        if mb >= 1023.95 {
            return "1.0G".to_string();
        }
        if mb < 100.0 {
            return format!("{mb:.1}M");
        }
        return format!("{mb:.0}M");
    }
    let gb = v / GIB;
    if gb < 100.0 {
        format!("{gb:.1}G")
    } else {
        format!("{gb:.0}G")
    }
}

/// Format an upload/download pair for the status bar / tooltip (e.g. `↑0K ↓0K`, `↑12K ↓1.4M`).
pub fn format_tray_speed_pair(tx_bps: u64, rx_bps: u64) -> String {
    format!(
        "↑{} ↓{}",
        format_tray_speed(tx_bps),
        format_tray_speed(rx_bps)
    )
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
    last_title: RefCell<String>,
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
            if let Ok(icon) = build_tray_icon(running) {
                let _ = self.tray.set_icon(Some(icon));
                #[cfg(target_os = "macos")]
                self.tray.set_icon_as_template(true);
            }
            if !running {
                self.speed_tracker.borrow_mut().reset();
            }
        }

        let show_speed_changed = self.last_show_speed.get() != Some(show_tray_speed);
        if show_speed_changed {
            self.last_show_speed.set(Some(show_tray_speed));
            self.item_toggle_speed.set_checked(show_tray_speed);
        }

        if running {
            let newly_sampled =
                self.speed_tracker
                    .borrow_mut()
                    .update(Instant::now(), bytes_up, bytes_down);
            if show_tray_speed {
                if running_changed || show_speed_changed || newly_sampled.is_some() {
                    let (tx_bps, rx_bps) = newly_sampled
                        .unwrap_or_else(|| self.speed_tracker.borrow().current_bps());
                    let title = format_tray_speed_pair(tx_bps, rx_bps);
                    let mut last_title = self.last_title.borrow_mut();
                    if *last_title != title || running_changed || show_speed_changed {
                        #[cfg(target_os = "macos")]
                        self.tray.set_title(Some(&title));
                        let tooltip = format!("NaiveProxy UoT Client - 运行中 ({title})");
                        let _ = self.tray.set_tooltip(Some(&tooltip));
                        *last_title = title;
                    }
                }
            } else if running_changed || show_speed_changed || !self.last_title.borrow().is_empty()
            {
                #[cfg(target_os = "macos")]
                self.tray.set_title(Some(""));
                let _ = self.tray.set_tooltip(Some("NaiveProxy UoT Client - 运行中"));
                self.last_title.borrow_mut().clear();
            }
        } else if running_changed || show_speed_changed || !self.last_title.borrow().is_empty() {
            #[cfg(target_os = "macos")]
            self.tray.set_title(Some(""));
            let _ = self.tray.set_tooltip(Some("NaiveProxy UoT Client - 已停止"));
            self.last_title.borrow_mut().clear();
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
    let builder = builder.with_icon_as_template(true);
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
        last_title: RefCell::new(String::new()),
        speed_tracker: RefCell::new(SpeedTracker::new()),
    })
}

pub fn try_recv_menu_event() -> Option<MenuEvent> {
    MenuEvent::receiver().try_recv().ok()
}

fn build_tray_icon(running: bool) -> Result<Icon, String> {
    let (rgba, size) = render_tray_rgba(running);
    Icon::from_rgba(rgba, size, size).map_err(|e| e.to_string())
}

/// Renders a crisp 32x32 (`@2x` Retina) `libraries.dev`-inspired continuous kinetic zigzag
/// tray icon via 4x4 supersampled exact Euclidean SDF geometry (rounded caps & joins).
///
/// - macOS: monochrome black template pixels with alpha (`set_icon_as_template(true)`) so
///   AppKit automatically adapts to Light and Dark menu bars; stopped renders a lighter stroke
///   while running renders a bolder stroke plus a crisp indicator dot.
/// - Windows/Linux: matte `#121212` obsidian squircle badge with crisp pure-white kinetic zigzag
///   stroke and an emerald active badge dot when running (strictly zero blue).
fn render_tray_rgba(running: bool) -> (Vec<u8>, u32) {
    #[cfg(target_os = "macos")]
    {
        render_tray_rgba_macos(running)
    }
    #[cfg(not(target_os = "macos"))]
    {
        render_tray_rgba_color(running)
    }
}

fn render_supersampled<F>(sample: F) -> (Vec<u8>, u32)
where
    F: Fn(f32, f32) -> (f32, f32, f32, f32),
{
    const SIZE: usize = 32;
    const SS: usize = 4;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    for py in 0..SIZE {
        for px in 0..SIZE {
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
            let off = (py * SIZE + px) * 4;
            if out_a > 1e-4 {
                rgba[off] = ((acc_r * inv / out_a) * 255.0).round().clamp(0.0, 255.0) as u8;
                rgba[off + 1] = ((acc_g * inv / out_a) * 255.0).round().clamp(0.0, 255.0) as u8;
                rgba[off + 2] = ((acc_b * inv / out_a) * 255.0).round().clamp(0.0, 255.0) as u8;
                rgba[off + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    (rgba, SIZE as u32)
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

/// macOS menu bar template icon (`rgb = 0,0,0` with smooth antialiased alpha).
/// Stopped renders a lighter kinetic zigzag stroke; running renders a bolder stroke + active dot.
#[cfg(any(target_os = "macos", test))]
fn render_tray_rgba_macos(running: bool) -> (Vec<u8>, u32) {
    let zigzag = KineticZigzag::centered(16.0, 14.6, 1.24);
    let half_stroke = if running { 1.15 } else { 0.80 };

    render_supersampled(|x, y| {
        let on_stroke = zigzag.dist(x, y) <= half_stroke;
        let on_dot = if running {
            let dx = x - 26.2;
            let dy = y - 26.2;
            (dx * dx + dy * dy).sqrt() <= 2.65
        } else {
            false
        };
        let alpha = if on_stroke || on_dot { 1.0 } else { 0.0 };
        // macOS template images strictly use monochrome black pixels + alpha channel
        (0.0, 0.0, 0.0, alpha)
    })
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
    let zigzag = KineticZigzag::centered(16.0, 15.6, 1.02);
    let half_stroke = if running { 1.02 } else { 0.82 };

    render_supersampled(|x, y| {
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_tray_speed_covers_zero_bytes_kb_mb_gb() {
        assert_eq!(format_tray_speed(0), "0K");
        assert_eq!(format_tray_speed(1), "1B");
        assert_eq!(format_tray_speed(512), "512B");
        assert_eq!(format_tray_speed(1023), "1023B");

        assert_eq!(format_tray_speed(1024), "1K");
        assert_eq!(format_tray_speed(12 * 1024), "12K");
        assert_eq!(format_tray_speed(512 * 1024), "512K");
        assert_eq!(format_tray_speed(1024 * 1024 - 1), "1.0M");

        assert_eq!(
            format_tray_speed((1.4_f64 * 1024.0 * 1024.0).round() as u64),
            "1.4M"
        );
        assert_eq!(
            format_tray_speed((18.5_f64 * 1024.0 * 1024.0).round() as u64),
            "18.5M"
        );
        assert_eq!(format_tray_speed(128 * 1024 * 1024), "128M");
        assert_eq!(format_tray_speed(1024 * 1024 * 1024 - 1), "1.0G");

        assert_eq!(format_tray_speed(1024 * 1024 * 1024), "1.0G");
        assert_eq!(
            format_tray_speed((2.5_f64 * 1024.0 * 1024.0 * 1024.0).round() as u64),
            "2.5G"
        );

        assert_eq!(format_tray_speed_pair(0, 0), "↑0K ↓0K");
        assert_eq!(
            format_tray_speed_pair(12 * 1024, (1.4_f64 * 1024.0 * 1024.0).round() as u64),
            "↑12K ↓1.4M"
        );
        assert_eq!(
            format_tray_speed_pair(
                (2.3_f64 * 1024.0 * 1024.0).round() as u64,
                (18.5_f64 * 1024.0 * 1024.0).round() as u64
            ),
            "↑2.3M ↓18.5M"
        );
    }

    #[test]
    fn speed_tracker_computes_per_second_rates_and_handles_reset() {
        let mut tracker = SpeedTracker::new();
        let t0 = Instant::now();
        assert_eq!(tracker.update(t0, 1000, 2000), Some((0, 0)));
        // Under 950ms cadence: debounced
        assert_eq!(
            tracker.update(t0 + Duration::from_millis(500), 5000, 10000),
            None
        );
        // After 1.0s: computes exact delta per second
        assert_eq!(
            tracker.update(t0 + Duration::from_secs(1), 13_288, 1_470_006),
            Some((12_288, 1_468_006))
        );
        // Counter wrap / proxy restart (new bytes < previous bytes) saturates safely to 0
        assert_eq!(
            tracker.update(t0 + Duration::from_secs(2), 100, 200),
            Some((0, 0))
        );
        tracker.reset();
        assert_eq!(tracker.current_bps(), (0, 0));
    }

    #[test]
    fn retina_tray_icons_render_distinct_states() {
        let (stopped, s1) = render_tray_rgba(false);
        let (running, s2) = render_tray_rgba(true);
        assert_eq!(s1, 32);
        assert_eq!(s2, 32);
        assert_eq!(stopped.len(), 32 * 32 * 4);
        assert_eq!(running.len(), 32 * 32 * 4);
        assert_ne!(stopped, running);
        assert!(build_tray_icon(false).is_ok());
        assert!(build_tray_icon(true).is_ok());
    }

    #[test]
    fn macos_template_icons_are_monochrome_black_with_distinct_coverage() {
        let (stopped, _) = render_tray_rgba_macos(false);
        let (running, _) = render_tray_rgba_macos(true);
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
        assert!(stopped_alpha_sum > 15_000);
        assert!(running_alpha_sum > stopped_alpha_sum);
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
