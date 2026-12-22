//! Native OS system tray (macOS menu bar / Windows taskbar tray / Linux AppIndicator).

use naive_core::config::RoutingMode;
use std::cell::Cell;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

pub struct TrayHandles {
    tray: TrayIcon,
    item_toggle: MenuItem,
    item_bypass_cn: CheckMenuItem,
    item_global: CheckMenuItem,
    item_proxy_foreign: CheckMenuItem,
    pub id_show: MenuId,
    pub id_toggle: MenuId,
    pub id_bypass_cn: MenuId,
    pub id_global: MenuId,
    pub id_proxy_foreign: MenuId,
    pub id_quit: MenuId,
    last_running: Cell<Option<bool>>,
    last_mode: Cell<Option<RoutingMode>>,
}

impl TrayHandles {
    pub fn sync_state(&self, running: bool, mode: RoutingMode) {
        if self.last_running.get() != Some(running) {
            self.last_running.set(Some(running));
            let label = if running {
                "关闭代理 (运行中)"
            } else {
                "开启代理 (已停止)"
            };
            self.item_toggle.set_text(label);
            let tooltip = if running {
                "NaiveProxy UoT Client - 运行中"
            } else {
                "NaiveProxy UoT Client - 已停止"
            };
            let _ = self.tray.set_tooltip(Some(tooltip));
            if let Ok(icon) = build_tray_icon(running) {
                let _ = self.tray.set_icon(Some(icon));
                #[cfg(target_os = "macos")]
                self.tray.set_icon_as_template(true);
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

pub fn create_system_tray(initial_mode: RoutingMode) -> Result<TrayHandles, String> {
    let menu = Menu::new();
    let item_show = MenuItem::new("显示主窗口", true, None);
    let item_toggle = MenuItem::new("开启代理 (已停止)", true, None);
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
    let id_bypass_cn = item_bypass_cn.id().clone();
    let id_global = item_global.id().clone();
    let id_proxy_foreign = item_proxy_foreign.id().clone();
    let id_quit = item_quit.id().clone();

    Ok(TrayHandles {
        tray,
        item_toggle,
        item_bypass_cn,
        item_global,
        item_proxy_foreign,
        id_show,
        id_toggle,
        id_bypass_cn,
        id_global,
        id_proxy_foreign,
        id_quit,
        last_running: Cell::new(Some(false)),
        last_mode: Cell::new(Some(initial_mode)),
    })
}

pub fn try_recv_menu_event() -> Option<MenuEvent> {
    MenuEvent::receiver().try_recv().ok()
}

fn build_tray_icon(running: bool) -> Result<Icon, String> {
    let (rgba, size) = render_tray_rgba(running);
    Icon::from_rgba(rgba, size, size).map_err(|e| e.to_string())
}

/// Renders a crisp 32x32 (`@2x` Retina) minimalist paper-plane tray icon matching the
/// Apple Pro Titanium app icon via 4x4 supersampled exact SDF geometry.
///
/// - macOS: monochrome black template pixels with alpha (`set_icon_as_template(true)`) so
///   AppKit automatically adapts to Light and Dark menu bars; stopped renders a crisp hollow
///   outline paper plane while running renders a solid filled plane with a bottom-right dot.
/// - Windows/Linux: Space Black Titanium squircle badge with pure-white & emerald-mint
///   two-facet paper plane and an emerald active badge dot when running.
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

#[derive(Clone, Copy)]
struct PlaneQuad {
    tip: (f32, f32),
    left: (f32, f32),
    notch: (f32, f32),
    right: (f32, f32),
}

impl PlaneQuad {
    /// Constructs our unified 45°-upward-right swift paper plane scaled from the
    /// 1024x1024 master geometry (`u_T=320, u_M=-164, u_C=-54, v_wing=±214`).
    fn unified(cx: f32, cy: f32, scale: f32) -> Self {
        let inv_s2 = std::f32::consts::FRAC_1_SQRT_2;
        let pt = |u: f32, v: f32| -> (f32, f32) {
            (cx + (u - v) * inv_s2 * scale, cy + (-u - v) * inv_s2 * scale)
        };
        Self {
            tip: pt(320.0, 0.0),
            left: pt(-164.0, 214.0),
            notch: pt(-54.0, 0.0),
            right: pt(-164.0, -214.0),
        }
    }

    /// Exact Euclidean signed distance to the outer contour of the dart polygon
    /// (negative inside, positive outside, zero along the four outer edges).
    fn sd(&self, x: f32, y: f32) -> f32 {
        let d_edge = sd_segment(x, y, self.tip.0, self.tip.1, self.left.0, self.left.1)
            .min(sd_segment(
                x,
                y,
                self.left.0,
                self.left.1,
                self.notch.0,
                self.notch.1,
            ))
            .min(sd_segment(
                x,
                y,
                self.notch.0,
                self.notch.1,
                self.right.0,
                self.right.1,
            ))
            .min(sd_segment(
                x,
                y,
                self.right.0,
                self.right.1,
                self.tip.0,
                self.tip.1,
            ));
        let inside = point_in_triangle(x, y, self.tip, self.left, self.notch)
            || point_in_triangle(x, y, self.tip, self.notch, self.right);
        if inside { -d_edge } else { d_edge }
    }

    /// Distance to the outer contour only (unsigned).
    #[cfg(any(target_os = "macos", test))]
    fn edge_dist(&self, x: f32, y: f32) -> f32 {
        sd_segment(x, y, self.tip.0, self.tip.1, self.left.0, self.left.1)
            .min(sd_segment(
                x,
                y,
                self.left.0,
                self.left.1,
                self.notch.0,
                self.notch.1,
            ))
            .min(sd_segment(
                x,
                y,
                self.notch.0,
                self.notch.1,
                self.right.0,
                self.right.1,
            ))
            .min(sd_segment(
                x,
                y,
                self.right.0,
                self.right.1,
                self.tip.0,
                self.tip.1,
            ))
    }

    /// Returns true if `(x, y)` lies on the lower-right shaded underside of the spine `tip -> notch`.
    #[cfg(any(not(target_os = "macos"), test))]
    fn is_lower_facet(&self, x: f32, y: f32) -> bool {
        let dx = self.notch.0 - self.tip.0;
        let dy = self.notch.1 - self.tip.1;
        // Cross product `(notch - tip) x (p - tip)` is negative on the lower-right side
        // in top-left screen coordinates.
        dx * (y - self.tip.1) - dy * (x - self.tip.0) <= 0.0
    }
}

#[inline]
fn point_in_triangle(px: f32, py: f32, a: (f32, f32), b: (f32, f32), c: (f32, f32)) -> bool {
    let cross = |p1: (f32, f32), p2: (f32, f32)| -> f32 {
        (px - p2.0) * (p1.1 - p2.1) - (p1.0 - p2.0) * (py - p2.1)
    };
    let d1 = cross(a, b);
    let d2 = cross(b, c);
    let d3 = cross(c, a);
    let has_neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
    let has_pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
    !(has_neg && has_pos)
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
#[cfg(any(target_os = "macos", test))]
fn render_tray_rgba_macos(running: bool) -> (Vec<u8>, u32) {
    // Slightly inset outline geometry so stopped (outline) and running (filled) share
    // identical visual outer bounds in the macOS menu bar.
    let plane_filled = PlaneQuad::unified(16.5, 15.5, 0.0465);
    let plane_outline = PlaneQuad::unified(16.5, 15.5, 0.0445);

    render_supersampled(|x, y| {
        let alpha = if running {
            // Solid filled swift paper-plane silhouette (softly rounded tips via +0.65px offset)
            let d_plane = plane_filled.sd(x, y) - 0.65;
            // Crisp status badge dot cleanly nested in the open lower-right pocket
            let dx = x - 25.6;
            let dy = y - 25.6;
            let d_dot = (dx * dx + dy * dy).sqrt() - 3.0;
            if d_plane <= 0.0 || d_dot <= 0.0 {
                1.0
            } else {
                0.0
            }
        } else {
            // Clean hollow outline paper plane (2.4px stroke = 1.2pt at @2x Retina)
            let d_stroke = plane_outline.edge_dist(x, y) - 1.2;
            if d_stroke <= 0.0 { 1.0 } else { 0.0 }
        };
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

/// Windows / Linux full-color tray icon: Apple Space Black Titanium squircle badge
/// carrying the pure-white & emerald-mint two-facet paper plane, plus an emerald active dot
/// when running (zero blue).
#[cfg(any(not(target_os = "macos"), test))]
fn render_tray_rgba_color(running: bool) -> (Vec<u8>, u32) {
    let plane = PlaneQuad::unified(16.4, 15.6, 0.0365);

    render_supersampled(|x, y| {
        let mut color = [0.0f32; 4];

        // 1. Apple Space Black / Titanium Graphite squircle badge
        let d_box = sd_rounded_box(x, y, 16.0, 16.0, 14.0, 14.0, 6.4);
        if d_box <= 0.0 {
            let diag_t = ((x - 2.0) + (y - 2.0)) / 56.0;
            let bg = if running {
                if diag_t < 0.52 {
                    lerp_rgb(
                        [43.0 / 255.0, 44.0 / 255.0, 49.0 / 255.0], // #2b2c31
                        [26.0 / 255.0, 27.0 / 255.0, 31.0 / 255.0], // #1a1b1f
                        diag_t / 0.52,
                    )
                } else {
                    lerp_rgb(
                        [26.0 / 255.0, 27.0 / 255.0, 31.0 / 255.0], // #1a1b1f
                        [15.0 / 255.0, 16.0 / 255.0, 19.0 / 255.0], // #0f1013
                        (diag_t - 0.52) / 0.48,
                    )
                }
            } else {
                // Slightly softer matte titanium graphite when stopped so active state pops
                lerp_rgb(
                    [56.0 / 255.0, 57.0 / 255.0, 62.0 / 255.0], // #38393e
                    [32.0 / 255.0, 33.0 / 255.0, 37.0 / 255.0], // #202125
                    diag_t,
                )
            };
            color = [bg[0], bg[1], bg[2], 1.0];

            // Subtle emerald-mint ambient glow softly illuminating behind the center emblem
            if running {
                let gx = x - 17.0;
                let gy = y - 16.6;
                let gr = (gx * gx + gy * gy).sqrt() / 13.5;
                if gr < 1.0 {
                    let glow_a = 0.16 * (1.0 - gr) * (1.0 - gr);
                    color = blend_over(
                        color,
                        [16.0 / 255.0, 185.0 / 255.0, 129.0 / 255.0, glow_a],
                    );
                }
            }

            // Crisp top inner titanium specular highlight (rgba(255,255,255,0.22 -> 0.05))
            if d_box > -1.2 {
                let top_t = ((30.0 - y) / 28.0).clamp(0.0, 1.0);
                let rim_a = lerp(0.05, 0.24, top_t);
                color = blend_over(color, [1.0, 1.0, 1.0, rim_a]);
            }

            // 2. Two-facet paper plane: pure-white upper wing + emerald-mint lower wing
            let d_plane = plane.sd(x, y) - 0.45;
            if d_plane <= 0.0 {
                let rgb = if plane.is_lower_facet(x, y) {
                    let wing_t = ((y - 9.0) / 16.0).clamp(0.0, 1.0);
                    if running {
                        lerp_rgb(
                            [52.0 / 255.0, 211.0 / 255.0, 153.0 / 255.0], // #34d399
                            [16.0 / 255.0, 185.0 / 255.0, 129.0 / 255.0], // #10b981
                            wing_t,
                        )
                    } else {
                        lerp_rgb(
                            [45.0 / 255.0, 168.0 / 255.0, 126.0 / 255.0], // muted emerald-mint
                            [22.0 / 255.0, 134.0 / 255.0, 97.0 / 255.0],
                            wing_t,
                        )
                    }
                } else {
                    let upper_t = ((y - 9.0) / 14.0).clamp(0.0, 1.0);
                    lerp_rgb(
                        [1.0, 1.0, 1.0],
                        [238.0 / 255.0, 240.0 / 255.0, 243.0 / 255.0], // #eef0f3
                        upper_t,
                    )
                };
                color = blend_over(color, [rgb[0], rgb[1], rgb[2], 1.0]);
            }
        }

        // 3. Vibrant emerald status dot when running
        if running {
            let bx = x - 25.2;
            let by = y - 25.2;
            let d_dot = (bx * bx + by * by).sqrt();
            if d_dot <= 5.2 {
                // Space Black charcoal cutout ring for crisp separation on light/dark taskbars
                color = [15.0 / 255.0, 16.0 / 255.0, 19.0 / 255.0, 1.0];
                if d_dot <= 3.7 {
                    let dot_t = ((bx + by + 7.4) / 14.8).clamp(0.0, 1.0);
                    let dot_rgb = lerp_rgb(
                        [52.0 / 255.0, 211.0 / 255.0, 153.0 / 255.0],
                        [16.0 / 255.0, 185.0 / 255.0, 129.0 / 255.0],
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
        // Hollow outline should have significantly less alpha coverage than filled + badge dot
        assert!(stopped_alpha_sum > 10_000);
        assert!(running_alpha_sum > stopped_alpha_sum);
    }

    #[test]
    fn color_tray_icons_render_distinct_states() {
        let (stopped, s1) = render_tray_rgba_color(false);
        let (running, s2) = render_tray_rgba_color(true);
        assert_eq!(s1, 32);
        assert_eq!(s2, 32);
        assert_ne!(stopped, running);

        // Verify zero blue-dominant pixels in either state (Space Black Titanium + white/emerald only)
        for (label, buf) in [("stopped", &stopped), ("running", &running)] {
            for px in buf.chunks_exact(4) {
                if px[3] > 16 {
                    assert!(
                        !(px[2] > px[0].saturating_add(12) && px[2] > px[1].saturating_add(12)),
                        "{label} tray pixel must not be blue-dominant: rgba={px:?}"
                    );
                }
            }
        }
    }
}
