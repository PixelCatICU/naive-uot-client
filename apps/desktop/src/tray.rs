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
    let tray = TrayIconBuilder::new()
        .with_tooltip("NaiveProxy UoT Client - 已停止")
        .with_menu(Box::new(menu))
        .with_icon(icon)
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

/// Renders a crisp 32x32 Retina tray icon matching the NaiveProxy UoT brand emblem
/// using 4x4 supersampled SDF geometry. Dynamically switches its palette and corner
/// status badge between stopped (slate/blue) and running (vibrant emerald/cyan dot).
fn render_tray_rgba(running: bool) -> (Vec<u8>, u32) {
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
                    let (r, g, b, a) = sample_tray_pixel(x, y, running);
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

#[inline]
fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t.clamp(0.0, 1.0)
}

#[inline]
fn lerp_rgb(c0: [f32; 3], c1: [f32; 3], t: f32) -> [f32; 3] {
    [
        lerp(c0[0], c1[0], t),
        lerp(c0[1], c1[1], t),
        lerp(c0[2], c1[2], t),
    ]
}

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

#[inline]
fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - (hx - r);
    let qy = (py - cy).abs() - (hy - r);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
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

fn sample_tray_pixel(x: f32, y: f32, running: bool) -> (f32, f32, f32, f32) {
    let mut color = [0.0f32; 4];

    // 1. Rounded squircle background matching #0f172a -> #1e3a8a palette
    let d_box = sd_rounded_box(x, y, 16.0, 16.0, 13.8, 13.8, 6.4);
    if d_box <= 0.0 {
        let diag_t = ((x - 2.2) + (y - 2.2)) / 55.2;
        let bg = if running {
            lerp_rgb([15.0 / 255.0, 23.0 / 255.0, 42.0 / 255.0], [30.0 / 255.0, 58.0 / 255.0, 138.0 / 255.0], diag_t)
        } else {
            lerp_rgb([15.0 / 255.0, 23.0 / 255.0, 42.0 / 255.0], [30.0 / 255.0, 41.0 / 255.0, 68.0 / 255.0], diag_t)
        };
        color = [bg[0], bg[1], bg[2], 1.0];

        // Crisp inner rim highlight (1.2px border)
        if d_box > -1.35 {
            let rim = if running {
                lerp_rgb([56.0 / 255.0, 189.0 / 255.0, 248.0 / 255.0], [37.0 / 255.0, 99.0 / 255.0, 235.0 / 255.0], diag_t)
            } else {
                lerp_rgb([100.0 / 255.0, 116.0 / 255.0, 139.0 / 255.0], [59.0 / 255.0, 130.0 / 255.0, 246.0 / 255.0], diag_t)
            };
            color = blend_over(color, [rim[0], rim[1], rim[2], 0.72]);
        }

        // 2. Geometric "N" network emblem (matching app-icon.svg)
        let cap_r = 2.05f32;
        let d_left = sd_segment(x, y, 10.8, 10.0, 10.8, 22.0) - cap_r;
        let d_right = sd_segment(x, y, 21.2, 10.0, 21.2, 22.0) - cap_r;
        let d_diag = sd_segment(x, y, 10.8, 10.0, 21.2, 22.0) - cap_r;
        let v_t = (y - 8.0) / 16.0;

        if d_left <= 0.0 {
            let c = if running {
                lerp_rgb([59.0 / 255.0, 130.0 / 255.0, 246.0 / 255.0], [29.0 / 255.0, 78.0 / 255.0, 216.0 / 255.0], v_t)
            } else {
                lerp_rgb([100.0 / 255.0, 116.0 / 255.0, 139.0 / 255.0], [71.0 / 255.0, 85.0 / 255.0, 105.0 / 255.0], v_t)
            };
            color = blend_over(color, [c[0], c[1], c[2], 1.0]);
        }
        if d_right <= 0.0 {
            let c = if running {
                lerp_rgb([56.0 / 255.0, 189.0 / 255.0, 248.0 / 255.0], [2.0 / 255.0, 132.0 / 255.0, 199.0 / 255.0], v_t)
            } else {
                lerp_rgb([148.0 / 255.0, 163.0 / 255.0, 184.0 / 255.0], [100.0 / 255.0, 116.0 / 255.0, 139.0 / 255.0], v_t)
            };
            color = blend_over(color, [c[0], c[1], c[2], 1.0]);
        }
        // Subtle shadow beneath diagonal ribbon
        let d_diag_sh = sd_segment(x, y - 0.8, 10.8, 10.0, 21.2, 22.0) - (cap_r + 0.55);
        if d_diag_sh <= 0.0 && d_diag > 0.0 && (d_left <= 0.0 || d_right <= 0.0) {
            color = blend_over(color, [11.0 / 255.0, 17.0 / 255.0, 32.0 / 255.0, 0.52]);
        }
        if d_diag <= 0.0 {
            let c = if running {
                lerp_rgb([240.0 / 255.0, 249.0 / 255.0, 1.0], [56.0 / 255.0, 189.0 / 255.0, 248.0 / 255.0], v_t)
            } else {
                lerp_rgb([226.0 / 255.0, 232.0 / 255.0, 240.0 / 255.0], [148.0 / 255.0, 163.0 / 255.0, 184.0 / 255.0], v_t)
            };
            color = blend_over(color, [c[0], c[1], c[2], 1.0]);
        }
    }

    // 3. Dynamic corner status indicator dot (bottom-right)
    let bx = x - 25.0;
    let by = y - 25.0;
    let d_dot = (bx * bx + by * by).sqrt();
    if d_dot <= 5.4 {
        // Dark cutout ring so indicator stays crisp against both light and dark OS bars
        color = [11.0 / 255.0, 17.0 / 255.0, 32.0 / 255.0, 1.0];
        if d_dot <= 3.9 {
            let dot_t = ((bx + by + 7.8) / 15.6).clamp(0.0, 1.0);
            let dot_rgb = if running {
                // Vibrant emerald-cyan active dot (#34d399 -> #10b981)
                lerp_rgb([52.0 / 255.0, 211.0 / 255.0, 153.0 / 255.0], [16.0 / 255.0, 185.0 / 255.0, 129.0 / 255.0], dot_t)
            } else {
                // Slate-blue standby dot (#94a3b8 -> #475569)
                lerp_rgb([148.0 / 255.0, 163.0 / 255.0, 184.0 / 255.0], [71.0 / 255.0, 85.0 / 255.0, 105.0 / 255.0], dot_t)
            };
            color = [dot_rgb[0], dot_rgb[1], dot_rgb[2], 1.0];
        }
    }

    (color[0], color[1], color[2], color[3])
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
}
