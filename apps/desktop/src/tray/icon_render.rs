//! SDF-supersampled kinetic zigzag tray icon & alpha mask renderer
//! (macOS monochrome template icons + Windows/Linux matte obsidian badge icons).

#[cfg(any(target_os = "macos", test))]
pub(super) const MACOS_ICON_SIZE: u32 = 36;

/// Renders the compact tray icon:
/// - macOS: 36x36 (`18x18pt @2x` Retina) monochrome template pixels (`setTemplate:YES`).
/// - Windows/Linux: 32x32 matte `#121212` obsidian squircle badge with pure-white kinetic zigzag.
#[cfg(any(not(target_os = "macos"), test))]
pub(super) fn render_tray_rgba(running: bool) -> (Vec<u8>, u32, u32) {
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
pub(super) fn render_tray_rgba_macos(running: bool) -> (Vec<u8>, u32, u32) {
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
#[cfg(target_os = "macos")]
pub(super) fn render_tray_speed_zigzag_alpha_macos(
) -> [u8; (MACOS_ICON_SIZE * MACOS_ICON_SIZE) as usize] {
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
        for chunk in stopped.as_chunks::<4>().0 {
            assert_eq!(chunk[0], 0, "template R must be 0");
            assert_eq!(chunk[1], 0, "template G must be 0");
            assert_eq!(chunk[2], 0, "template B must be 0");
            stopped_alpha_sum += u64::from(chunk[3]);
        }
        for chunk in running.as_chunks::<4>().0 {
            assert_eq!(chunk[0], 0, "template R must be 0");
            assert_eq!(chunk[1], 0, "template G must be 0");
            assert_eq!(chunk[2], 0, "template B must be 0");
            running_alpha_sum += u64::from(chunk[3]);
        }
        // Thinner stopped zigzag should have less alpha coverage than bolder running zigzag + dot
        assert!(stopped_alpha_sum > 18_000);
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
            for px in buf.as_chunks::<4>().0 {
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
