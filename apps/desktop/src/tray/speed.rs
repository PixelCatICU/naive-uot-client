//! Real-time throughput tracker and stacked tray speed formatters.

use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct SpeedSample {
    at: Instant,
    tx_bytes: u64,
    rx_bytes: u64,
}

pub(super) struct SpeedTracker {
    prev: Option<SpeedSample>,
    last_tx_bps: u64,
    last_rx_bps: u64,
}

impl SpeedTracker {
    pub(super) fn new() -> Self {
        Self {
            prev: None,
            last_tx_bps: 0,
            last_rx_bps: 0,
        }
    }

    pub(super) fn reset(&mut self) {
        self.prev = None;
        self.last_tx_bps = 0;
        self.last_rx_bps = 0;
    }

    /// Record `(now, tx_bytes, rx_bytes)` while running and return freshly computed `(tx_bps, rx_bps)`
    /// on the initial baseline and every ~1000ms (1 Hz, 950ms cadence threshold) thereafter.
    pub(super) fn update(&mut self, now: Instant, tx_bytes: u64, rx_bytes: u64) -> Option<(u64, u64)> {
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

    pub(super) fn current_bps(&self) -> (u64, u64) {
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
}
