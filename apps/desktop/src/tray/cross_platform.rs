//! Windows / Linux `tray_icon::TrayIcon` backend.

use super::icon_render::render_tray_rgba;
use std::cell::RefCell;
use tray_icon::menu::Menu;
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

fn build_tray_icon(running: bool) -> Result<Icon, String> {
    let (rgba, width, height) = render_tray_rgba(running);
    Icon::from_rgba(rgba, width, height).map_err(|e| e.to_string())
}

pub(super) struct CrossPlatformTray {
    tray: TrayIcon,
    icon_stopped: Icon,
    icon_running: Icon,
    last_tooltip: RefCell<String>,
}

impl CrossPlatformTray {
    pub(super) fn new(menu: Menu, initial_tooltip: &str) -> Result<Self, String> {
        let icon_stopped = build_tray_icon(false)?;
        let icon_running = build_tray_icon(true)?;
        let tray = TrayIconBuilder::new()
            .with_tooltip(initial_tooltip)
            .with_menu(Box::new(menu))
            .with_icon(icon_stopped.clone())
            .build()
            .map_err(|e| format!("create tray icon failed: {e}"))?;
        Ok(Self {
            tray,
            icon_stopped,
            icon_running,
            last_tooltip: RefCell::new(initial_tooltip.to_string()),
        })
    }

    pub(super) fn set_tooltip_if_changed(&self, tooltip: &str) {
        let mut last = self.last_tooltip.borrow_mut();
        if *last != tooltip {
            *last = tooltip.to_string();
            let _ = self.tray.set_tooltip(Some(tooltip));
        }
    }

    pub(super) fn set_running(&self, running: bool, show_tray_speed: bool) {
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

    pub(super) fn set_speed_tooltip(&self, up_line: &str, down_line: &str) {
        let tooltip = format!("NaiveProxy UoT Client - 运行中 ({up_line}  {down_line})");
        self.set_tooltip_if_changed(&tooltip);
    }
}
