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

    let icon = build_minimal_icon()?;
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

fn build_minimal_icon() -> Result<Icon, String> {
    // 16x16 crisp circular blue badge RGBA (zero external image asset dependency)
    let size = 16usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - 7.5;
            let dy = y as f32 - 7.5;
            let d = (dx * dx + dy * dy).sqrt();
            let off = (y * size + x) * 4;
            if d <= 6.8 {
                let inner = d <= 3.2;
                rgba[off] = if inner { 255 } else { 37 };
                rgba[off + 1] = if inner { 255 } else { 99 };
                rgba[off + 2] = if inner { 255 } else { 235 };
                rgba[off + 3] = 255;
            }
        }
    }
    Icon::from_rgba(rgba, size as u32, size as u32).map_err(|e| e.to_string())
}
