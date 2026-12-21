//! Native OS system tray (macOS menu bar / Windows taskbar tray / Linux AppIndicator).

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

pub struct TrayHandles {
    pub _tray: TrayIcon,
    pub id_show: MenuId,
    pub id_toggle: MenuId,
    pub id_bypass_cn: MenuId,
    pub id_global: MenuId,
    pub id_proxy_foreign: MenuId,
    pub id_quit: MenuId,
}

pub fn create_system_tray() -> Result<TrayHandles, String> {
    let menu = Menu::new();
    let item_show = MenuItem::new("显示主窗口", true, None);
    let item_toggle = MenuItem::new("开启 / 关闭总开关", true, None);
    let item_bypass_cn = MenuItem::new("模式：绕过大陆", true, None);
    let item_global = MenuItem::new("模式：全局上网", true, None);
    let item_proxy_foreign = MenuItem::new("模式：仅代理外网 (GFWList)", true, None);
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
        .with_tooltip("NaiveProxy UoT Client")
        .with_menu(Box::new(menu))
        .with_icon(icon)
        .build()
        .map_err(|e| format!("create tray icon failed: {e}"))?;

    Ok(TrayHandles {
        _tray: tray,
        id_show: item_show.id().clone(),
        id_toggle: item_toggle.id().clone(),
        id_bypass_cn: item_bypass_cn.id().clone(),
        id_global: item_global.id().clone(),
        id_proxy_foreign: item_proxy_foreign.id().clone(),
        id_quit: item_quit.id().clone(),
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
