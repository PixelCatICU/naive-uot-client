//! Native OS system tray (macOS menu bar / Windows taskbar tray / Linux AppIndicator).

#[cfg(not(target_os = "macos"))]
mod cross_platform;
mod icon_render;
#[cfg(target_os = "macos")]
mod macos;
mod speed;

use naive_core::config::RoutingMode;
use speed::{format_tray_speed_stacked_lines, SpeedTracker};
use std::cell::{Cell, RefCell};
use std::time::Instant;
#[cfg(target_os = "macos")]
use tray_icon::menu::ContextMenu;
use tray_icon::menu::{
    CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu,
};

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

pub struct TrayHandles {
    // Field drop order matters on macOS: `status_bar` MUST drop BEFORE `_menu` so `NSStatusItem`
    // detaches the `NSMenu` before `muda::Menu` is dropped.
    #[cfg(target_os = "macos")]
    status_bar: macos::MacStatusBar,
    #[cfg(target_os = "macos")]
    _menu: Menu,
    #[cfg(not(target_os = "macos"))]
    backend: cross_platform::CrossPlatformTray,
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
            self.backend.set_running(running, show_tray_speed);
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
            self.backend
                .set_tooltip_if_changed("Naive UoT - 运行中");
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
                self.backend.set_speed_tooltip(&up_line, &down_line);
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
        macos::MacStatusBar::new(ns_menu, "Naive UoT - 已停止")?
    };

    #[cfg(not(target_os = "macos"))]
    let backend = cross_platform::CrossPlatformTray::new(menu, "Naive UoT - 已停止")?;

    Ok(TrayHandles {
        #[cfg(target_os = "macos")]
        status_bar,
        #[cfg(target_os = "macos")]
        _menu: menu,
        #[cfg(not(target_os = "macos"))]
        backend,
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
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(handler)));
}

/// Register an event-driven tray icon click callback (used on Windows/Linux so left-click
/// or double-click on the notification area icon restores the main window).
#[cfg(not(target_os = "macos"))]
pub fn set_tray_icon_event_handler<F>(handler: F)
where
    F: Fn(tray_icon::TrayIconEvent) + Send + Sync + 'static,
{
    tray_icon::TrayIconEvent::set_event_handler(Some(handler));
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
