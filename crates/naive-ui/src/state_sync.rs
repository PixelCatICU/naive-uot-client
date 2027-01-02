use crate::format::{
    fmt_bytes, fmt_speed_parts, fmt_uptime, format_concurrency_badge, format_logs_for_tab,
    per_app_mode_to_index, routing_mode_to_index,
};
use crate::{MainWindow, NodeRow, RuleRow, SpeedSample};
use naive_core::config::{DnsMode, PerAppMode, ProxyMode};
use naive_core::controller::EngineController;
use naive_core::updater::list_rule_metas;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs;
use std::rc::Rc;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const SPEED_HISTORY_LEN: usize = 24;
const SPEED_FLOOR_BPS: f64 = 64.0 * 1024.0;

#[derive(Default)]
struct SpeedHistory {
    prev_rx: u64,
    prev_tx: u64,
    prev_at: Option<Instant>,
    prev_running: bool,
    samples: [(f64, f64); SPEED_HISTORY_LEN],
}

fn normalize_speed_level(bps: f64, peak: f64) -> i32 {
    if bps <= 0.0 || peak <= 0.0 {
        0
    } else {
        ((bps / peak) * 8.0).ceil().clamp(1.0, 8.0) as i32
    }
}

thread_local! {
    /// Tracks `(log_version, log_tab)` last rendered into `MainWindow.log_text` so
    /// periodic UI syncs skip rebuilding/repainting the log `TextEdit` when unchanged.
    static LAST_RENDERED_LOGS: Cell<(u64, i32)> = const { Cell::new((0, -1)) };

    /// Rolling 24-sample throughput buffer for the U60 OLED dot-matrix sparkline.
    /// Produces updates ONLY when traffic is active, decaying back to zero, or on
    /// `running -> stopped` transitions so idle frames trigger zero Slint writes.
    static SPEED_HISTORY: RefCell<SpeedHistory> = RefCell::new(SpeedHistory::default());
}

#[inline]
fn set_str_if_changed(
    current: SharedString,
    new_val: &str,
    setter: impl FnOnce(SharedString),
) {
    if current.as_str() != new_val {
        setter(SharedString::from(new_val));
    }
}

static NODE_LATENCIES: OnceLock<Mutex<HashMap<String, (String, i32)>>> = OnceLock::new();

pub(crate) fn latency_cache() -> &'static Mutex<HashMap<String, (String, i32)>> {
    NODE_LATENCIES.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn set_node_latency(win: &MainWindow, node_id: &str, value: String, level: i32) {
    if let Ok(mut map) = latency_cache().lock() {
        map.insert(node_id.to_string(), (value.clone(), level));
    }
    let model_rc = win.get_nodes();
    if let Some(vec_model) = model_rc.as_any().downcast_ref::<VecModel<NodeRow>>() {
        for idx in 0..vec_model.row_count() {
            if let Some(mut row) = vec_model.row_data(idx) {
                if row.id.as_str() == node_id {
                    row.latency = SharedString::from(value);
                    row.latency_level = level;
                    vec_model.set_row_data(idx, row);
                    break;
                }
            }
        }
    }
}

pub(crate) fn remove_cached_latency(node_id: &str) {
    if let Ok(mut map) = latency_cache().lock() {
        map.remove(node_id);
    }
}

pub(crate) fn clear_cached_latencies() {
    if let Ok(mut map) = latency_cache().lock() {
        map.clear();
    }
}

pub fn sync_static_ui(win: &MainWindow, ctrl: &EngineController) {
    LAST_RENDERED_LOGS.with(|c| c.set((0, -1)));
    let cfg = ctrl.config();
    win.set_routing_mode(cfg.routing_mode.as_str().into());
    win.set_routing_mode_idx(routing_mode_to_index(cfg.routing_mode));
    win.set_proxy_mode(
        match cfg.proxy_mode {
            ProxyMode::SystemProxy => "系统代理 (免提权)",
            ProxyMode::Tun => "TUN 虚拟网卡",
        }
        .into(),
    );

    let cached_latencies = {
        let mut guard = latency_cache().lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|id, _| cfg.nodes.iter().any(|n| &n.id == id));
        guard.clone()
    };

    let rows: Vec<NodeRow> = cfg
        .nodes
        .iter()
        .map(|n| {
            let (lat_text, lat_level) = cached_latencies
                .get(&n.id)
                .cloned()
                .unwrap_or_else(|| (String::new(), 0));
            NodeRow {
                id: n.id.clone().into(),
                remark: n.display_label().into(),
                endpoint: format!("{}:{}", n.server, n.port).into(),
                protocol: n.protocol.to_ascii_uppercase().into(),
                uot: if n.uot_version == 0 {
                    "UDP关".into()
                } else {
                    format!("UoT v{}", n.uot_version).into()
                },
                concurrency_badge: format_concurrency_badge(n.insecure_concurrency).into(),
                is_active: n.id == cfg.active_node_id,
                is_backup: cfg.failover_enabled
                    && !cfg.backup_node_id.is_empty()
                    && n.id == cfg.backup_node_id
                    && n.id != cfg.active_node_id,
                latency: lat_text.into(),
                latency_level: lat_level,
            }
        })
        .collect();
    win.set_nodes(ModelRc::from(Rc::new(VecModel::from(rows))));

    let rule_rows: Vec<RuleRow> = list_rule_metas(ctrl.rules_dir())
        .into_iter()
        .map(|m| RuleRow {
            key: m.key.into(),
            label: m.label.into(),
            entries: m.entries.to_string().into(),
            updated_at: m.updated_at.into(),
            has_backup: m.has_backup,
        })
        .collect();
    win.set_rule_rows(ModelRc::from(Rc::new(VecModel::from(rule_rows))));

    let is_tun = cfg.proxy_mode == ProxyMode::Tun;
    let is_fakeip = cfg.dns.mode == DnsMode::Fakeip;
    win.set_opt_tun_mode(is_tun);
    win.set_opt_tun_mode_idx(i32::from(is_tun));
    win.set_opt_ipv6(cfg.ipv6);
    win.set_opt_udp(cfg.udp_enabled);
    win.set_opt_block_quic(cfg.block_quic_udp443);
    win.set_opt_failover(cfg.failover_enabled);
    win.set_opt_fakeip(is_fakeip);
    win.set_opt_fakeip_idx(i32::from(is_fakeip));
    win.set_opt_filter_aaaa(cfg.dns.filter_proxy_aaaa);
    win.set_opt_adblock_dns(cfg.dns.adblock_enabled);
    win.set_opt_allow_lan(cfg.allow_lan);
    win.set_opt_close_to_tray(cfg.close_to_tray);
    win.set_opt_show_tray_speed(cfg.show_tray_speed);
    win.set_opt_mixed_port(cfg.mixed_port.to_string().into());
    win.set_opt_cn_dns(cfg.dns.cn_servers.join(" ").into());
    win.set_opt_remote_dns(cfg.dns.remote_servers.join(" ").into());
    win.set_opt_per_app_mode(
        match cfg.android_per_app.mode {
            PerAppMode::AllApps => "all-apps",
            PerAppMode::BypassSelected => "bypass-selected",
            PerAppMode::ProxyOnlySelected => "proxy-only-selected",
        }
        .into(),
    );
    win.set_opt_per_app_mode_idx(per_app_mode_to_index(cfg.android_per_app.mode));
    win.set_opt_per_app_packages(cfg.android_per_app.packages.join(",").into());

    let rdir = ctrl.rules_dir();
    win.set_custom_direct(
        fs::read_to_string(rdir.join("custom_direct.txt"))
            .unwrap_or_default()
            .into(),
    );
    win.set_custom_proxy(
        fs::read_to_string(rdir.join("custom_proxy.txt"))
            .unwrap_or_default()
            .into(),
    );
    win.set_custom_block(
        fs::read_to_string(rdir.join("custom_block.txt"))
            .unwrap_or_default()
            .into(),
    );
    win.set_remote_whitelist_url(cfg.rules.url_remote_whitelist.into());
    win.set_remote_blacklist_url(cfg.rules.url_remote_blacklist.into());
    win.set_remote_blocklist_url(cfg.rules.url_remote_blocklist.into());

    win.set_upd_github_repo(cfg.update.github_repo.into());
    win.set_upd_github_proxy(cfg.update.github_proxy.into());
    win.set_upd_use_local_proxy(cfg.update.use_local_proxy);
}

pub fn sync_live_ui(win: &MainWindow, ctrl: &EngineController) {
    // Skip all UI property updates & software rasterization while minimized to taskbar.
    if win.window().is_minimized() {
        return;
    }

    let snap = ctrl.snapshot();
    let (_, live_mode, live_show_tray_speed, _, _, _) = ctrl.tray_snapshot_sync();
    if win.get_routing_mode().as_str() != live_mode.as_str() {
        win.set_routing_mode(live_mode.as_str().into());
        win.set_routing_mode_idx(routing_mode_to_index(live_mode));
    }
    if win.get_opt_show_tray_speed() != live_show_tray_speed {
        win.set_opt_show_tray_speed(live_show_tray_speed);
    }
    if win.get_proxy_running() != snap.running {
        win.set_proxy_running(snap.running);
    }
    if win.get_naive_running() != snap.naive_running {
        win.set_naive_running(snap.naive_running);
    }
    set_str_if_changed(win.get_active_node_label(), &snap.active_node_label, |s| {
        win.set_active_node_label(s);
    });
    let failover_text = if snap.using_backup {
        "备用节点接管"
    } else {
        "主节点在线"
    };
    set_str_if_changed(win.get_failover_label(), failover_text, |s| {
        win.set_failover_label(s);
    });
    set_str_if_changed(win.get_naive_version(), &snap.naive_version, |s| {
        win.set_naive_version(s);
    });

    let up = fmt_bytes(snap.tx_bytes);
    let down = fmt_bytes(snap.rx_bytes);
    let traffic_summary = format!("↑ {up}   ↓ {down}");
    set_str_if_changed(win.get_traffic_summary(), &traffic_summary, |s| {
        win.set_traffic_summary(s);
    });

    let active_tab = win.get_active_tab();
    if active_tab == 0 || active_tab == 2 {
        let stat_conns = format!("TCP {} · UDP {}", snap.active_tcp, snap.active_udp);
        set_str_if_changed(win.get_stat_conns(), &stat_conns, |s| {
            win.set_stat_conns(s);
        });
    }

    // Update live throughput readouts & 24-sample OLED dot-matrix waveform ONLY when:
    // - traffic delta is non-zero while running,
    // - non-zero samples are decaying back to zero while running, or
    // - once on a `running -> stopped` transition.
    // Idle/stopped ticks perform ZERO Slint property writes (zero software repaints).
    let speed_update = SPEED_HISTORY.with(|cell| {
        let mut h = cell.borrow_mut();
        let now = Instant::now();
        let Some(prev_at) = h.prev_at else {
            h.prev_rx = snap.rx_bytes;
            h.prev_tx = snap.tx_bytes;
            h.prev_at = Some(now);
            h.prev_running = snap.running;
            return None;
        };
        let dt = now.duration_since(prev_at).as_secs_f64().max(0.25);
        let d_rx = snap.rx_bytes.saturating_sub(h.prev_rx);
        let d_tx = snap.tx_bytes.saturating_sub(h.prev_tx);
        h.prev_rx = snap.rx_bytes;
        h.prev_tx = snap.tx_bytes;
        h.prev_at = Some(now);
        let was_running = h.prev_running;
        h.prev_running = snap.running;

        let has_nonzero = h.samples.iter().any(|(d, u)| *d > 0.0 || *u > 0.0);
        if !snap.running {
            if was_running {
                h.samples = [(0.0, 0.0); SPEED_HISTORY_LEN];
                Some((0.0, 0.0, vec![SpeedSample::default(); SPEED_HISTORY_LEN]))
            } else {
                None
            }
        } else if d_rx == 0 && d_tx == 0 && !has_nonzero {
            None
        } else {
            let rx_bps = d_rx as f64 / dt;
            let tx_bps = d_tx as f64 / dt;
            h.samples.rotate_left(1);
            h.samples[SPEED_HISTORY_LEN - 1] = (rx_bps, tx_bps);
            let peak = h
                .samples
                .iter()
                .fold(SPEED_FLOOR_BPS, |acc, (d, u)| acc.max(*d).max(*u));
            let rows = h
                .samples
                .iter()
                .map(|(d, u)| SpeedSample {
                    down_level: normalize_speed_level(*d, peak),
                    up_level: normalize_speed_level(*u, peak),
                })
                .collect();
            Some((rx_bps, tx_bps, rows))
        }
    });
    if let Some((rx_bps, tx_bps, rows)) = speed_update {
        let (down_val, down_unit) = fmt_speed_parts(rx_bps);
        let (up_val, up_unit) = fmt_speed_parts(tx_bps);
        set_str_if_changed(win.get_live_down_val(), &down_val, |s| {
            win.set_live_down_val(s);
        });
        set_str_if_changed(win.get_live_down_unit(), down_unit, |s| {
            win.set_live_down_unit(s);
        });
        set_str_if_changed(win.get_live_up_val(), &up_val, |s| {
            win.set_live_up_val(s);
        });
        set_str_if_changed(win.get_live_up_unit(), up_unit, |s| {
            win.set_live_up_unit(s);
        });
        win.set_speed_samples(ModelRc::from(Rc::new(VecModel::from(rows))));
    }

    if active_tab == 1 || active_tab == 2 {
        let rule_summary = format!(
            "大陆域名: {} | 大陆IP: {}/{} | GFWList: {} | 广告: {}",
            snap.rules.chinalist_domains,
            snap.rules.chnroute_v4,
            snap.rules.chnroute_v6,
            snap.rules.gfwlist_domains,
            snap.rules.adblock_domains
        );
        set_str_if_changed(win.get_rule_summary(), &rule_summary, |s| {
            win.set_rule_summary(s);
        });
    }

    // Only update ticking uptime / connection / log fields when Tab 2 (数据与日志) is
    // actually visible, so keeping the Home tab open while idle incurs 0 software repaints!
    if active_tab == 2 {
        let uptime = fmt_uptime(snap.uptime_secs);
        set_str_if_changed(win.get_stat_upload(), &up, |s| win.set_stat_upload(s));
        set_str_if_changed(win.get_stat_download(), &down, |s| win.set_stat_download(s));
        set_str_if_changed(win.get_stat_uptime(), &uptime, |s| win.set_stat_uptime(s));
        let conn_summary = format!(
            "TCP: {}  |  UDP: {}  |  运行时长: {}",
            snap.active_tcp, snap.active_udp, uptime
        );
        set_str_if_changed(win.get_conn_summary(), &conn_summary, |s| {
            win.set_conn_summary(s);
        });
        let log_tab = win.get_log_tab();
        let log_ver = ctrl.logs().version();
        let changed = LAST_RENDERED_LOGS.with(|c| {
            let prev = c.get();
            if prev != (log_ver, log_tab) {
                c.set((log_ver, log_tab));
                true
            } else {
                false
            }
        });
        if changed {
            let text = format_logs_for_tab(ctrl.logs(), log_tab);
            set_str_if_changed(win.get_log_text(), &text, |s| win.set_log_text(s));
        }
    }
}
