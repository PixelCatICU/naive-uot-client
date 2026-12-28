use crate::format::{concurrency_from_index, latency_level_for};
use crate::node_form::{
    cleanup_ui_after_node_delete, populate_node_form_for_edit, reset_node_form,
    upsert_node_in_config, validate_node_form,
};
use crate::state_sync::{
    remove_cached_latency, set_node_latency, sync_live_ui, sync_static_ui,
};
use crate::{AtomicResetGuard, MainWindow, PlatformBridge};
use naive_core::controller::EngineController;
use naive_core::uri::{format_naive_uri, parse_import_text, render_qr_rgba};
use slint::{ComponentHandle, Image, Rgba8Pixel, SharedPixelBuffer};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Semaphore;

const MAX_CONCURRENT_NODE_PROBES: usize = 3;

pub(crate) fn wire_node_callbacks(
    win: &MainWindow,
    ctrl: &Arc<EngineController>,
    rt: &Arc<tokio::runtime::Runtime>,
    bridge: &Arc<dyn PlatformBridge>,
    toggling: &Arc<AtomicBool>,
) {
    let testing_all = Arc::new(AtomicBool::new(false));

    // Three-way connectivity probe
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_run_probe(move || {
            if let Some(win) = w.upgrade() {
                win.set_probe_cn("测速中...".into());
                win.set_probe_tcp("测速中...".into());
                win.set_probe_uot("测速中...".into());
                win.set_probe_cn_level(1);
                win.set_probe_tcp_level(1);
                win.set_probe_uot_level(1);
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let rep = c2.probe_connectivity().await;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        let fmt = |ok: bool, ms: u64, d: String| {
                            if ok {
                                format!("正常 {ms} ms")
                            } else {
                                format!("失败 ({d})")
                            }
                        };
                        win.set_probe_cn_level(latency_level_for(
                            rep.direct_cn.ok,
                            rep.direct_cn.latency_ms,
                        ));
                        win.set_probe_tcp_level(latency_level_for(
                            rep.proxy_tcp.ok,
                            rep.proxy_tcp.latency_ms,
                        ));
                        win.set_probe_uot_level(latency_level_for(
                            rep.proxy_uot.ok,
                            rep.proxy_uot.latency_ms,
                        ));
                        win.set_probe_cn(
                            fmt(rep.direct_cn.ok, rep.direct_cn.latency_ms, rep.direct_cn.detail)
                                .into(),
                        );
                        win.set_probe_tcp(
                            fmt(rep.proxy_tcp.ok, rep.proxy_tcp.latency_ms, rep.proxy_tcp.detail)
                                .into(),
                        );
                        win.set_probe_uot(
                            fmt(rep.proxy_uot.ok, rep.proxy_uot.latency_ms, rep.proxy_uot.detail)
                                .into(),
                        );
                    }
                });
            });
        });
    }

    // Batch test all nodes with bounded concurrency (max 3) and re-entrancy guard
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        let guard_flag = testing_all.clone();
        win.on_test_all_nodes(move || {
            let node_ids: Vec<String> = c.config().nodes.into_iter().map(|n| n.id).collect();
            if node_ids.is_empty() {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message("暂无节点可测速，请先添加或导入节点".into());
                }
                return;
            }
            if guard_flag.swap(true, Ordering::AcqRel) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message("正在进行批量连通性测试，请稍候...".into());
                }
                return;
            }

            let total = node_ids.len();
            if let Some(win) = w.upgrade() {
                win.set_testing_all_nodes(true);
                win.set_batch_test_status(format!("测速中 0/{total}").into());
                for id in &node_ids {
                    set_node_latency(&win, id, "测速中".to_string(), 1);
                }
            }

            let w2 = w.clone();
            let c2 = c.clone();
            let g2 = guard_flag.clone();
            r.spawn(async move {
                let _reset = AtomicResetGuard(g2);
                let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_NODE_PROBES));
                let completed = Arc::new(AtomicUsize::new(0));
                let ok_count = Arc::new(AtomicUsize::new(0));
                let mut handles = Vec::with_capacity(total);

                for id_s in node_ids {
                    let Ok(permit) = sem.clone().acquire_owned().await else {
                        break;
                    };
                    let c_task = c2.clone();
                    let w_task = w2.clone();
                    let done_cnt = completed.clone();
                    let ok_cnt = ok_count.clone();
                    handles.push(tokio::spawn(async move {
                        let _permit = permit;
                        let res = c_task.test_node_latency(&id_s).await;
                        let level = latency_level_for(res.ok, res.latency_ms);
                        let badge = if res.ok {
                            ok_cnt.fetch_add(1, Ordering::AcqRel);
                            format!("{} ms", res.latency_ms)
                        } else {
                            "超时".to_string()
                        };
                        let finished = done_cnt.fetch_add(1, Ordering::AcqRel) + 1;
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(win) = w_task.upgrade() {
                                set_node_latency(&win, &id_s, badge, level);
                                win.set_batch_test_status(format!("测速中 {finished}/{total}").into());
                            }
                        });
                    }));
                }

                for h in handles {
                    let _ = h.await;
                }

                let ok = ok_count.load(Ordering::Acquire);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        win.set_testing_all_nodes(false);
                        win.set_batch_test_status(format!("{ok}/{total} 可用").into());
                        win.set_toast_message(
                            format!("节点连通性测试完成：{ok}/{total} 个节点可用").into(),
                        );
                    }
                });
            });
        });
    }

    // Add or Edit manual node (with strict validation + in-place update preserving advanced fields)
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let b = bridge.clone();
        let tg = toggling.clone();
        win.on_add_manual_node(move || {
            let Some(win) = w.upgrade() else { return };
            let form = match validate_node_form(
                win.get_form_remark().as_str(),
                win.get_form_server().as_str(),
                win.get_form_port().as_str(),
                win.get_form_protocol().as_str(),
                win.get_form_uot().as_str(),
                win.get_form_username().to_string(),
                win.get_form_password().to_string(),
                win.get_form_padding(),
                concurrency_from_index(win.get_form_concurrency_idx()),
                win.get_form_no_pq(),
                win.get_form_host_ip().as_str(),
            ) {
                Ok(v) => v,
                Err(msg) => {
                    win.set_toast_message(msg.into());
                    return;
                }
            };

            let editing_id = win.get_editing_node_id().trim().to_string();
            let editing_opt = if editing_id.is_empty() {
                None
            } else {
                Some(editing_id.as_str())
            };

            let mut upsert_res: Result<(String, bool), &'static str> = Err("未保存");
            let save_res = c.update_config(|cfg| {
                upsert_res = upsert_node_in_config(cfg, editing_opt, form.clone());
            });
            if let Err(e) = save_res {
                win.set_toast_message(format!("保存节点失败：{e}").into());
                return;
            }
            let (saved_id, was_edit) = match upsert_res {
                Ok(v) => v,
                Err(msg) => {
                    reset_node_form(&win);
                    sync_static_ui(&win, &c);
                    sync_live_ui(&win, &c);
                    win.set_toast_message(msg.into());
                    return;
                }
            };

            if was_edit {
                remove_cached_latency(&saved_id);
            }

            reset_node_form(&win);
            sync_static_ui(&win, &c);
            sync_live_ui(&win, &c);

            if was_edit {
                let cfg = c.config();
                let affects_live_upstream = cfg.active_node().is_some_and(|n| n.id == saved_id)
                    || cfg.backup_node().is_some_and(|n| n.id == saved_id);
                if affects_live_upstream && c.is_running_sync() {
                    if !tg.swap(true, Ordering::AcqRel) {
                        win.set_toast_message("正在无感热切换节点...".into());
                        let w2 = w.clone();
                        let c2 = c.clone();
                        let b2 = b.clone();
                        let tg2 = tg.clone();
                        std::thread::spawn(move || {
                            let _guard = AtomicResetGuard(tg2);
                            let msg = match b2.hot_swap_node(c2.clone()) {
                                Ok(()) => "节点修改已保存并热重载生效！".to_string(),
                                Err(e) => format!("节点修改已保存，但热重载失败：{e}"),
                            };
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = w2.upgrade() {
                                    sync_live_ui(&win, &c2);
                                    win.set_toast_message(msg.into());
                                }
                            });
                        });
                    } else {
                        win.set_toast_message("节点修改已保存（当前正在切换代理，请稍后重试）。".into());
                    }
                } else {
                    win.set_toast_message("节点修改已保存！".into());
                }
            } else {
                win.set_toast_message("节点已保存！".into());
            }
        });
    }

    // Open edit-node drawer pre-populated with existing NodeConfig
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_edit_node(move |id| {
            let Some(win) = w.upgrade() else { return };
            let cfg = c.config();
            let Some(node) = cfg.nodes.iter().find(|n| n.id == id.as_str()) else {
                win.set_toast_message("未找到该节点，无法编辑".into());
                return;
            };
            populate_node_form_for_edit(&win, node);
        });
    }

    // Cancel editing node & reset form
    {
        let w = win.as_weak();
        win.on_cancel_edit_node(move || {
            if let Some(win) = w.upgrade() {
                reset_node_form(&win);
            }
        });
    }

    // Batch import nodes
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_import_nodes_batch(move || {
            let Some(win) = w.upgrade() else { return };
            let parsed = parse_import_text(win.get_import_text().as_str());
            if parsed.is_empty() {
                win.set_toast_message("未识别出有效 naive+https:// 链接或 JSON 节点".into());
                return;
            }
            let count = parsed.len();
            if let Err(e) = c.update_config(|cfg| {
                for n in parsed {
                    if cfg.active_node_id.is_empty() {
                        cfg.active_node_id = n.id.clone();
                    }
                    cfg.nodes.push(n);
                }
            }) {
                win.set_toast_message(format!("导入保存失败：{e}").into());
                return;
            }
            win.set_import_text("".into());
            win.set_show_add_drawer(false);
            sync_static_ui(&win, &c);
            sync_live_ui(&win, &c);
            win.set_toast_message(format!("成功导入 {count} 个节点！").into());
        });
    }

    // Node actions (primary, backup, test, QR, delete, Android QR scan)
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let b = bridge.clone();
        let tg = toggling.clone();
        win.on_select_primary_node(move |id| {
            let id_s = id.to_string();
            let already_active = c.config().active_node().is_some_and(|n| n.id == id_s);
            let need_hot_swap = c.is_running_sync() && !already_active;
            let swap_guard = if need_hot_swap {
                if tg.swap(true, Ordering::AcqRel) {
                    if let Some(win) = w.upgrade() {
                        win.set_toast_message("代理正在切换中，请稍后再试...".into());
                    }
                    return;
                }
                Some(AtomicResetGuard(tg.clone()))
            } else {
                None
            };
            if let Err(e) = c.update_config(|cfg| {
                cfg.active_node_id = id_s.clone();
                if cfg.backup_node_id == id_s {
                    cfg.backup_node_id.clear();
                }
            }) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message(format!("切换主节点失败：{e}").into());
                }
                return;
            }
            if let Some(win) = w.upgrade() {
                sync_static_ui(&win, &c);
                sync_live_ui(&win, &c);
                if let Some(guard) = swap_guard {
                    win.set_toast_message("正在无感热切换节点...".into());
                    let w2 = w.clone();
                    let c2 = c.clone();
                    let b2 = b.clone();
                    std::thread::spawn(move || {
                        let _guard = guard;
                        let msg = match b2.hot_swap_node(c2.clone()) {
                            Ok(()) => "节点已热切换并立即生效！".to_string(),
                            Err(e) => format!("主节点已保存，但热切换失败：{e}"),
                        };
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(win) = w2.upgrade() {
                                sync_live_ui(&win, &c2);
                                win.set_toast_message(msg.into());
                            }
                        });
                    });
                } else {
                    win.set_toast_message("已切换为主节点。".into());
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let b = bridge.clone();
        let tg = toggling.clone();
        win.on_select_backup_node(move |id| {
            let id_s = id.to_string();
            if c.config().active_node_id == id_s {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message("该节点已是主节点，请选择其他节点作为备用节点。".into());
                }
                return;
            }
            let swap_guard = if c.is_running_sync() {
                if tg.swap(true, Ordering::AcqRel) {
                    if let Some(win) = w.upgrade() {
                        win.set_toast_message("代理正在切换中，请稍后再试...".into());
                    }
                    return;
                }
                Some(AtomicResetGuard(tg.clone()))
            } else {
                None
            };
            if let Err(e) = c.update_config(|cfg| {
                cfg.backup_node_id = id_s;
                cfg.failover_enabled = true;
            }) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message(format!("设置备用节点失败：{e}").into());
                }
                return;
            }
            if let Some(win) = w.upgrade() {
                sync_static_ui(&win, &c);
                sync_live_ui(&win, &c);
                if let Some(guard) = swap_guard {
                    win.set_toast_message("正在热启用备用节点故障转移...".into());
                    let w2 = w.clone();
                    let c2 = c.clone();
                    let b2 = b.clone();
                    std::thread::spawn(move || {
                        let _guard = guard;
                        let msg = match b2.hot_swap_node(c2.clone()) {
                            Ok(()) => "已设为故障转移备用节点并立即热生效！".to_string(),
                            Err(e) => format!("备用节点已保存，但热生效失败：{e}"),
                        };
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(win) = w2.upgrade() {
                                sync_live_ui(&win, &c2);
                                win.set_toast_message(msg.into());
                            }
                        });
                    });
                } else {
                    win.set_toast_message("已设为故障转移备用节点并开启主备切换。".into());
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_test_node(move |id| {
            let id_s = id.to_string();
            if let Some(win) = w.upgrade() {
                set_node_latency(&win, &id_s, "测速中".to_string(), 1);
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let res = c2.test_node_latency(&id_s).await;
                let level = latency_level_for(res.ok, res.latency_ms);
                let (badge, msg) = if res.ok {
                    (
                        format!("{} ms", res.latency_ms),
                        format!("节点测速正常：{} ms", res.latency_ms),
                    )
                } else {
                    (
                        "超时".to_string(),
                        format!("节点测速失败：{}", res.detail),
                    )
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        set_node_latency(&win, &id_s, badge, level);
                        win.set_toast_message(msg.into());
                    }
                });
            });
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_show_node_qr(move |id| {
            let Some(win) = w.upgrade() else { return };
            let cfg = c.config();
            let Some(node) = cfg.nodes.iter().find(|n| n.id == id.as_str()) else {
                win.set_toast_message("未找到该节点，无法生成二维码".into());
                return;
            };
            let uri = format_naive_uri(node);
            match render_qr_rgba(&uri, 5) {
                Ok((qw, qh, rgba)) => {
                    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(qw, qh);
                    buf.make_mut_bytes().copy_from_slice(&rgba);
                    win.set_qr_image(Image::from_rgba8(buf));
                    win.set_qr_title(node.display_label().into());
                    win.set_qr_uri(uri.into());
                    win.set_qr_visible(true);
                }
                Err(e) => {
                    win.set_toast_message(format!("二维码生成失败：{e}").into());
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_delete_node(move |id| {
            let id_s = id.to_string();
            let was_active = c.config().active_node_id == id_s;
            if let Err(e) = c.update_config(|cfg| {
                cfg.nodes.retain(|n| n.id != id_s);
                if cfg.active_node_id == id_s {
                    cfg.active_node_id = cfg.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
                }
                if cfg.backup_node_id == id_s {
                    cfg.backup_node_id.clear();
                }
            }) {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message(format!("删除节点失败：{e}").into());
                }
                return;
            }
            remove_cached_latency(&id_s);
            if let Some(win) = w.upgrade() {
                cleanup_ui_after_node_delete(&win, &id_s);
                sync_static_ui(&win, &c);
                sync_live_ui(&win, &c);
                if was_active && c.is_running_sync() {
                    win.set_toast_message(
                        "已删除原主节点；当前隧道仍在运行，请重启总开关应用新配置。".into(),
                    );
                } else {
                    win.set_toast_message("节点已删除。".into());
                }
            }
        });
    }
    {
        let w = win.as_weak();
        let b = bridge.clone();
        win.on_scan_qr_android(move || {
            if let Err(e) = b.request_qr_scan() {
                if let Some(win) = w.upgrade() {
                    win.set_toast_message(e.into());
                }
            }
        });
    }
}
