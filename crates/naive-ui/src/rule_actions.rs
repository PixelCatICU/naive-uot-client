use crate::state_sync::{sync_live_ui, sync_static_ui};
use crate::MainWindow;
use naive_core::controller::EngineController;
use naive_core::updater::{rollback_single_rule, update_all_enabled_rules, update_single_rule};
use slint::ComponentHandle;
use std::fs;
use std::sync::Arc;

pub(crate) fn wire_rule_callbacks(
    win: &MainWindow,
    ctrl: &Arc<EngineController>,
    rt: &Arc<tokio::runtime::Runtime>,
) {
    // Reload rules
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_reload_rules(move || {
            c.reload_rules_live();
            if let Some(win) = w.upgrade() {
                sync_live_ui(&win, &c);
                win.set_toast_message("黑白名单规则已热重载生效（不断网）。".into());
            }
        });
    }

    // Single rule update
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_update_single_rule(move |key| {
            let k = key.to_string();
            if let Some(win) = w.upgrade() {
                win.set_toast_message(format!("正在更新规则 [{k}]...").into());
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let cfg = c2.effective_config();
                let res =
                    update_single_rule(&k, &cfg, c2.rules_dir(), c2.is_running_sync(), c2.logs())
                        .await;
                c2.reload_rules_live();
                let msg = match res {
                    Ok(n) => format!("规则 [{k}] 更新完成：{n} 条并已热重载"),
                    Err(e) => format!("规则 [{k}] 更新失败：{e}"),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        sync_static_ui(&win, &c2);
                        sync_live_ui(&win, &c2);
                        win.set_toast_message(msg.into());
                    }
                });
            });
        });
    }

    // Single rule rollback
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_rollback_single_rule(move |key| {
            if let Some(win) = w.upgrade() {
                match rollback_single_rule(key.as_str(), c.rules_dir(), c.logs()) {
                    Ok(()) => {
                        c.reload_rules_live();
                        sync_static_ui(&win, &c);
                        sync_live_ui(&win, &c);
                        win.set_toast_message(format!("已回滚规则 [{key}] 并热重载").into());
                    }
                    Err(e) => win.set_toast_message(e.into()),
                }
            }
        });
    }

    // Batch update all enabled rules
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        let r = rt.clone();
        win.on_update_all_rules(move || {
            if let Some(win) = w.upgrade() {
                win.set_toast_message("正在批量更新黑白名单规则库...".into());
            }
            let w2 = w.clone();
            let c2 = c.clone();
            r.spawn(async move {
                let cfg = c2.effective_config();
                let (ok, fail) =
                    update_all_enabled_rules(&cfg, c2.rules_dir(), c2.is_running_sync(), c2.logs())
                        .await;
                c2.reload_rules_live();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        sync_static_ui(&win, &c2);
                        sync_live_ui(&win, &c2);
                        win.set_toast_message(
                            format!("黑白名单更新完成：成功 {ok}，失败 {fail}").into(),
                        );
                    }
                });
            });
        });
    }

    // Save custom rules & remote subscription URLs
    {
        let w = win.as_weak();
        let c = ctrl.clone();
        win.on_save_custom_rules(move || {
            let Some(win) = w.upgrade() else { return };
            let rdir = c.rules_dir();
            if let Err(e) = fs::create_dir_all(rdir)
                .and_then(|_| {
                    fs::write(
                        rdir.join("custom_direct.txt"),
                        win.get_custom_direct().as_str(),
                    )
                })
                .and_then(|_| {
                    fs::write(
                        rdir.join("custom_proxy.txt"),
                        win.get_custom_proxy().as_str(),
                    )
                })
                .and_then(|_| {
                    fs::write(
                        rdir.join("custom_block.txt"),
                        win.get_custom_block().as_str(),
                    )
                })
            {
                win.set_toast_message(format!("写入本地规则文件失败：{e}").into());
                return;
            }
            let rw = win.get_remote_whitelist_url().trim().to_string();
            let rb = win.get_remote_blacklist_url().trim().to_string();
            let rk = win.get_remote_blocklist_url().trim().to_string();
            if let Err(e) = c.update_config(|cfg| {
                cfg.rules.enable_remote_whitelist = !rw.is_empty();
                cfg.rules.url_remote_whitelist = rw;
                cfg.rules.enable_remote_blacklist = !rb.is_empty();
                cfg.rules.url_remote_blacklist = rb;
                cfg.rules.enable_remote_blocklist = !rk.is_empty();
                cfg.rules.url_remote_blocklist = rk;
            }) {
                win.set_toast_message(format!("保存订阅 URL 失败：{e}").into());
                return;
            }
            c.reload_rules_live();
            sync_live_ui(&win, &c);
            win.set_toast_message("本地黑白名单与远程订阅 URL 已保存并热重载！".into());
        });
    }
}
