use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

pub fn setup_app_menu(app: &AppHandle) -> tauri::Result<()> {
    let about = PredefinedMenuItem::about(app, Some("关于 Bastion"), None)?;
    let check_updates = MenuItem::with_id(app, "menu_check_updates", "检查更新…", true, None::<&str>)?;
    let settings = MenuItem::with_id(app, "menu_settings", "偏好设置…", true, Some("CmdOrCtrl+,"))?;
    let hide = PredefinedMenuItem::hide(app, Some("隐藏 Bastion"))?;
    let hide_others = PredefinedMenuItem::hide_others(app, Some("隐藏其他"))?;
    let show_all = PredefinedMenuItem::show_all(app, Some("全部显示"))?;
    let quit = PredefinedMenuItem::quit(app, Some("退出 Bastion"))?;
    let app_submenu = Submenu::with_items(
        app,
        "Bastion",
        true,
        &[
            &about,
            &PredefinedMenuItem::separator(app)?,
            &check_updates,
            &settings,
            &PredefinedMenuItem::separator(app)?,
            &hide,
            &hide_others,
            &show_all,
            &PredefinedMenuItem::separator(app)?,
            &quit,
        ],
    )?;

    let new_local = MenuItem::with_id(app, "menu_new_local", "新建本地终端", true, Some("CmdOrCtrl+T"))?;
    let quick_connect =
        MenuItem::with_id(app, "menu_quick_connect", "快速连接…", true, Some("CmdOrCtrl+K"))?;
    let close_tab = MenuItem::with_id(app, "menu_close_tab", "关闭标签", true, Some("CmdOrCtrl+W"))?;
    let session_submenu = Submenu::with_items(
        app,
        "会话",
        true,
        &[
            &new_local,
            &quick_connect,
            &PredefinedMenuItem::separator(app)?,
            &close_tab,
        ],
    )?;

    let edit_submenu = Submenu::with_items(
        app,
        "编辑",
        true,
        &[
            &PredefinedMenuItem::undo(app, Some("撤销"))?,
            &PredefinedMenuItem::redo(app, Some("重做"))?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, Some("剪切"))?,
            &PredefinedMenuItem::copy(app, Some("拷贝"))?,
            &PredefinedMenuItem::paste(app, Some("粘贴"))?,
            &PredefinedMenuItem::select_all(app, Some("全选"))?,
        ],
    )?;

    let zoom_in = MenuItem::with_id(app, "menu_zoom_in", "放大字号", true, Some("CmdOrCtrl+="))?;
    let zoom_out = MenuItem::with_id(app, "menu_zoom_out", "缩小字号", true, Some("CmdOrCtrl+-"))?;
    let zoom_reset = MenuItem::with_id(app, "menu_zoom_reset", "重置字号", true, Some("CmdOrCtrl+0"))?;
    let view_submenu = Submenu::with_items(
        app,
        "视图",
        true,
        &[
            &zoom_in,
            &zoom_out,
            &zoom_reset,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::fullscreen(app, Some("进入全屏幕"))?,
        ],
    )?;

    let window_submenu = Submenu::with_items(
        app,
        "窗口",
        true,
        &[
            &PredefinedMenuItem::minimize(app, Some("最小化"))?,
            &PredefinedMenuItem::maximize(app, Some("缩放"))?,
        ],
    )?;

    let menu = Menu::with_items(
        app,
        &[
            &app_submenu,
            &session_submenu,
            &edit_submenu,
            &view_submenu,
            &window_submenu,
        ],
    )?;
    app.set_menu(menu)?;

    app.on_menu_event(|handle, event| match event.id.as_ref() {
        "menu_new_local" => {
            reveal_main_window(handle);
            let _ = handle.emit("bastion://open-local-shell", ());
        }
        "menu_quick_connect" => {
            reveal_main_window(handle);
            let _ = handle.emit("bastion://open-palette", ());
        }
        "menu_settings" => {
            reveal_main_window(handle);
            let _ = handle.emit("bastion://open-settings", ());
        }
        "menu_check_updates" => {
            reveal_main_window(handle);
            let _ = handle.emit("bastion://check-updates", ());
        }
        "menu_close_tab" => {
            let _ = handle.emit("bastion://close-active-tab", ());
        }
        "menu_zoom_in" => {
            let _ = handle.emit("bastion://zoom", 1i32);
        }
        "menu_zoom_out" => {
            let _ = handle.emit("bastion://zoom", -1i32);
        }
        "menu_zoom_reset" => {
            let _ = handle.emit("bastion://zoom", 0i32);
        }
        _ => {}
    });

    Ok(())
}

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "open", "打开 Bastion", true, None::<&str>)?;
    let local_shell_item = MenuItem::with_id(app, "local_shell", "新建本地终端", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出 Bastion", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &local_shell_item, &sep, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id("bastion-tray")
        .menu(&menu)
        .tooltip("Bastion")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => reveal_main_window(app),
            "local_shell" => {
                reveal_main_window(app);
                let _ = app.emit("bastion://open-local-shell", ());
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                reveal_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    let _tray = builder.build(app)?;
    Ok(())
}

pub fn reveal_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}
