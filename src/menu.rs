//! Меню приложения. На macOS без пунктов «Правка» в WebView не работают Cmd+C/V/X/A.

use muda::{Menu, MenuItem, PredefinedMenuItem as P, Submenu, accelerator::Accelerator};

/// `browser` — добавить пункты навигации (для окна профиля).
pub fn build(browser: bool) -> Menu {
    let acc = |s: &str| s.parse::<Accelerator>().ok();
    let profiles = MenuItem::with_id("profiles", "Профили…", true, acc("CmdOrCtrl+Shift+P"));
    let app = Submenu::with_items(
        "minibrowser",
        true,
        &[
            &P::about(None, Some(muda::AboutMetadata {
                name: Some("minibrowser".into()),
                version: Some(env!("CARGO_PKG_VERSION").into()),
                ..Default::default()
            })),
            &P::separator(),
            &profiles,
            &P::separator(),
            &P::hide(None),
            &P::quit(None),
        ],
    )
    .unwrap();
    let edit = Submenu::with_items(
        "Правка",
        true,
        &[
            &P::undo(None),
            &P::redo(None),
            &P::separator(),
            &P::cut(None),
            &P::copy(None),
            &P::paste(None),
            &P::select_all(None),
        ],
    )
    .unwrap();
    let window =
        Submenu::with_items("Окно", true, &[&P::minimize(None), &P::fullscreen(None)]).unwrap();
    if !browser {
        return Menu::with_items(&[&app, &edit, &window]).unwrap();
    }
    let nav = Submenu::with_items(
        "Навигация",
        true,
        &[
            &MenuItem::with_id("tab_new", "Новая вкладка", true, acc("CmdOrCtrl+T")),
            &MenuItem::with_id("tab_close", "Закрыть вкладку", true, acc("CmdOrCtrl+W")),
            &MenuItem::with_id("tab_prev", "Предыдущая вкладка", true, acc("CmdOrCtrl+Shift+BracketLeft")),
            &MenuItem::with_id("tab_next", "Следующая вкладка", true, acc("CmdOrCtrl+Shift+BracketRight")),
            &P::separator(),
            &MenuItem::with_id("focus_addr", "Адресная строка", true, acc("CmdOrCtrl+L")),
            &MenuItem::with_id("reload", "Обновить", true, acc("CmdOrCtrl+R")),
            &MenuItem::with_id("back", "Назад", true, acc("CmdOrCtrl+BracketLeft")),
            &MenuItem::with_id("forward", "Вперёд", true, acc("CmdOrCtrl+BracketRight")),
        ],
    )
    .unwrap();
    let bookmarks = Submenu::with_items(
        "Закладки",
        true,
        &[
            &MenuItem::with_id("bookmarks", "Все закладки…", true, acc("CmdOrCtrl+Shift+B")),
            &MenuItem::with_id("bookmark", "Добавить/убрать закладку", true, acc("CmdOrCtrl+D")),
        ],
    )
    .unwrap();
    Menu::with_items(&[&app, &edit, &nav, &bookmarks, &window]).unwrap()
}

/// На Mac в окне каждого SSH-профиля, доступного Claude US.
#[cfg(target_os = "macos")]
pub fn desktop_link(menu: &Menu, linked: bool) {
    let items = menu.items();
    let Some(app) = items.first().and_then(|item| item.as_submenu()) else { return; };
    let current = app.items().into_iter().position(|item| item.id().0 == "desktop_open");
    match (linked, current) {
        (true, None) => {
            let item = MenuItem::with_id("desktop_open", "Открыть Claude US", true, None);
            let _ = app.insert(&item, 3);
        }
        (false, Some(index)) => { app.remove_at(index); }
        _ => {}
    }
}
