//! Finder reads the bundle icon. Set the same artwork on each running
//! process so the launcher, profiles and standalone Desktop retain their identity.

pub fn set_browser_icon() {
    set_app_icon(include_bytes!("../assets/browser-icon.png"));
}

pub fn set_desktop_icon() {
    set_app_icon(include_bytes!("../assets/icon.png"));
}

/// Вызывать в главном потоке после создания цикла событий.
fn set_app_icon(png: &[u8]) {
    use objc2::{AllocAnyThread, MainThreadMarker};
    use objc2_app_kit::{NSApplication, NSImage};
    use objc2_foundation::NSData;

    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let data = NSData::with_bytes(png);
    if let Some(image) = NSImage::initWithData(NSImage::alloc(), &data) {
        let app = NSApplication::sharedApplication(mtm);
        unsafe { app.setApplicationIconImage(Some(&image)) };
    }
}

/// Сделать этот процесс активным (вызывается окном профиля по запросу лаунчера).
pub fn activate_self() {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSApplication;
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let app = NSApplication::sharedApplication(mtm);
    app.unhide(None);
    app.activate();
}

/// Лаунчер (активное приложение) уступает активацию процессу `pid` и активирует его:
/// с macOS 14 активация «кооперативная», без уступки система может её проигнорировать.
pub fn yield_and_activate(pid: i32) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSApplicationActivationOptions, NSRunningApplication};
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let Some(target) = NSRunningApplication::runningApplicationWithProcessIdentifier(pid) else {
        return;
    };
    NSApplication::sharedApplication(mtm).yieldActivationToApplication(&target);
    target.unhide();
    target.activateWithOptions(NSApplicationActivationOptions::ActivateAllWindows);
}

/// Конфигурация WKWebView, у которой всё хранилище сайтов (cookies, localStorage,
/// IndexedDB, кэш, service workers, HSTS…) лежит в `dir`, а не в ~/Library/WebKit.
///
/// Публичного API для этого в WebKit нет: используется `_WKWebsiteDataStoreConfiguration
/// initWithDirectory:` (на нём построен и публичный `dataStoreForIdentifier:`).
pub fn custom_store_supported() -> bool {
    use objc2::runtime::AnyClass;
    use objc2::{ClassType, sel};
    AnyClass::get(c"_WKWebsiteDataStoreConfiguration")
        .is_some_and(|c| c.instance_method(sel!(initWithDirectory:)).is_some())
        && objc2_web_kit::WKWebsiteDataStore::class()
            .instance_method(sel!(_initWithConfiguration:))
            .is_some()
}

pub fn profile_store(
    profile: &crate::profile::Profile,
) -> Result<objc2::rc::Retained<objc2_web_kit::WKWebsiteDataStore>, String> {
    use objc2::MainThreadMarker;
    use objc2_foundation::NSUUID;
    use objc2_web_kit::WKWebsiteDataStore;

    let mtm = MainThreadMarker::new().ok_or("WebKit требует главный поток")?;
    if custom_store_supported() {
        let dir = profile.web_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        // Ошибка каталога не должна незаметно переключать профиль на другое хранилище.
        return web_store_in(&dir).ok_or_else(|| "не удалось открыть хранилище профиля".into());
    }
    // Для macOS 14+ без поддержки собственного пути используем только именованное
    // хранилище WebKit. Нулевые и повторяющиеся UUID отклоняются при запуске.
    let id = NSUUID::from_bytes(profile.store_identifier()?);
    // SAFETY: вызывается на главном потоке после проверки версии macOS.
    let store = unsafe { WKWebsiteDataStore::dataStoreForIdentifier(&id, mtm) };
    if unsafe { store.identifier() }.as_deref() != Some(&*id) {
        return Err("WebKit вернул хранилище другого профиля".into());
    }
    Ok(store)
}

fn web_store_in(dir: &std::path::Path) -> Option<objc2::rc::Retained<objc2_web_kit::WKWebsiteDataStore>> {
    use objc2::rc::{Allocated, Retained};
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2::{MainThreadMarker, msg_send};
    use objc2_foundation::{NSString, NSURL};
    use objc2_web_kit::WKWebsiteDataStore;

    let mtm = MainThreadMarker::new()?;
    let conf_cls = AnyClass::get(c"_WKWebsiteDataStoreConfiguration")?;
    let path = NSString::from_str(dir.to_str()?);
    let url = NSURL::fileURLWithPath_isDirectory(&path, true);
    unsafe {
        let conf: Allocated<AnyObject> = msg_send![conf_cls, alloc];
        let conf: Option<Retained<AnyObject>> = msg_send![conf, initWithDirectory: &*url];
        let conf = conf?;
        let store: Allocated<WKWebsiteDataStore> = mtm.alloc();
        let store: Option<Retained<WKWebsiteDataStore>> = msg_send![store, _initWithConfiguration: &*conf];
        let store = store?;
        if !store.isPersistent() {
            return None;
        }
        Some(store)
    }
}

mod popup;
pub use popup::PopupDelegate;
