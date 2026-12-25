//! Интеграция с macOS: иконка приложения и вывод окна профиля на передний план.
//! В .app-бандле иконку берёт Finder/Dock из AppIcon.icns (см. scripts/bundle.sh);
//! при запуске «голого» бинарника ставим её сами.

#[cfg(target_os = "macos")]
const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

/// Вызывать в главном потоке после создания цикла событий.
#[cfg(target_os = "macos")]
pub fn set_app_icon() {
    use objc2::{AllocAnyThread, MainThreadMarker};
    use objc2_app_kit::{NSApplication, NSImage};
    use objc2_foundation::NSData;

    let Some(mtm) = MainThreadMarker::new() else { return };
    let data = NSData::with_bytes(ICON_PNG);
    if let Some(image) = NSImage::initWithData(NSImage::alloc(), &data) {
        let app = NSApplication::sharedApplication(mtm);
        unsafe { app.setApplicationIconImage(Some(&image)) };
    }
}

#[cfg(not(target_os = "macos"))]
pub fn set_app_icon() {}

/// Сделать этот процесс активным (вызывается окном профиля по запросу лаунчера).
#[cfg(target_os = "macos")]
pub fn activate_self() {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSApplication;
    let Some(mtm) = MainThreadMarker::new() else { return };
    let app = NSApplication::sharedApplication(mtm);
    app.unhide(None);
    app.activate();
}

/// Лаунчер (активное приложение) уступает активацию процессу `pid` и активирует его:
/// с macOS 14 активация «кооперативная», без уступки система может её проигнорировать.
#[cfg(target_os = "macos")]
pub fn yield_and_activate(pid: i32) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSApplicationActivationOptions, NSRunningApplication};
    let Some(mtm) = MainThreadMarker::new() else { return };
    let Some(target) = NSRunningApplication::runningApplicationWithProcessIdentifier(pid) else {
        return;
    };
    NSApplication::sharedApplication(mtm).yieldActivationToApplication(&target);
    target.unhide();
    target.activateWithOptions(NSApplicationActivationOptions::ActivateAllWindows);
}

#[cfg(not(target_os = "macos"))]
pub fn activate_self() {}

#[cfg(not(target_os = "macos"))]
pub fn yield_and_activate(_pid: i32) {}

/// Конфигурация WKWebView, у которой всё хранилище сайтов (cookies, localStorage,
/// IndexedDB, кэш, service workers, HSTS…) лежит в `dir`, а не в ~/Library/WebKit.
///
/// Публичного API для этого в WebKit нет: используется `_WKWebsiteDataStoreConfiguration
/// initWithDirectory:` (на нём построен и публичный `dataStoreForIdentifier:`).
#[cfg(target_os = "macos")]
pub fn custom_store_supported() -> bool {
    use objc2::runtime::AnyClass;
    use objc2::{ClassType, sel};
    AnyClass::get(c"_WKWebsiteDataStoreConfiguration")
        .is_some_and(|c| c.instance_method(sel!(initWithDirectory:)).is_some())
        && objc2_web_kit::WKWebsiteDataStore::class()
            .instance_method(sel!(_initWithConfiguration:))
            .is_some()
}

#[cfg(target_os = "macos")]
pub fn profile_store(profile: &crate::profile::Profile) -> Result<objc2::rc::Retained<objc2_web_kit::WKWebsiteDataStore>, String> {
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

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
mod popup;
#[cfg(target_os = "macos")]
pub use popup::PopupDelegate;
