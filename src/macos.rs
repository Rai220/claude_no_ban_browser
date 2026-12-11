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
