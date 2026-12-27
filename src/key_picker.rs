//! Native file picker for the SSH profile editor. Only a path returns to the form.
use std::path::PathBuf;
use tao::window::Window;

const TITLE: &str = "Выберите закрытый ключ SSH";
const NO_PATH: &str = "Не удалось получить путь к файлу ключа.";

pub fn choose(window: &Window) -> Result<Option<PathBuf>, String> {
    let initial = dirs::home_dir()
        .map(|p| p.join(".ssh"))
        .filter(|p| p.is_dir());
    let Some(path) = select(window, initial)? else {
        return Ok(None);
    };
    // The single-line path input must round-trip the exact filename.
    let text = path.to_str().ok_or(NO_PATH)?;
    if text.trim() != text || text.contains(['\r', '\n']) || !path.is_file() {
        return Err(NO_PATH.into());
    }
    Ok(Some(path))
}

#[cfg(target_os = "macos")]
fn select(_window: &Window, initial: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
    use objc2_foundation::{NSString, NSURL};

    let mtm = MainThreadMarker::new().ok_or("Выбор файла доступен только в главном потоке.")?;
    let panel = NSOpenPanel::openPanel(mtm);
    panel.setMessage(Some(&NSString::from_str(TITLE)));
    panel.setCanChooseDirectories(false);
    panel.setCanChooseFiles(true);
    panel.setAllowsMultipleSelection(false);
    panel.setShowsHiddenFiles(true);
    if let Some(url) = initial.and_then(NSURL::from_directory_path) {
        panel.setDirectoryURL(Some(&url));
    }
    if panel.runModal() != NSModalResponseOK {
        return Ok(None);
    }
    panel
        .URL()
        .filter(|u| u.isFileURL())
        .and_then(|u| u.to_file_path())
        .map(Some)
        .ok_or_else(|| NO_PATH.into())
}

#[cfg(target_os = "linux")]
fn select(window: &Window, initial: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
    use gtk::prelude::*;
    use tao::platform::unix::WindowExtUnix;

    let dialog = gtk::FileChooserNative::new(
        Some(TITLE),
        Some(window.gtk_window()),
        gtk::FileChooserAction::Open,
        Some("Выбрать"),
        Some("Отмена"),
    );
    dialog.set_local_only(true);
    dialog.set_show_hidden(true);
    if let Some(dir) = initial {
        dialog.set_current_folder(dir);
    }
    if dialog.run() != gtk::ResponseType::Accept {
        return Ok(None);
    }
    dialog.filename().map(Some).ok_or_else(|| NO_PATH.into())
}

#[cfg(windows)]
fn select(window: &Window, initial: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use tao::platform::windows::WindowExtWindows;
    use windows_sys::Win32::UI::Controls::Dialogs::*;

    let title: Vec<u16> = TITLE.encode_utf16().chain([0]).collect();
    let dir = initial.map(|p| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>());
    let mut file = vec![0u16; 32768];
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: window.hwnd() as _,
        lpstrTitle: title.as_ptr(),
        lpstrInitialDir: dir.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file.len() as u32,
        Flags: OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_DONTADDTORECENT
            | OFN_EXPLORER
            | OFN_FORCESHOWHIDDEN
            | OFN_HIDEREADONLY
            | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    // SAFETY: The owner and all UTF-16 buffers outlive this synchronous call.
    // nMaxFile includes space for the terminating zero.
    if unsafe { GetOpenFileNameW(&mut dialog) } == 0 {
        // SAFETY: This reads the last common-dialog error on the calling thread.
        let code = unsafe { CommDlgExtendedError() };
        return if code == 0 {
            Ok(None)
        } else {
            Err(format!(
                "Не удалось открыть окно выбора файла (код {code})."
            ))
        };
    }
    let len = file.iter().position(|&c| c == 0).ok_or(NO_PATH)?;
    Ok(Some(PathBuf::from(OsString::from_wide(&file[..len]))))
}
