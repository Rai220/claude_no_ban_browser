//! Native dialogs for SSH key files and local CLI project folders.
use std::path::{Path, PathBuf};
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

const PROJECT_TITLE: &str = "Выберите папку проекта для Claude Code";
const BAD_PROJECT: &str = "Выберите отдельную локальную папку проекта без запятых и кавычек.";
const TOO_BROAD: &str = "Выберите внутри диска или домашней папки отдельный каталог проекта.";

pub fn choose_project(window: &Window) -> Result<Option<PathBuf>, String> {
    let Some(path) = project_dialog(window)? else {
        return Ok(None);
    };
    let home = dirs::home_dir().ok_or("Не удалось определить домашнюю папку.")?;
    project_path(&path, &home).map(Some)
}

fn project_path(selected: &Path, home: &Path) -> Result<PathBuf, String> {
    if !selected.is_absolute() || selected.to_string_lossy().starts_with("//") {
        return Err(BAD_PROJECT.into());
    }
    #[cfg(windows)]
    if !local_folder(selected) {
        return Err(BAD_PROJECT.into());
    }
    let path = selected.canonicalize().map_err(|_| BAD_PROJECT)?;
    let home = home.canonicalize().map_err(|_| BAD_PROJECT)?;
    let text = path.to_str().ok_or(BAD_PROJECT)?;
    if text.contains([',', '"', '\r', '\n']) || !local_folder(&path) || !path.is_dir() {
        return Err(BAD_PROJECT.into());
    }
    // An ancestor of the home folder would expose its entire contents too.
    #[cfg(windows)]
    let contains_home =
        Path::new(&home.to_string_lossy().to_lowercase()).starts_with(text.to_lowercase());
    #[cfg(not(windows))]
    let contains_home = home.starts_with(&path);
    if path.parent().is_none() || contains_home {
        return Err(TOO_BROAD.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let parent = path.parent().ok_or(TOO_BROAD)?;
        if path.metadata().map_err(|_| BAD_PROJECT)?.dev()
            != parent.metadata().map_err(|_| BAD_PROJECT)?.dev()
        {
            return Err(TOO_BROAD.into());
        }
    }
    // Windows canonicalize() adds a verbatim prefix. Podman expects C:\project.
    #[cfg(windows)]
    let path = PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text));
    Ok(path)
}

#[cfg(windows)]
fn local_folder(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows_sys::Win32::System::WindowsProgramming::{
        DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE,
    };

    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return false;
    };
    let drive = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: drive is a NUL-terminated drive root valid for this call.
    matches!(
        unsafe { GetDriveTypeW(drive.as_ptr()) },
        DRIVE_FIXED | DRIVE_RAMDISK | DRIVE_REMOVABLE
    )
}

#[cfg(target_os = "macos")]
fn local_folder(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(name) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path is NUL-terminated and statfs initializes the struct on success.
    unsafe {
        libc::statfs(name.as_ptr(), info.as_mut_ptr()) == 0
            && info.assume_init().f_flags & libc::MNT_LOCAL as u32 != 0
    }
}

#[cfg(target_os = "linux")]
fn local_folder(path: &Path) -> bool {
    use gtk::gio::{Cancellable, File, prelude::FileExt};
    File::for_path(path)
        .query_filesystem_info("filesystem::remote", None::<&Cancellable>)
        .is_ok_and(|info| !info.boolean("filesystem::remote"))
}

#[cfg(target_os = "macos")]
fn project_dialog(_window: &Window) -> Result<Option<PathBuf>, String> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
    use objc2_foundation::NSString;
    let mtm = MainThreadMarker::new().ok_or("Выбор папки доступен только в главном потоке.")?;
    let panel = NSOpenPanel::openPanel(mtm);
    panel.setMessage(Some(&NSString::from_str(PROJECT_TITLE)));
    panel.setCanChooseDirectories(true);
    panel.setCanChooseFiles(false);
    panel.setAllowsMultipleSelection(false);
    panel.setResolvesAliases(true);
    if panel.runModal() != NSModalResponseOK {
        return Ok(None);
    }
    panel
        .URL()
        .filter(|url| url.isFileURL())
        .and_then(|url| url.to_file_path())
        .map(Some)
        .ok_or_else(|| BAD_PROJECT.into())
}

#[cfg(target_os = "linux")]
fn project_dialog(window: &Window) -> Result<Option<PathBuf>, String> {
    use gtk::prelude::*;
    use tao::platform::unix::WindowExtUnix;
    let dialog = gtk::FileChooserNative::new(
        Some(PROJECT_TITLE),
        Some(window.gtk_window()),
        gtk::FileChooserAction::SelectFolder,
        Some("Выбрать"),
        Some("Отмена"),
    );
    dialog.set_local_only(true);
    if dialog.run() != gtk::ResponseType::Accept {
        return Ok(None);
    }
    dialog
        .filename()
        .map(Some)
        .ok_or_else(|| BAD_PROJECT.into())
}

#[cfg(windows)]
fn project_dialog(window: &Window) -> Result<Option<PathBuf>, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use tao::platform::windows::WindowExtWindows;
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{
        BIF_EDITBOX, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW, GPFIDL_DEFAULT,
        SHBrowseForFolderW, SHGetPathFromIDListEx,
    };

    let title: Vec<u16> = PROJECT_TITLE.encode_utf16().chain([0]).collect();
    let mut display = [0u16; 260];
    let mut path = vec![0u16; 32768];
    let dialog = BROWSEINFOW {
        hwndOwner: window.hwnd() as _,
        pszDisplayName: display.as_mut_ptr(),
        lpszTitle: title.as_ptr(),
        ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX,
        ..Default::default()
    };
    // SAFETY: The UI thread and all buffers outlive the modal call. Both S_OK
    // and S_FALSE require matching uninitialization. The shell owns the PIDL
    // allocation, which we release before leaving COM on every success path.
    let resolved = unsafe {
        if CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) < 0 {
            return Err("Не удалось открыть системное окно выбора папки.".into());
        }
        let pidl = SHBrowseForFolderW(&dialog);
        if pidl.is_null() {
            CoUninitialize();
            return Ok(None);
        }
        let result =
            SHGetPathFromIDListEx(pidl, path.as_mut_ptr(), path.len() as u32, GPFIDL_DEFAULT);
        CoTaskMemFree(pidl.cast());
        CoUninitialize();
        result
    };
    if resolved == 0 {
        return Err(BAD_PROJECT.into());
    }
    let len = path.iter().position(|&c| c == 0).ok_or(BAD_PROJECT)?;
    Ok(Some(PathBuf::from(OsString::from_wide(&path[..len]))))
}

#[cfg(test)]
mod project_tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_home_ancestors_and_invalid_mount_paths() {
        let root = std::env::temp_dir().join(format!("mb-project-{}", uuid::Uuid::new_v4()));
        let home = root.join("home");
        let project = home.join("Пример проекта");
        let file = project.join("file");
        let comma = home.join("not,valid");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir(&comma).unwrap();
        fs::write(&file, b"fixture").unwrap();
        let chosen = project_path(&project, &home).unwrap();
        assert_eq!(
            chosen.canonicalize().unwrap(),
            project.canonicalize().unwrap()
        );
        assert!(!chosen.to_string_lossy().starts_with(r"\\?\"));
        for path in [
            &root,
            &home,
            &file,
            &comma,
            &home.join("absent"),
            &project.join(".."),
        ] {
            assert!(project_path(path, &home).is_err());
        }
        assert!(project_path(Path::new("relative"), &home).is_err());
        assert!(project_path(Path::new("//example.invalid/share"), &home).is_err());
        assert!(project_path(root.ancestors().last().unwrap(), &home).is_err());
        #[cfg(unix)]
        {
            let alias = root.join("alias");
            std::os::unix::fs::symlink(&home, &alias).unwrap();
            assert!(project_path(&alias, &home).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }
}
