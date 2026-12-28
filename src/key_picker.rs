//! Native dialogs for SSH key files and local CLI project folders.
use std::os::unix::fs::MetadataExt;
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
    let path = selected.canonicalize().map_err(|_| BAD_PROJECT)?;
    let home = home.canonicalize().map_err(|_| BAD_PROJECT)?;
    let text = path.to_str().ok_or(BAD_PROJECT)?;
    if text.contains([',', '"', '\r', '\n']) || !local_folder(&path) || !path.is_dir() {
        return Err(BAD_PROJECT.into());
    }
    // An ancestor of the home folder would expose its entire contents too.
    if home.starts_with(&path) {
        return Err(TOO_BROAD.into());
    }
    let parent = path.parent().ok_or(TOO_BROAD)?;
    if path.metadata().map_err(|_| BAD_PROJECT)?.dev()
        != parent.metadata().map_err(|_| BAD_PROJECT)?.dev()
    {
        return Err(TOO_BROAD.into());
    }
    Ok(path)
}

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
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&home, &alias).unwrap();
        assert!(project_path(&alias, &home).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
