//! Python-оболочки для запуска из установленного браузера без копии репозитория.
//! Терминал CLI может пережить браузер, поэтому каждый комплект хранится отдельно.

use std::collections::hash_map::DefaultHasher;
use std::fs::{self, DirBuilder, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::GENERIC_WRITE,
    Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_DAC},
};

macro_rules! sources {
    ($($file:literal),+ $(,)?) => {
        &[$(($file, include_bytes!(concat!("../", $file)).as_slice())),+]
    };
}

// Только исходники, используемые на хосте или при сборке образов.
const DIRS: &[&str] = &["cli", "desktop", "desktop/guest", "desktop/web"];
const FILES: &[(&str, &[u8])] = sources![
    "cli/build.py",
    "cli/launch.py",
    "cli/guest.py",
    "cli/Containerfile",
    "cli/Containerfile.base",
    "desktop/browser_apps.py",
    "desktop/app_terminal.py",
    "desktop/win_cli.py",
    "desktop/win_release.py",
    "desktop/win_guard.py",
    "desktop/portable.py",
    "desktop/desktop.py",
    "desktop/bridge.py",
    "desktop/build_portable.py",
    "desktop/companion.py",
    "desktop/deps.py",
    "desktop/diagnostics.py",
    "desktop/download.py",
    "desktop/mac_folder.py",
    "desktop/mac_home.py",
    "desktop/mac_tools.py",
    "desktop/runtime.py",
    "desktop/transport.py",
    "desktop/updates.py",
    "desktop/window_server.py",
    "desktop/Containerfile",
    "desktop/Containerfile.base",
    "desktop/Containerfile.package",
    "desktop/guest/browser",
    "desktop/guest/check.py",
    "desktop/guest/chromium.json",
    "desktop/guest/desktop.sh",
    "desktop/guest/handoff.py",
    "desktop/guest/mac_places.py",
    "desktop/guest/managed-settings.json",
    "desktop/guest/openbox.xml",
    "desktop/guest/paired-browser.desktop",
    "desktop/guest/tools_server.py",
    "desktop/web/index.html",
    "desktop/web/viewer.js",
];

fn private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    DirBuilder::new().mode(0o700).create(path)?;
    #[cfg(windows)]
    {
        DirBuilder::new().create(path)?;
        let dir = OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        crate::win::restrict_to_owner(&dir)?;
    }
    Ok(())
}

fn populate(root: &Path) -> io::Result<()> {
    for subdir in DIRS {
        private_dir(&root.join(subdir))?;
    }
    for &(name, bytes) in FILES {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        #[cfg(windows)]
        opts.access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC).share_mode(0);
        let mut file = opts.open(root.join(name))?;
        #[cfg(windows)]
        crate::win::restrict_to_owner(&file)?;
        file.write_all(bytes)?;
    }
    Ok(())
}

fn check_path(path: &Path, directory: bool, private: bool) -> io::Result<fs::Metadata> {
    let info = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    let unsafe_path = info.is_symlink()
        || (info.is_file() && info.nlink() != 1)
        // SAFETY: geteuid не принимает аргументов.
        || info.uid() != unsafe { libc::geteuid() }
        || (private && info.mode() & 0o077 != 0);
    #[cfg(windows)]
    let unsafe_path = {
        let _ = private;
        crate::win::is_linked(path, &info)?
    };
    if unsafe_path || (directory && !info.is_dir()) || (!directory && !info.is_file()) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "небезопасный путь к файлам запуска"));
    }
    Ok(info)
}

fn verify(root: &Path) -> io::Result<()> {
    // Сначала проверяем все родительские каталоги. Лишний модуль или
    // __pycache__ может изменить поведение импорта даже при python -IB.
    let mut count = 0;
    for dir in std::iter::once(root.to_owned()).chain(DIRS.iter().map(|d| root.join(d))) {
        check_path(&dir, true, true)?;
        for entry in fs::read_dir(dir)? {
            entry?;
            count += 1;
        }
    }
    if count != DIRS.len() + FILES.len() {
        return Err(io::Error::other("изменён состав каталога запуска"));
    }
    for &(name, expected) in FILES {
        let file = root.join(name);
        let meta = check_path(&file, false, true)?;
        if meta.len() != expected.len() as u64 || fs::read(file)? != expected {
            return Err(io::Error::other(format!("изменён файл запуска {name}")));
        }
    }
    Ok(())
}

fn extract_in(base: &Path) -> io::Result<PathBuf> {
    let base = std::path::absolute(base)?;
    fs::create_dir_all(&base)?;
    check_path(&base, true, false)?;

    // Хеш выбирает каталог. Перед запуском всегда сравниваем байты с ресурсами exe.
    let mut hasher = DefaultHasher::new();
    FILES.hash(&mut hasher);
    let root = base.join(format!("apps-{:016x}", hasher.finish()));
    match fs::symlink_metadata(&root) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let stage = base.join(format!(".apps-{}", uuid::Uuid::new_v4().simple()));
            private_dir(&stage)?;
            let result = populate(&stage).and_then(|()| fs::rename(&stage, &root));
            if let Err(e) = result {
                let _ = fs::remove_dir_all(stage);
                // Другой процесс мог первым опубликовать полную копию.
                if fs::symlink_metadata(&root).is_err() {
                    return Err(e);
                }
            }
        }
        Err(e) => return Err(e),
    }
    verify(&root)?;
    Ok(root)
}

pub fn extract() -> Result<PathBuf, String> {
    extract_in(&crate::profile::base_dir()).map_err(|e| format!("Не удалось подготовить компоненты Claude. {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("minibrowser apps {}", uuid::Uuid::new_v4()));
            private_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn complete_and_reusable() {
        let home = Temp::new();
        let root = extract_in(&home.0).unwrap();
        assert!(root.is_absolute());
        assert!(root.starts_with(&home.0));
        for name in ["desktop/browser_apps.py", "desktop/app_terminal.py", "cli/launch.py", "desktop/portable.py"] {
            assert!(root.join(name).is_file());
        }
        for &(name, bytes) in FILES {
            assert!(!bytes.is_empty() && std::str::from_utf8(bytes).is_ok(), "{name}");
            assert!(!name.contains("test_") && !name.contains(".work"));
        }
        let first = root.join("desktop/browser_apps.py").metadata().unwrap();
        assert_eq!(extract_in(&home.0).unwrap(), root);
        assert_eq!(
            first.modified().unwrap(),
            root.join("desktop/browser_apps.py").metadata().unwrap().modified().unwrap()
        );
        #[cfg(unix)]
        {
            assert_eq!(root.metadata().unwrap().mode() & 0o777, 0o700);
            assert_eq!(first.mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn installers_import_without_a_checkout() {
        let home = Temp::new();
        let root = extract_in(&home.0).unwrap();
        let python = if cfg!(windows) { "python" } else { "python3" };
        let result = std::process::Command::new(python)
            .current_dir(&root)
            .args(["-IB", "-c", "import sys; sys.path.insert(0, 'desktop'); import browser_apps"])
            .status()
            .unwrap();
        assert!(result.success());
        verify(&root).unwrap();
    }

    #[test]
    fn concurrent_publish_has_one_complete_winner() {
        let home = Temp::new();
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        extract_in(&home.0).unwrap()
                    })
                })
                .collect();
            let roots: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert!(roots.iter().all(|root| root == &roots[0]));
        });
        assert_eq!(fs::read_dir(&home.0).unwrap().count(), 1);
    }

    #[test]
    fn rejects_extra_modified_missing_or_hardlinked_files_without_replacing() {
        let home = Temp::new();
        let root = extract_in(&home.0).unwrap();
        let extra = root.join("desktop/socket.py");
        fs::write(&extra, b"").unwrap();
        assert!(extract_in(&home.0).is_err());
        fs::remove_file(extra).unwrap();

        let file = root.join("cli/launch.py");
        let link = home.0.join("linked");
        fs::hard_link(&file, &link).unwrap();
        assert!(extract_in(&home.0).is_err());
        fs::remove_file(link).unwrap();

        let mut bytes = fs::read(&file).unwrap();
        bytes[0] ^= 1;
        fs::write(&file, &bytes).unwrap();
        assert!(extract_in(&home.0).is_err());
        assert!(fs::read(&file).unwrap() == bytes);
        fs::remove_file(&file).unwrap();
        assert!(extract_in(&home.0).is_err());
        assert!(!file.exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_directory_and_file_aliases_and_changed_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let home = Temp::new();
        let root = extract_in(&home.0).unwrap();
        let link = home.0.join("outside");
        for target in [root.join("desktop/web/viewer.js"), root.join("cli"), root] {
            fs::rename(&target, &link).unwrap();
            symlink(&link, &target).unwrap();
            assert!(extract_in(&home.0).is_err());
            fs::remove_file(&target).unwrap();
            fs::rename(&link, &target).unwrap();
        }
        let root = extract_in(&home.0).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(extract_in(&home.0).is_err());
    }
}
