//! Генерация пары для SSH-профиля. Закрытый ключ остаётся у OpenSSH на диске.

use std::fs::{self, DirBuilder};
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

#[derive(serde::Serialize)]
pub struct Generated {
    pub path: String,
    pub public_key: String,
}

const KEY: &str = "id_ed25519";
const PUB: &str = "id_ed25519.pub";
const ACCESS: &str = "Проверьте права доступа к каталогу ~/.ssh.";
const INVALID: &str = "OpenSSH не подтвердил новую пару ключей Ed25519.";

#[cfg(windows)]
fn protect(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_DAC,
    };

    let handle = fs::OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    crate::win::restrict_to_owner(&handle)
}

fn new_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    DirBuilder::new().mode(0o700).create(path)?;
    #[cfg(windows)]
    {
        DirBuilder::new().create(path)?;
        if let Err(e) = protect(path) {
            let _ = fs::remove_dir(path);
            return Err(e);
        }
    }
    Ok(())
}

fn check_path(path: &Path, directory: bool) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|_| ACCESS)?;
    if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Err(ACCESS.into());
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid не принимает аргументов.
        if meta.uid() != unsafe { libc::geteuid() }
            || (directory && meta.mode() & 0o022 != 0)
            || (!directory && meta.nlink() != 1)
        {
            return Err(ACCESS.into());
        }
    }
    #[cfg(windows)]
    if crate::win::is_linked(path, &meta).map_err(|_| ACCESS)? {
        return Err(ACCESS.into());
    }
    Ok(())
}

fn command(dir: &Path) -> Command {
    let mut cmd = crate::vault::keygen();
    cmd.current_dir(dir).env("SSH_ASKPASS_REQUIRE", "never").stdin(Stdio::null()).stderr(Stdio::null());
    cmd
}

fn checked_public(text: &str, derived: &[u8]) -> Result<String, String> {
    let mut lines = text.lines();
    let line = lines.next().ok_or(INVALID)?;
    let key = line.strip_suffix(" minibrowser").ok_or(INVALID)?;
    let blob = key.strip_prefix("ssh-ed25519 ").ok_or(INVALID)?;
    // В SSH-представлении Ed25519 ровно 51 байт, без заполнения Base64.
    if lines.next().is_some()
        || blob.len() != 68
        || !blob.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(INVALID.into());
    }
    // OpenSSH разных версий выводит -y с комментарием или без него.
    let public = std::str::from_utf8(derived).map_err(|_| INVALID)?.trim_end();
    if public != key && public != line {
        return Err(INVALID.into());
    }
    Ok(line.to_owned())
}

fn generate_pair(dir: &Path) -> Result<Generated, String> {
    let path = dir.join(KEY);
    let path = path.to_str().ok_or("Для пути к ключу требуется UTF-8.")?;
    let status = command(dir)
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "minibrowser", "-f", KEY])
        .stdout(Stdio::null())
        .status()
        .map_err(|_| "Не удалось запустить ssh-keygen. Проверьте установку OpenSSH Client.")?;
    if !status.success() {
        return Err("Не удалось создать ключ Ed25519. Проверьте OpenSSH и права на запись.".into());
    }
    for file in [dir.join(KEY), dir.join(PUB)] {
        check_path(&file, false)?;
        #[cfg(unix)]
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).map_err(|_| ACCESS)?;
        #[cfg(windows)]
        protect(&file).map_err(|_| ACCESS)?;
    }
    let text = fs::read_to_string(dir.join(PUB)).map_err(|_| INVALID)?;
    let derived = command(dir).args(["-y", "-P", "", "-f", KEY]).output().map_err(|_| INVALID)?;
    if !derived.status.success() {
        return Err(INVALID.into());
    }
    Ok(Generated { path: path.to_owned(), public_key: checked_public(&text, &derived.stdout)? })
}

fn generate_in(home: &Path) -> Result<Generated, String> {
    if !home.is_absolute() {
        return Err(ACCESS.into());
    }
    let ssh = home.join(".ssh");
    match new_directory(&ssh) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => check_path(&ssh, true)?,
        Err(_) => return Err(ACCESS.into()),
    }
    let dir = ssh.join(format!("minibrowser-{}", uuid::Uuid::new_v4().simple()));
    create_in(&dir, generate_pair)
}

fn create_in(dir: &Path, make_pair: impl FnOnce(&Path) -> Result<Generated, String>) -> Result<Generated, String> {
    // Существующий каталог не используем и не удаляем даже при совпадении имени.
    new_directory(dir).map_err(|_| ACCESS)?;
    let result = make_pair(dir);
    if result.is_err() {
        let _ = fs::remove_file(dir.join(KEY));
        let _ = fs::remove_file(dir.join(PUB));
        let _ = fs::remove_dir(dir);
    }
    result
}

pub fn generate() -> Result<Generated, String> {
    generate_in(&dirs::home_dir().ok_or("Не найден домашний каталог пользователя.")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Home(PathBuf);

    impl Home {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("mb keys {}", uuid::Uuid::new_v4()));
            new_directory(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn distinct_pairs_and_public_reply_only() {
        if !Path::new(crate::vault::keygen().get_program()).is_file() {
            return; // Системный компонент OpenSSH может отсутствовать.
        }
        let home = Home::new();
        let ssh = home.0.join(".ssh");
        let first = generate_in(&home.0).unwrap();
        let path = Path::new(&first.path);
        let dir = path.parent().unwrap();
        assert!(path.is_absolute() && dir.parent() == Some(&ssh));
        assert!(dir.file_name().unwrap().to_str().unwrap().starts_with("minibrowser-"));
        assert_eq!(path, dir.join(KEY));
        assert_eq!(fs::read_to_string(path.with_extension("pub")).unwrap().trim_end(), first.public_key);
        assert!(first.public_key.starts_with("ssh-ed25519 ") && first.public_key.ends_with(" minibrowser"));
        assert!(!first.public_key.contains(['\r', '\n']));
        let json = serde_json::to_value(&first).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 2);
        assert_eq!(json["path"], first.path);
        assert_eq!(json["public_key"], first.public_key);
        #[cfg(unix)]
        {
            assert_eq!(ssh.metadata().unwrap().mode() & 0o777, 0o700);
            assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        }
        fs::write(ssh.join(KEY), b"untouched").unwrap();
        let second = generate_in(&home.0).unwrap();
        assert_ne!(second.path, first.path);
        assert_ne!(second.public_key, first.public_key);
        assert!(path.is_file() && Path::new(&second.path).is_file());
        assert_eq!(fs::read(ssh.join(KEY)).unwrap(), b"untouched");
    }

    #[test]
    fn failure_cleans_both_files_but_never_existing_data() {
        let home = Home::new();
        let dir = home.0.join("test");
        let failure = create_in(&dir, |d| {
            fs::write(d.join(KEY), "incomplete").unwrap();
            fs::write(d.join(PUB), "incomplete").unwrap();
            Err("generation failed".into())
        });
        assert!(failure.is_err() && !dir.exists());
        new_directory(&dir).unwrap();
        fs::write(dir.join(KEY), b"before").unwrap();
        assert!(create_in(&dir, |_| panic!("existing path reused")).is_err());
        assert_eq!(fs::read(dir.join(KEY)).unwrap(), b"before");
    }

    #[test]
    fn only_one_matching_public_line() {
        let key = format!("ssh-ed25519 {}", "A".repeat(68));
        let line = format!("{key} minibrowser");
        assert_eq!(checked_public(&format!("{line}\r\n"), key.as_bytes()).unwrap(), line);
        for invalid in ["malformed", &format!("{line}\n{line}"), &format!("{key} another"), &line.replace('A', "!")] {
            assert_eq!(checked_public(invalid, key.as_bytes()).unwrap_err(), INVALID);
        }
        assert_eq!(checked_public(&line, b"different").unwrap_err(), INVALID);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_linked_ssh_directory() {
        let home = Home::new();
        let other = Home::new();
        std::os::unix::fs::symlink(&other.0, home.0.join(".ssh")).unwrap();
        assert!(generate_in(&home.0).is_err());
        assert_eq!(fs::read_dir(&other.0).unwrap().count(), 0);
    }
}
