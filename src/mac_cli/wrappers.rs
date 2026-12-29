//! Persistent, per-profile terminal commands. No SSH parameters or secrets in the file.
use super::prefix;
use crate::{
    apps::Result,
    desktop_tunnel,
    profile::{self, Profile},
};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const INVALID: &str = "Имя должно начинаться с claude_ или claude- и содержать латинские буквы, цифры, дефис или подчёркивание. До 64 символов.";
const DIR: &str = "Не удалось безопасно открыть ~/.local/bin. Проверьте владельца папки и права на запись.";
const SAVE: &str = "Не удалось сохранить команду Claude Code.";

fn check_name(name: &str) -> Result<()> {
    let tail = name
        .strip_prefix("claude_")
        .or_else(|| name.strip_prefix("claude-"))
        .ok_or(INVALID)?;
    if tail.is_empty()
        || name.len() > 64
        || !tail
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(INVALID.into());
    }
    Ok(())
}

fn directory() -> Result<PathBuf> {
    if std::env::var_os("MINIBROWSER_HOME").is_some() {
        return Ok(profile::base_dir().join("bin"));
    }
    Ok(dirs::home_dir().ok_or(DIR)?.join(".local/bin"))
}

fn safe_dir(p: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o755).create(p) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(DIR.into()),
        _ => {}
    }
    let meta = p.symlink_metadata().map_err(|_| DIR)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(DIR.into());
    }
    Ok(())
}

fn script(p: &Profile) -> Result<String> {
    let bin = std::env::current_exe().map_err(|_| SAVE)?;
    let root = std::env::var_os("MINIBROWSER_HOME")
        .map(|_| profile::base_dir().canonicalize().map_err(|_| SAVE))
        .transpose()?;
    let command = prefix(
        bin.to_str().ok_or(SAVE)?,
        p,
        root.as_ref().map(|r| r.to_str().ok_or(SAVE)).transpose()?,
    );
    Ok(format!(
        "#!/bin/sh\n# minibrowser: native Claude Code\nexec {command} \"$@\"\n"
    ))
}

fn base_name(p: &Profile) -> String {
    let region = p.identity.as_ref().map(|i| i.country.as_str()).unwrap_or("");
    let stem = match (p.name.as_str(), region) {
        ("us_harness", "US") | ("us", "US") => "us",
        ("uae_harness", "AE") | ("uae", "AE") => "uae",
        (name, _) => name,
    };
    let mut clean = stem
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(44)
        .collect::<String>()
        .to_ascii_lowercase();
    if clean.is_empty() {
        clean = if region.is_empty() {
            "profile".to_owned()
        } else {
            region.to_ascii_lowercase()
        };
    }
    format!("claude_{clean}")
}

fn owned(path: &Path, content: &str) -> bool {
    path.symlink_metadata().is_ok_and(|m| {
        m.is_file()
            && m.nlink() == 1
            && m.mode() & 0o777 == 0o700
            && m.uid() == unsafe { libc::geteuid() }
            && m.len() == content.len() as u64
    }) && fs::read(path).is_ok_and(|b| b == content.as_bytes())
}

fn elsewhere(name: &str, dir: &Path) -> bool {
    if std::env::var_os("MINIBROWSER_HOME").is_some() {
        return false;
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/bin"].map(PathBuf::from))
        .any(|d| d.is_absolute() && d != dir && d.join(name).symlink_metadata().is_ok())
}

pub fn suggestion(p: &Profile) -> String {
    let base = base_name(p);
    let Ok(dir) = directory() else { return base };
    let expected = script(p).ok();
    for n in 0..100 {
        let name = match n {
            0 => base.clone(),
            1 => format!("{base}_mb"),
            _ => format!("{base}_mb{n}"),
        };
        let dest = dir.join(&name);
        if !elsewhere(&name, &dir)
            && (dest.symlink_metadata().is_err() || expected.as_deref().is_some_and(|s| owned(&dest, s)))
        {
            return name;
        }
    }
    base
}

fn publish(dir: &Path, name: &str, content: &str) -> Result<PathBuf> {
    check_name(name)?;
    let dest = dir.join(name);
    if owned(&dest, content) {
        return Ok(dest);
    }
    if dest.symlink_metadata().is_ok() || elsewhere(name, dir) {
        return Err(format!(
            "Команда {name} уже существует. Выберите другое имя. Файлы не изменены."
        ));
    }
    let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|_| SAVE)?;
    temp.write_all(content.as_bytes()).map_err(|_| SAVE)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|_| SAVE)?;
    temp.as_file().sync_all().map_err(|_| SAVE)?;
    temp.persist_noclobber(&dest).map_err(|_| SAVE)?;
    Ok(dest)
}

// Opt-in only. Add a fixed, idempotent zsh line at the end of PATH;
// do not edit startup files referenced by symlinks or evaluate their contents.
fn add_to_zsh(rc: &Path) -> std::io::Result<()> {
    let f = fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(rc)?;
    update_zsh_file(f)
}

fn update_zsh_file(mut f: fs::File) -> std::io::Result<()> {
    let m = f.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.nlink() != 1
        || m.mode() & 0o022 != 0
        || m.len() > 2 * 1024 * 1024
        || !crate::flock::try_exclusive(&f)?
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    // A concurrent fork can retain a copy of the locked descriptor until
    // exec. Release our lock explicitly on both success and write failure.
    let result = append_path_if_missing(&mut f);
    result.and(crate::flock::unlock(&f))
}

fn append_path_if_missing(f: &mut fs::File) -> std::io::Result<()> {
    const LINE: &str =
        r#"case ":${PATH}:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$PATH:$HOME/.local/bin" ;; esac"#;
    let mut data = String::new();
    f.take(2 * 1024 * 1024 + 1).read_to_string(&mut data)?;
    if !data.lines().any(|line| line.trim() == LINE) {
        f.write_all(format!("\n# minibrowser\n{LINE}\n").as_bytes())?;
        f.sync_all()?;
    }
    Ok(())
}

pub fn create(p: &Profile, name: &str, path_for_zsh: bool) -> Result<String> {
    check_name(name)?;
    if !desktop_tunnel::unchanged(p) {
        return Err("Нужен действующий SSH-профиль minibrowser.".into());
    }
    let dir = directory()?;
    if std::env::var_os("MINIBROWSER_HOME").is_none() {
        safe_dir(dir.parent().ok_or(DIR)?)?;
    }
    safe_dir(&dir)?;
    let path = publish(&dir, name, &script(p)?)?;
    let mut message = format!("Команда {name} готова. Файл — {}", path.display());
    if path_for_zsh && std::env::var_os("MINIBROWSER_HOME").is_none() {
        let rc = dirs::home_dir().ok_or(DIR)?.join(".zshrc");
        if add_to_zsh(&rc).is_ok() {
            message.push_str(". Откройте новое окно Терминала.");
        } else {
            message.push_str(". PATH изменить не удалось. Используйте полный путь к команде.");
        }
    }
    Ok(message)
}

pub fn create_from_args(args: &[String]) -> Result<i32> {
    let [name, rest @ ..] = args else {
        return Err("Укажите имя SSH-профиля.".into());
    };
    let p = Profile::load(name)?;
    let command = match rest {
        [] => suggestion(&p),
        [cmd] => cmd.clone(),
        _ => return Err("Использование: minibrowser --create-command ПРОФИЛЬ [ИМЯ]".into()),
    };
    println!("{}", create(&p, &command, false)?);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zsh_lock_is_released_even_if_a_child_inherits_the_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let rc = dir.path().join(".zshrc");
        let file = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .open(&rc)
            .unwrap();
        // A duplicate shares the open file description, just like a child
        // process between fork and exec. No scheduler timing is required.
        let inherited = file.try_clone().unwrap();
        update_zsh_file(file).unwrap();
        let contents = fs::read(&rc).unwrap();
        add_to_zsh(&rc).unwrap();
        assert_eq!(fs::read(&rc).unwrap(), contents);
        drop(inherited);
    }

    #[test]
    fn zsh_update_respects_a_competing_writer() {
        let dir = tempfile::tempdir().unwrap();
        let rc = dir.path().join(".zshrc");
        let mut writer = fs::File::create(&rc).unwrap();
        writer.write_all(b"# initial").unwrap();
        assert!(crate::flock::try_exclusive(&writer).unwrap());
        assert!(add_to_zsh(&rc).is_err());
        assert_eq!(fs::read(&rc).unwrap(), b"# initial");
        crate::flock::unlock(&writer).unwrap();
        add_to_zsh(&rc).unwrap();
    }

    #[test]
    fn path_change_is_append_only_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let rc = dir.path().join(".zshrc");
        fs::write(&rc, "# initial").unwrap();
        add_to_zsh(&rc).unwrap();
        let result = fs::read_to_string(&rc).unwrap();
        assert!(result.starts_with("# initial\n"));
        add_to_zsh(&rc).unwrap();
        assert_eq!(fs::read_to_string(&rc).unwrap(), result);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&rc, &link).unwrap();
        assert!(add_to_zsh(&link).is_err());
        let data = std::process::Command::new("/bin/zsh")
            .args([
                "-fc",
                "source \"$HOME/.zshrc\"; source \"$HOME/.zshrc\"; echo \"$PATH\"",
            ])
            .env("HOME", dir.path())
            .env("PATH", "/usr/bin")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(data.stdout).unwrap().trim(),
            format!("/usr/bin:{}/.local/bin", dir.path().display())
        );
    }
    #[test]
    fn reject_unrelated_commands_paths_and_shell_syntax() {
        for good in ["claude_us", "claude-uae", "claude_X2"] {
            assert!(check_name(good).is_ok())
        }
        for invalid in [
            "",
            "claude_",
            "claude",
            "sh",
            "../claude_x",
            "claude_x/y",
            "claude_0;id",
            "claude_$(id)",
            "claude_a b",
            "claude_a\nb",
            &"claude_x".repeat(9),
        ] {
            assert!(check_name(invalid).is_err(), "{invalid}");
        }
    }
    #[test]
    fn no_overwrite_even_on_dangling_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let path = publish(dir.path(), "claude_test_sample", "v1").unwrap();
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(publish(dir.path(), "claude_test_sample", "v1").unwrap(), path);
        assert!(publish(dir.path(), "claude_test_sample", "v2").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "v1");
        symlink(dir.path().join("missing"), dir.path().join("claude_bad_link")).unwrap();
        assert!(publish(dir.path(), "claude_bad_link", "test").is_err());
        assert!(!dir.path().join("missing").exists());
    }
}
