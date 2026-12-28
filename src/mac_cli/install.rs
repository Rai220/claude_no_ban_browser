//! macOS binaries only. Reuse the official version directory without executing
//! a shell alias or replacing a user's global claude command.
use super::{directory, profile_dir, proxy::Proxy, version};
use crate::apps::{self, Context, Result};
use crate::profile::Profile;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const REPO: &str = "https://downloads.claude.ai/claude-code-releases";
const SIGNATURE: &str = r#"=anchor apple generic and identifier "com.anthropic.claude-code" and certificate leaf[subject.OU] = "Q6L2SF6YDW""#;
const BAD: &str = "Не удалось проверить нативный Claude Code. Выполните обновление.";
const DISK: &str = "Проверьте доступ к папке нативного Claude Code.";

fn platform() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "darwin-arm64"
    } else {
        "darwin-x64"
    }
}
fn versions() -> PathBuf {
    directory().join("versions")
}

fn valid(path: &Path) -> bool {
    let Ok(m) = path.symlink_metadata() else {
        return false;
    };
    if !m.is_file() || m.mode() & 0o111 == 0 || m.mode() & 0o022 != 0 {
        return false;
    }
    Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--all-architectures", "-R", SIGNATURE])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn standard() -> Option<PathBuf> {
    Some(dirs::home_dir()?.join(".local/share/claude/versions"))
}

fn candidate(release: &str) -> Option<PathBuf> {
    let managed = versions().join(release);
    if valid(&managed) {
        return Some(managed);
    }
    let installed = standard()?.join(release);
    valid(&installed).then_some(installed)
}

pub(super) fn current(p: &Profile) -> Result<Option<(String, PathBuf)>> {
    let pin = profile_dir(p)?.join("version");
    match fs::symlink_metadata(&pin) {
        Ok(m) if m.is_file() && m.len() <= 32 => {
            let text = fs::read_to_string(pin).map_err(|_| BAD)?;
            let release = text.trim();
            version(release).ok_or(BAD)?;
            let path = candidate(release).ok_or(BAD)?;
            return Ok(Some((release.into(), path)));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(BAD.into()),
    }
    let Some(dir) = standard() else { return Ok(None) };
    let Ok(files) = fs::read_dir(dir) else {
        return Ok(None);
    };
    let mut known = files
        .flatten()
        .filter_map(|f| {
            let name = f.file_name().into_string().ok()?;
            Some((version(&name)?, name, f.path()))
        })
        .collect::<Vec<_>>();
    known.sort_by_key(|item| item.0);
    Ok(known
        .into_iter()
        .rev()
        .find(|(_, _, p)| valid(p))
        .map(|(_, v, p)| (v, p)))
}

fn manifest(bytes: &[u8], release: &str) -> Result<(String, u64)> {
    let data: Value = serde_json::from_slice(bytes).map_err(|_| BAD)?;
    if data["version"] != release {
        return Err(BAD.into());
    }
    let artifact = &data["platforms"][platform()];
    let hash = artifact["checksum"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(BAD)?;
    let size = artifact["size"]
        .as_u64()
        .filter(|s| (1..=1024 * 1024 * 1024).contains(s))
        .ok_or(BAD)?;
    Ok((hash.to_ascii_lowercase(), size))
}

fn matches(path: &Path, hash: &str, size: u64) -> bool {
    use std::io::Read;
    let Ok(file) = File::open(path) else { return false };
    let mut hasher = Sha256::new();
    io::copy(&mut file.take(size + 1), &mut hasher).ok() == Some(size)
        && format!("{:x}", hasher.finalize()) == hash
}

pub(super) fn change(ctx: &Context, requested: Option<&str>, check: bool) -> Result<String> {
    if !check {
        crate::mac_setup::ensure(ctx, crate::mac_setup::Target::Cli)?;
    }
    apps::private(&directory())?;
    let _lock = apps::lock(&directory().join("install.lock"))?;
    let staging = tempfile::tempdir_in(directory()).map_err(|_| DISK)?;
    let stage = staging.path();
    ctx.status("Проверяю версию Claude Code для macOS…");
    let release = match requested {
        Some(v) => v.to_owned(),
        None => {
            ctx.download(&format!("{REPO}/latest"), &stage.join("latest"), None, None, "")?;
            fs::read_to_string(stage.join("latest"))
                .map_err(|_| BAD)?
                .trim()
                .to_owned()
        }
    };
    let selected = version(&release).ok_or(BAD)?;
    let current = current(&ctx.profile).ok().flatten().map(|x| x.0);
    if requested.is_none() && current.as_deref().and_then(version).is_some_and(|v| v > selected) {
        return Err("Доступна более старая версия. Для отката укажите --install X.Y.Z.".into());
    }
    for (name, url) in [
        (
            "key.asc",
            "https://downloads.claude.ai/keys/claude-code.asc".to_string(),
        ),
        ("manifest.json", format!("{REPO}/{release}/manifest.json")),
        ("manifest.json.sig", format!("{REPO}/{release}/manifest.json.sig")),
    ] {
        ctx.download(&url, &stage.join(name), None, None, "")?;
    }
    crate::mac_desktop::verify_signature(stage, "manifest.json.sig", "manifest.json")?;
    let (hash, size) = manifest(&fs::read(stage.join("manifest.json")).map_err(|_| BAD)?, &release)?;
    if check {
        return Ok(format!(
            "Установлено {}, доступно {release}.",
            current.as_deref().unwrap_or("—")
        ));
    }
    let dest = versions().join(&release);
    let mut downloaded = false;
    let file = match candidate(&release).filter(|p| matches(p, &hash, size)) {
        Some(p) => p,
        None => {
            let file = stage.join("claude");
            ctx.download(
                &format!("{REPO}/{release}/{}/claude", platform()),
                &file,
                Some(&hash),
                Some(size),
                &format!("Claude Code {release} · macOS"),
            )?;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o500)).map_err(|_| DISK)?;
            if !valid(&file) {
                return Err(BAD.into());
            }
            downloaded = true;
            file
        }
    };
    let proxy = Proxy::start(std::sync::Arc::new(ctx.clone()))?;
    let scratch = tempfile::tempdir().map_err(|_| DISK)?;
    proxy.preflight(ctx, scratch.path())?;
    let out = proxy
        .sandbox(scratch.path(), &ctx.zone()?, false, &[])?
        .arg(&file)
        .arg("--version")
        .env("HOME", scratch.path())
        .current_dir(scratch.path())
        .stdin(Stdio::null())
        .output()
        .map_err(|_| BAD)?;
    if !out.status.success()
        || String::from_utf8_lossy(&out.stdout)
            .split_ascii_whitespace()
            .next()
            != Some(&release)
    {
        return Err(BAD.into());
    }
    ctx.check()?;
    if downloaded {
        apps::private(&versions())?;
        fs::rename(&file, dest).map_err(|_| DISK)?;
    }
    let dir = profile_dir(&ctx.profile)?;
    apps::private(&dir)?;
    crate::vault::write_private(&dir.join("version"), release.as_bytes())?;
    Ok(format!("Claude Code {release} для macOS готов к запуску."))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifest_requires_the_requested_mac_build() {
        let entry = serde_json::json!({"version":"2.1.0","platforms":{(platform()):{"size":54,"checksum":"a".repeat(64)}}});
        let raw = serde_json::to_vec(&entry).unwrap();
        assert_eq!(manifest(&raw, "2.1.0").unwrap(), ("a".repeat(64), 54));
        assert!(manifest(&raw, "2.1.1").is_err());
        assert!(manifest(b"{}", "2.1.0").is_err());
        assert!(!valid(Path::new("/bin/sh")));
    }
}
