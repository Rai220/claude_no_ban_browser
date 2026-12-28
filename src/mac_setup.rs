//! Provision missing Mac prerequisites only on a confirmed install. No shell
//! profile edits, private downloads outside SSH, VM replacement, or sudo here.
use crate::apps::{self, Context, Result, VM};
use crate::mac_cli::proxy::Proxy;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

// Homebrew/install. Fetch immutable bytes through the selected route and
// verify their hash before opening the official interactive installer.
const BOOTSTRAP: &str =
    "https://raw.githubusercontent.com/Homebrew/install/1df8e3f87f3a84ebc3ec2ebde1e17fcd44909b68/install.sh";
const SHA: &str = "1a3e980f037257256f665a6dd3a67091d6f760e62459ea73c1bbd2e454c6530b";
const BREW_ERROR: &str = "Установка Homebrew не завершена. Проверьте сообщения в Терминале.";
const MACHINE_ERROR: &str = "Не удалось проверить список машин Podman. Существующие машины не изменены.";

#[derive(Clone, Copy, PartialEq)]
pub enum Target {
    Desktop,
    Cli,
}

fn brew() -> Option<PathBuf> {
    ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.metadata().is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0))
}

fn missing(target: Target, podman: bool, gpg: bool) -> Vec<&'static str> {
    let mut names = Vec::new();
    if target == Target::Desktop && !podman {
        names.push("podman");
    }
    if !gpg {
        names.push("gnupg");
    }
    names
}

fn packages(target: Target) -> Vec<&'static str> {
    missing(
        target,
        target == Target::Cli || apps::podman_bin().is_some(),
        crate::mac_desktop::gnu_tool("gpg").is_some(),
    )
}

fn has_default(raw: &[u8]) -> Result<bool> {
    let items: Vec<serde_json::Value> = serde_json::from_slice(raw).map_err(|_| MACHINE_ERROR)?;
    let mut found = false;
    for item in items {
        let name = item["Name"].as_str().ok_or(MACHINE_ERROR)?;
        found |= name == VM;
    }
    Ok(found)
}

fn machine_exists(bin: &Path) -> Result<bool> {
    let out = apps::quiet(&mut Command::new(bin))
        .args(["machine", "list", "--format", "json"])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| MACHINE_ERROR)?;
    if !out.status.success() {
        return Err(MACHINE_ERROR.into());
    }
    has_default(&out.stdout)
}

pub fn needs_desktop() -> Result<bool> {
    if !packages(Target::Desktop).is_empty() {
        return Ok(true);
    }
    Ok(!machine_exists(&apps::podman_bin().ok_or(MACHINE_ERROR)?)?)
}

fn bootstrap(ctx: &Context, proxy: &Proxy) -> Result<PathBuf> {
    let tmp = tempfile::Builder::new()
        .prefix("minibrowser-setup-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|_| BREW_ERROR)?;
    let install = tmp.path().join("install.sh");
    ctx.status("Загружаю установщик Homebrew через SSH…");
    ctx.download(BOOTSTRAP, &install, Some(SHA), Some(35663), "Homebrew")?;
    // The user interacts with Homebrew directly in Terminal. No password or
    // terminal output is sent back to minibrowser. The port is a local u16.
    let command = tmp.path().join("Homebrew.command");
    let script = format!(
        r#"#!/bin/sh
set -u
cd -P -- "${{0%/*}}" || exit 1
trap 'printf "cancelled" > result' HUP INT TERM
/usr/bin/env -i HOME="$HOME" USER="$USER" LOGNAME="$USER" SHELL=/bin/bash TERM="${{TERM:-xterm}}" \
    PATH=/usr/bin:/bin:/usr/sbin:/sbin TMPDIR="${{TMPDIR:-/tmp}}" INTERACTIVE=1 \
    HOMEBREW_NO_ANALYTICS=1 HTTPS_PROXY={0} https_proxy={0} HTTP_PROXY={0} http_proxy={0} \
    /bin/bash ./install.sh
rc=$?
printf "%d" "$rc" > result
exit "$rc"
"#,
        proxy.address()
    );
    fs::write(&command, script).map_err(|_| BREW_ERROR)?;
    fs::set_permissions(&command, fs::Permissions::from_mode(0o700)).map_err(|_| BREW_ERROR)?;
    ctx.status("Завершите установку Homebrew в открывшемся Терминале. minibrowser продолжит автоматически.");
    if !Command::new("/usr/bin/open")
        .args(["-a", "/System/Applications/Utilities/Terminal.app"])
        .arg(&command)
        .status()
        .is_ok_and(|s| s.success())
    {
        return Err(BREW_ERROR.into());
    }
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(1800) {
        ctx.check()?;
        if let Ok(result) = fs::read_to_string(tmp.path().join("result"))
            && !result.is_empty()
        {
            if result != "0" {
                return Err(BREW_ERROR.into());
            }
            return brew().ok_or(BREW_ERROR.into());
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    Err(BREW_ERROR.into())
}

fn execute(ctx: &Context, proxy: &Proxy, program: &Path, args: &[&str], err: &str) -> Result<()> {
    ctx.check()?;
    let mut command = Command::new(program);
    let url = proxy.address();
    apps::quiet(&mut command);
    for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        command.env(key, &url);
    }
    command
        .args(args)
        .env("HOMEBREW_NO_ANALYTICS", "1")
        .env("HOMEBREW_NO_AUTO_UPDATE", "1")
        .env("HOMEBREW_NO_INSTALL_CLEANUP", "1")
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if !command.status().is_ok_and(|s| s.success()) {
        return Err(err.to_owned());
    }
    ctx.check()
}

pub fn ensure(ctx: &Context, target: Target) -> Result<()> {
    let needed = packages(target);
    if needed.is_empty() && (target == Target::Cli || !needs_desktop()?) {
        return Ok(());
    }
    let _lock = apps::lock(&crate::profile::base_dir().join("setup.lock"))?;
    ctx.check()?;
    let proxy = Proxy::start(Arc::new(ctx.clone()))?;
    let needed = packages(target);
    if !needed.is_empty() {
        let bin = match brew() {
            Some(path) => path,
            None => bootstrap(ctx, &proxy)?,
        };
        let label = needed.join(" ");
        ctx.status(&format!("Homebrew устанавливает {label}…"));
        let mut args = vec!["install"];
        args.extend(needed);
        execute(
            ctx,
            &proxy,
            &bin,
            &args,
            &format!("Homebrew не установил {label}. Проверьте доступ к сети и свободное место."),
        )?;
        if !packages(target).is_empty() {
            return Err(format!("После установки не удалось найти {label}."));
        }
    }
    if target == Target::Desktop {
        let bin = apps::podman_bin().ok_or(MACHINE_ERROR)?;
        if !machine_exists(&bin)? {
            ctx.status("Создаю локальную машину Podman без прав root…");
            execute(
                ctx,
                &proxy,
                &bin,
                &[
                    "machine",
                    "init",
                    "--rootful=false",
                    "--update-connection=false",
                    VM,
                ],
                "Не удалось создать машину Podman. Проверьте свободное место и поддержку виртуализации.",
            )?;
        }
        apps::machine_info(&bin)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn install_only_what_is_missing() {
        assert_eq!(missing(Target::Desktop, false, false), ["podman", "gnupg"]);
        assert_eq!(missing(Target::Desktop, true, false), ["gnupg"]);
        assert_eq!(missing(Target::Desktop, false, true), ["podman"]);
        assert!(missing(Target::Desktop, true, true).is_empty());
        assert_eq!(missing(Target::Cli, false, false), ["gnupg"]);
        assert!(missing(Target::Cli, false, true).is_empty());
    }
    #[test]
    fn only_an_unambiguous_missing_machine_can_be_created() {
        assert!(has_default(br#"[{"Name":"podman-machine-default","Running":false}]"#).unwrap());
        assert!(!has_default(br#"[{"Name":"other"}]"#).unwrap());
        assert!(!has_default(b"[]").unwrap());
        for bad in [b"".as_slice(), b"[{}]", b"null", b"oops"] {
            assert!(has_default(bad).is_err())
        }
    }
}
