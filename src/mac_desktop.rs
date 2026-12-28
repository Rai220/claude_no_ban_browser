//! Signed Claude Desktop updates for the macOS launcher. Only the guest runs Python.
//! Image pins and viewer files are versioned together, separate from the account volumes.

use crate::apps::Context;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc2822};

type Result<T> = std::result::Result<T, String>;
type Version = [u32; 3];

pub const MIN_VERSION: &str = "20.3155.1";
const REPOSITORY: &str = "https://downloads.claude.ai/claude-desktop/apt/stable";
const SIGNER: &str = "31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE";
const BASE: &str = "localhost/claude-us-base:1";
const ORIGINAL_SHA: &str = "720978eb8ae541f20a95afa235dabae9e5bda75112775bf9db9ff207949ca948";
const BAD_INDEX: &str = "Неверный или устаревший индекс Claude Desktop. Проверьте дату и время.";
const BAD_INSTALL: &str = "Проверьте каталог установленных версий Claude Desktop.";
const BAD_VIEWER: &str = "Не удалось проверить файлы noVNC.";
const BAD_SIGNATURE: &str = "Не удалось подтвердить подпись индекса Anthropic.";
const MAX_METADATA: u64 = 128 * 1024;
const MAX_INDEX: u64 = 16 * 1024 * 1024;
const MAX_PACKAGE: u64 = 1024 * 1024 * 1024;
const MAX_VIEWER: u64 = 32 * 1024 * 1024;

fn io_error(e: io::Error) -> String {
    format!("Не удалось подготовить файлы Claude Desktop. {e}")
}

fn version(text: &str) -> Result<Version> {
    let mut numbers = [0; 3];
    let mut fields = text.split('.');
    for n in &mut numbers {
        let part = fields.next().ok_or(BAD_INDEX)?;
        if part.len() > 6 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BAD_INDEX.into());
        }
        *n = part.parse().map_err(|_| BAD_INDEX)?;
    }
    if fields.next().is_some() {
        return Err(BAD_INDEX.into());
    }
    Ok(numbers)
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn artifact_size(s: &str, max: u64) -> Result<u64> {
    s.parse::<u64>()
        .ok()
        .filter(|n| (1..=max).contains(n))
        .ok_or_else(|| BAD_INDEX.into())
}

/// Debian control records. Continuations belong to the previous field and duplicate keys are invalid.
struct Fields<'a>(HashMap<&'a str, String>);

impl<'a> Fields<'a> {
    fn parse(record: &'a str) -> Result<Self> {
        let mut values = HashMap::new();
        let mut last: Option<&mut String> = None;
        for line in record.lines() {
            if line.starts_with([' ', '\t']) {
                let previous = last.as_mut().ok_or(BAD_INDEX)?;
                previous.push('\n');
                previous.push_str(line.trim());
            } else {
                let (name, value) = line.split_once(':').ok_or(BAD_INDEX)?;
                if name.is_empty() || values.contains_key(name) {
                    return Err(BAD_INDEX.into());
                }
                last = Some(values.entry(name).or_insert_with(|| value.trim().to_owned()));
            }
        }
        Ok(Self(values))
    }

    fn get(&self, name: &str) -> Result<&str> {
        self.0
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| BAD_INDEX.into())
    }
}

fn date(text: &str) -> Result<OffsetDateTime> {
    // Debian Release files can use the UTC spelling in place of a numeric RFC 2822 offset.
    OffsetDateTime::parse(&text.replace(" UTC", " +0000"), &Rfc2822).map_err(|_| BAD_INDEX.into())
}

#[derive(Debug)]
struct Artifact {
    name: String,
    sha256: String,
    size: u64,
}

#[derive(Debug)]
struct Release {
    version: String,
    deb: Artifact,
    expires: OffsetDateTime,
}

fn index(text: &str, arch: &str, now: OffsetDateTime) -> Result<(Artifact, OffsetDateTime)> {
    let fields = Fields::parse(text.trim_end())?;
    let published = date(fields.get("Date")?)?;
    let expires = date(fields.get("Valid-Until")?)?;
    if !matches!(arch, "amd64" | "arm64")
        || fields.get("Origin")? != "Anthropic"
        || fields.get("Suite")? != "stable"
        || fields.get("Codename")? != "stable"
        || published > now + Duration::minutes(10)
        || expires <= now
        || expires <= published
        || expires - published > Duration::days(45)
    {
        return Err(BAD_INDEX.into());
    }
    let name = format!("main/binary-{arch}/Packages");
    let mut found = None;
    for line in fields.get("SHA256")?.lines() {
        let mut parts = line.split_ascii_whitespace();
        let (Some(hash), Some(size), Some(file)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if file == name {
            if found.is_some() || parts.next().is_some() || !hex(hash, 64) {
                return Err(BAD_INDEX.into());
            }
            found = Some(Artifact {
                name: file.to_owned(),
                sha256: hash.to_owned(),
                size: artifact_size(size, MAX_INDEX)?,
            });
        }
    }
    Ok((found.ok_or(BAD_INDEX)?, expires))
}

fn packages(text: &str, arch: &str, minimum: Version, expires: OffsetDateTime) -> Result<Release> {
    let mut releases = BTreeMap::new();
    for record in text.trim().split("\n\n").filter(|s| !s.is_empty()) {
        let fields = Fields::parse(record.trim_start_matches('\n'))?;
        if fields.get("Package")? != "claude-desktop" || fields.get("Architecture")? != arch {
            continue;
        }
        let v = fields.get("Version")?;
        let key = version(v)?;
        let name = format!("pool/main/c/claude-desktop/claude-desktop_{v}_{arch}.deb");
        let sha256 = fields.get("SHA256")?;
        if releases.contains_key(&key) || fields.get("Filename")? != name || !hex(sha256, 64) {
            return Err(BAD_INDEX.into());
        }
        let deb = Artifact {
            name,
            sha256: sha256.to_owned(),
            size: artifact_size(fields.get("Size")?, MAX_PACKAGE)?,
        };
        releases.insert(
            key,
            Release {
                version: v.to_owned(),
                deb,
                expires,
            },
        );
    }
    let (key, release) = releases.pop_last().ok_or(BAD_INDEX)?;
    if key < minimum.max(version(MIN_VERSION)?) {
        return Err("Сервер предложил более старую версию Claude Desktop. Обновление остановлено.".into());
    }
    Ok(release)
}

pub(crate) fn gnu_tool(name: &str) -> Option<PathBuf> {
    [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/usr/local/MacGPG2/bin",
        "/opt/local/bin",
    ]
    .iter()
    .map(|dir| Path::new(dir).join(name))
    .find(|p| p.metadata().is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0))
}

fn trusted_signature(status: &[u8]) -> bool {
    let mut valid = false;
    for line in String::from_utf8_lossy(status).lines() {
        let Some(record) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        let parts: Vec<_> = record.split_ascii_whitespace().collect();
        match parts.first().copied() {
            Some("VALIDSIG") => {
                // For a signing subkey, the last field contains the primary fingerprint.
                if valid || parts.len() < 10 || parts.last() != Some(&SIGNER) {
                    return false;
                }
                valid = true;
            }
            Some("BADSIG" | "ERRSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG" | "FAILURE" | "NO_PUBKEY") => {
                return false;
            }
            _ => {}
        }
    }
    valid
}

pub(crate) fn verify_signature(dir: &Path, signature: &str, document: &str) -> Result<()> {
    let gpg = gnu_tool("gpg").ok_or("Для проверки подписи Anthropic установите GnuPG (gpg).")?;
    let isolated = || {
        let mut cmd = Command::new(&gpg);
        cmd.args(["--no-options", "--batch", "--no-tty", "--homedir"])
            .arg(dir)
            .args([
                "--no-autostart",
                "--disable-dirmngr",
                "--no-auto-key-retrieve",
                "--no-auto-key-import",
            ]);
        cmd
    };
    let ring = dir.join("vendor.gpg");
    let status = isolated()
        .arg("--output")
        .arg(&ring)
        .arg("--dearmor")
        .arg(dir.join("key.asc"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| BAD_SIGNATURE)?;
    if !status.success() {
        return Err(BAD_SIGNATURE.into());
    }
    let mut verify = if let Some(gpgv) = gnu_tool("gpgv") {
        let mut cmd = Command::new(gpgv);
        cmd.arg("--homedir")
            .arg(dir)
            .arg("--keyring")
            .arg(&ring)
            .arg("--status-fd=1");
        cmd
    } else {
        let mut cmd = isolated();
        cmd.args(["--no-default-keyring", "--keyring"])
            .arg(&ring)
            .args(["--status-fd=1", "--verify"]);
        cmd
    };
    let result = verify
        .arg(dir.join(signature))
        .arg(dir.join(document))
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| BAD_SIGNATURE)?;
    if !result.status.success() || !trusted_signature(&result.stdout) {
        return Err(BAD_SIGNATURE.into());
    }
    Ok(())
}

/// Recheck the bytes on disk before parsing metadata or handing them to Podman.
fn download(ctx: &Context, base: &str, artifact: &Artifact, dest: &Path, label: &str) -> Result<()> {
    ctx.check()?;
    ctx.download(
        &format!("{base}/{}", artifact.name),
        dest,
        Some(&artifact.sha256),
        Some(artifact.size),
        label,
    )?;
    let mut hash = Sha256::new();
    let mut source = File::open(dest).map_err(io_error)?.take(artifact.size + 1);
    if io::copy(&mut source, &mut hash).map_err(io_error)? != artifact.size
        || format!("{:x}", hash.finalize()) != artifact.sha256
    {
        return Err("Размер или SHA-256 не совпадает с подписанным индексом Anthropic.".into());
    }
    Ok(())
}

fn fetch_latest(ctx: &Context, minimum: Version) -> Result<Release> {
    let dir = tempfile::Builder::new()
        .prefix("mb-index-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .map_err(io_error)?;
    let folder = dir.path();
    let stable = format!("{REPOSITORY}/dists/stable");
    ctx.status("Проверяю версию через SSH…");
    for name in ["key.asc", "Release", "Release.gpg"] {
        ctx.check()?;
        let base = if name == "key.asc" {
            "https://downloads.claude.ai/claude-desktop"
        } else {
            &stable
        };
        let file = folder.join(name);
        ctx.download(&format!("{base}/{name}"), &file, None, None, "")?;
        if !(1..=MAX_METADATA).contains(&file.metadata().map_err(io_error)?.len()) {
            return Err(BAD_INDEX.into());
        }
    }
    verify_signature(folder, "Release.gpg", "Release")?;
    let release = fs::read_to_string(folder.join("Release")).map_err(io_error)?;
    let (info, expires) = index(&release, ctx.arch()?, OffsetDateTime::now_utc())?;
    let list = folder.join("Packages");
    download(ctx, &stable, &info, &list, "Индекс Claude Desktop")?;
    let text = fs::read_to_string(list).map_err(io_error)?.replace("\r\n", "\n");
    let current = packages(&text, ctx.arch()?, minimum, expires)?;
    current.check_expiry()?;
    Ok(current)
}

impl Release {
    fn check_expiry(&self) -> Result<()> {
        if self.expires <= OffsetDateTime::now_utc() {
            return Err(BAD_INDEX.into());
        }
        Ok(())
    }
}

pub fn latest(ctx: &Context, minimum: &str) -> Result<(String, u64)> {
    let lower = version(if minimum.is_empty() { MIN_VERSION } else { minimum })?;
    let release = fetch_latest(ctx, lower)?;
    Ok((release.version, release.deb.size))
}

// Explicit build contexts, never the app bundle or the user's home directory.
const PACKAGE_FILES: &[(&str, &str)] = &[
    (
        "managed-settings.json",
        include_str!("../desktop/guest/managed-settings.json"),
    ),
    ("chromium.json", include_str!("../desktop/guest/chromium.json")),
];
const GUEST_FILES: &[(&str, &str)] = &[
    (
        "paired-browser.desktop",
        include_str!("../desktop/guest/paired-browser.desktop"),
    ),
    ("mac_places.py", include_str!("../desktop/guest/mac_places.py")),
    (
        "tools_server.py",
        include_str!("../desktop/guest/tools_server.py"),
    ),
    ("handoff.py", include_str!("../desktop/guest/handoff.py")),
    ("check.py", include_str!("../desktop/guest/check.py")),
    ("audio.sh", include_str!("../desktop/guest/audio.sh")),
    ("desktop.pa", include_str!("../desktop/guest/desktop.pa")),
    ("desktop.sh", include_str!("../desktop/guest/desktop.sh")),
    ("openbox.xml", include_str!("../desktop/guest/openbox.xml")),
    ("bridge.py", include_str!("../desktop/guest/bridge.py")),
    ("browser", include_str!("../desktop/guest/browser")),
];

fn write_text(folder: &Path, name: &str, text: &str) -> Result<()> {
    let path = folder.join(name);
    let mut file = File::create_new(path).map_err(io_error)?;
    file.write_all(text.replace("\r\n", "\n").as_bytes())
        .map_err(io_error)?;
    // A restrictive umask on the host must not prevent uid 1000 reading the guest scripts.
    file.set_permissions(Permissions::from_mode(if name == "browser" {
        0o755
    } else {
        0o644
    }))
    .map_err(io_error)
}

fn contexts(package: &Path, session: &Path, release: &Release) -> Result<()> {
    let pkg = include_str!("../desktop/Containerfile.package");
    let recipe = include_str!("../desktop/Containerfile");
    let original = format!("FROM localhost/claude-us-package:{MIN_VERSION}");
    if pkg.matches(ORIGINAL_SHA).count() != 1
        || !pkg.contains("sha256sum -c -")
        || recipe.lines().next() != Some(original.as_str())
    {
        return Err("Не удалось проверить шаблон сборки Claude Desktop.".into());
    }
    let from = format!("FROM localhost/claude-us-package:{}", release.version);
    write_text(
        package,
        "Containerfile",
        &pkg.replace(ORIGINAL_SHA, &release.deb.sha256),
    )?;
    write_text(session, "Containerfile", &recipe.replacen(&original, &from, 1))?;
    for (dir, files) in [(package, PACKAGE_FILES), (session, GUEST_FILES)] {
        for (name, body) in files {
            write_text(dir, name, body)?;
        }
    }
    Ok(())
}

fn viewer_path(name: &str) -> bool {
    let mut parts = name.split('/');
    matches!(parts.next(), Some("core" | "vendor"))
        && parts.all(|p| {
            !p.is_empty()
                && !p.starts_with('.')
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}

fn extract_viewer(bytes: &[u8], dest: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(bytes);
    let mut remaining = MAX_VIEWER;
    for (number, entry) in archive.entries().map_err(|_| BAD_VIEWER)?.enumerate() {
        let mut file = entry.map_err(|_| BAD_VIEWER)?;
        let kind = file.header().entry_type();
        let raw = file.path_bytes();
        let name = std::str::from_utf8(&raw).map_err(|_| BAD_VIEWER)?;
        if number >= 4096 || !viewer_path(name.strip_suffix('/').unwrap_or(name)) {
            return Err(BAD_VIEWER.into());
        }
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() || file.size() > remaining {
            return Err(BAD_VIEWER.into());
        }
        if !name.ends_with(".js") {
            continue;
        }
        // No extract-all, inherited modes, links, or overwriting an earlier entry.
        let path = dest.join(name);
        fs::create_dir_all(path.parent().ok_or(BAD_VIEWER)?).map_err(io_error)?;
        let mut out = File::create_new(path).map_err(io_error)?;
        let n = io::copy(&mut file, &mut out).map_err(io_error)?;
        if n != file.size() {
            return Err(BAD_VIEWER.into());
        }
        remaining -= n;
    }
    if !dest.join("core/rfb.js").is_file() || !dest.join("vendor").is_dir() {
        return Err(BAD_VIEWER.into());
    }
    Ok(())
}

fn base_output(ctx: &Context, args: &[&str], limit: u64) -> Result<Vec<u8>> {
    ctx.check()?;
    let mut child = ctx
        .podman()?
        .args([
            "run",
            "--rm",
            "--network=none",
            "--pull=never",
            "--http-proxy=false",
            BASE,
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| BAD_VIEWER)?;
    let mut body = Vec::new();
    let result = child
        .stdout
        .take()
        .expect("stdout piped")
        .take(limit + 1)
        .read_to_end(&mut body);
    if result.is_err() || body.len() as u64 > limit {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BAD_VIEWER.into());
    }
    if !child.wait().map_err(|_| BAD_VIEWER)?.success() {
        return Err(BAD_VIEWER.into());
    }
    Ok(body)
}

fn build(ctx: &Context, stage: &Path, release: &Release, upgrade: Option<&Path>) -> Result<PathBuf> {
    let (pkg, session, root) = (stage.join("pkg"), stage.join("session"), stage.join("app"));
    let viewer = root.join("viewer");
    for d in [&pkg, &session, &root, &viewer] {
        fs::create_dir(d).map_err(io_error)?;
    }
    contexts(&pkg, &session, release)?;
    release.check_expiry()?;
    if let Some(current) = upgrade {
        ctx.status("Добавляю звуковые устройства к установленному клиенту…");
        let image = fs::read_to_string(current.join("image-id")).map_err(io_error)?;
        let layer = crate::mac_build::audio_layer(ctx, image.trim())?;
        let recipe = include_str!("../desktop/Containerfile");
        let rest = recipe.split_once('\n').ok_or(BAD_INSTALL)?.1;
        fs::write(session.join("Containerfile"), format!("FROM {layer}\n{rest}")).map_err(io_error)?;
    } else {
        let label = format!("Claude Desktop {}", release.version);
        download(ctx, REPOSITORY, &release.deb, &pkg.join("claude.deb"), &label)?;
        ctx.check()?;
        crate::mac_build::ensure(ctx, BASE, include_str!("../desktop/Containerfile.base"))?;
        release.check_expiry()?;
        ctx.build(&pkg, &format!("localhost/claude-us-package:{}", release.version))?;
    }
    ctx.status("Сборка образа Claude Desktop…");
    ctx.check()?;
    release.check_expiry()?;
    let desktop = format!("localhost/claude-us-desktop:{}", release.version);
    ctx.build(&session, &desktop)?;
    let info = ctx
        .podman()?
        .args(["image", "inspect", "--format", "{{.Id}}", &desktop])
        .stdin(Stdio::null())
        .output()
        .map_err(io_error)?;
    let digest = std::str::from_utf8(&info.stdout).map_err(|_| BAD_INSTALL)?.trim();
    let digest = digest.strip_prefix("sha256:").unwrap_or(digest);
    if !info.status.success() || !hex(digest, 64) {
        return Err("Не удалось проверить ID образа Claude Desktop.".into());
    }
    write_text(&root, "image-id", &format!("{digest}\n"))?;
    write_text(&root, "audio-v1", "1\n")?;
    let tar = base_output(
        ctx,
        &["tar", "-C", "/usr/share/novnc", "-cf", "-", "core", "vendor"],
        MAX_VIEWER,
    )?;
    extract_viewer(&tar, &viewer)?;
    let notice = base_output(ctx, &["cat", "/usr/share/doc/novnc/copyright"], 1024 * 1024)?;
    fs::write(viewer.join("COPYRIGHT"), notice).map_err(io_error)?;
    write_text(&viewer, "index.html", include_str!("../desktop/web/index.html"))?;
    write_text(&viewer, "viewer.js", include_str!("../desktop/web/viewer.js"))?;
    Ok(root)
}

// Same active.json layout as Claude US: first the selected build, then the last usable one.
#[derive(Debug, Deserialize, Serialize, PartialEq)]
struct Record {
    id: String,
    version: String,
}

struct State {
    current: Option<(PathBuf, String)>,
    previous: Option<Record>,
    minimum: Version,
}

fn releases_dir() -> Result<PathBuf> {
    let home = crate::apps::desktop_dir()?;
    let folder = home.join("releases");
    if !home.is_absolute() || home.is_symlink() || folder.is_symlink() {
        return Err(BAD_INSTALL.into());
    }
    Ok(folder)
}

fn lock_releases(folder: &Path) -> Result<File> {
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(folder)
        .map_err(io_error)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(folder.join("update.lock"))
        .map_err(io_error)?;
    let meta = lock.metadata().map_err(io_error)?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(BAD_INSTALL.into());
    }
    if !crate::flock::try_exclusive(&lock).map_err(io_error)? {
        return Err("В другом окне уже идёт установка или проверка версии Claude Desktop.".into());
    }
    Ok(lock)
}

fn configured(root: &Path) -> Result<Option<String>> {
    let path = root.join("image-id");
    if !path.is_file()
        || path.is_symlink()
        || path.metadata().map_err(io_error)?.len() > 128
        || !root.join("viewer/core/rfb.js").is_file()
        || ["viewer", "viewer/core", "viewer/core/rfb.js"]
            .iter()
            .any(|p| root.join(p).is_symlink())
    {
        return Ok(None);
    }
    let bytes = fs::read(path).map_err(io_error)?;
    let Ok(image) = std::str::from_utf8(&bytes) else {
        return Ok(None);
    };
    let image = image.trim();
    if !hex(image, 64) {
        return Ok(None);
    }
    Ok(Some(image.to_owned()))
}

fn available(ctx: &Context, root: &Path) -> Result<bool> {
    let Some(image) = configured(root)? else {
        return Ok(false);
    };
    let status = ctx
        .podman()?
        .args(["image", "exists", &image])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(io_error)?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err("Не удалось проверить наличие образа Podman.".into()),
    }
}

fn select(folder: &Path, resources: &Path, usable: impl Fn(&Path) -> Result<bool>) -> Result<State> {
    let pin = folder.join("active.json");
    let mut state = State {
        current: None,
        previous: None,
        minimum: version(MIN_VERSION)?,
    };
    match fs::symlink_metadata(&pin) {
        Ok(meta) => {
            if !meta.is_file() || meta.len() > 4096 {
                return Err(BAD_INSTALL.into());
            }
            let records: Vec<Record> =
                serde_json::from_slice(&fs::read(&pin).map_err(io_error)?).map_err(|_| BAD_INSTALL)?;
            if !(1..=2).contains(&records.len()) {
                return Err(BAD_INSTALL.into());
            }
            for record in records {
                if !hex(&record.id, 32) {
                    return Err(BAD_INSTALL.into());
                }
                state.minimum = state
                    .minimum
                    .max(version(&record.version).map_err(|_| BAD_INSTALL)?);
                let root = folder.join(&record.id);
                if state.current.is_none() && !root.is_symlink() && usable(&root)? {
                    state.current = Some((root, record.version.clone()));
                    state.previous = Some(record);
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(e)),
    }
    if state.current.is_none() && usable(resources)? {
        state.current = Some((resources.to_path_buf(), MIN_VERSION.into()));
    }
    Ok(state)
}

pub fn resolve(ctx: &Context, resources: &Path) -> Result<Option<(PathBuf, String)>> {
    Ok(select(&releases_dir()?, resources, |root| available(ctx, root))?.current)
}

/// Merely opening the apps panel should not start the Desktop VM.
pub fn installed(resources: &Path) -> Result<bool> {
    Ok(select(
        &releases_dir()?,
        resources,
        |root| Ok(configured(root)?.is_some()),
    )?
    .current
    .is_some())
}

fn activate(
    folder: &Path,
    root: &Path,
    release: &Release,
    previous: Option<Record>,
    verify: impl FnOnce() -> Result<()>,
) -> Result<()> {
    verify()?;
    release.check_expiry()?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let dest = folder.join(&id);
    let mut records = vec![Record {
        id,
        version: release.version.clone(),
    }];
    records.extend(previous);
    let mut pin = tempfile::NamedTempFile::new_in(folder).map_err(io_error)?;
    serde_json::to_writer(&mut pin, &records).map_err(|_| BAD_INSTALL)?;
    pin.as_file().sync_all().map_err(io_error)?;
    fs::rename(root, &dest).map_err(io_error)?;
    if let Err(e) = pin.persist(folder.join("active.json")) {
        // The existing pointer was never removed; return the new files to the private staging area.
        let _ = fs::rename(dest, root);
        return Err(io_error(e.error));
    }
    Ok(())
}

pub fn install(ctx: &Context, resources: &Path) -> Result<()> {
    ctx.check()?;
    let folder = releases_dir()?;
    let _lock = lock_releases(&folder)?;
    let state = select(&folder, resources, |root| available(ctx, root))?;
    let release = fetch_latest(ctx, state.minimum)?;
    let mut upgrade = None;
    if let Some((root, current)) = &state.current
        && version(current)? >= version(&release.version)?
    {
        if root.join("audio-v1").is_file() {
            ctx.status(&format!("Уже установлен Claude Desktop {current}."));
            return Ok(());
        }
        if state.previous.is_some() {
            upgrade = Some(root.as_path());
        }
    }
    let stage = tempfile::Builder::new()
        .prefix("u-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(&folder)
        .map_err(io_error)?;
    let root = build(ctx, stage.path(), &release, upgrade)?;
    if !available(ctx, &root)? {
        return Err("Не удалось проверить собранный образ Claude Desktop.".into());
    }
    ctx.status("Проверяю новую версию во временном профиле…");
    activate(&folder, &root, &release, state.previous, || {
        ctx.check()?;
        ctx.smoke_desktop(resources, &root)?;
        ctx.check()
    })?;
    ctx.status(&format!("Claude Desktop {} установлен.", release.version));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARCH: &str = "arm64";
    const V: &str = "21.17.10";

    fn entry(v: &str, arch: &str) -> String {
        format!(
            "Package: claude-desktop\nVersion: {v}\nArchitecture: {arch}\n\
            Filename: pool/main/c/claude-desktop/claude-desktop_{v}_{arch}.deb\n\
            SHA256: {}\nSize: 1024\nDescription: example\n more text",
            "a".repeat(64)
        )
    }

    fn release() -> Release {
        packages(
            &entry(V, ARCH),
            ARCH,
            [0; 3],
            OffsetDateTime::now_utc() + Duration::days(1),
        )
        .unwrap()
    }

    #[test]
    fn signature_must_be_unambiguous_and_trusted() {
        let sig = format!(
            "[GNUPG:] VALIDSIG {} 2026-01-01 1 0 4 0 1 10 00 {SIGNER}\n",
            "A".repeat(40)
        );
        assert!(trusted_signature(sig.as_bytes()));
        for bad in [
            String::new(),
            sig.repeat(2),
            sig.replace(SIGNER, "another"),
            format!("{sig}[GNUPG:] EXPKEYSIG x"),
        ] {
            assert!(!trusted_signature(bad.as_bytes()));
        }
    }

    #[test]
    fn release_dates_hash_and_limits() {
        let now = date("Tue, 01 Dec 2026 00:00:00 +0000").unwrap();
        let record = format!(
            "Origin: Anthropic\nSuite: stable\nCodename: stable\n\
            Date: Mon, 30 Nov 2026 21:00:00 UTC\nValid-Until: Tue, 15 Dec 2026 00:00:00 +0000\n\
            SHA256:\n {} 120 main/binary-arm64/Packages\n",
            "a".repeat(64)
        );
        let (list, expires) = index(&record, ARCH, now).unwrap();
        assert_eq!(expires - now, Duration::days(14));
        assert_eq!(list.size, 120);
        for at in [now - Duration::days(1), expires] {
            assert!(index(&record, ARCH, at).is_err());
        }
        for bad in [
            record.repeat(2),
            record.replace("stable", "test"),
            record.replace("120 ", "0 "),
            record.replace("arm64", "amd64"),
            record.replace("Nov 2026", "Nov 2025"),
            record.replace("SHA256:", "MD5Sum:"),
            record.replace("Anthropic", "other"),
        ] {
            assert!(index(&bad, ARCH, now).is_err());
        }
    }

    #[test]
    fn numeric_order_and_safe_signed_fields() {
        let valid = entry(V, ARCH);
        let list = [entry("21.17.9", ARCH), valid.clone(), entry("22.1.8", "amd64")].join("\n\n");
        let selected = |s: &str, min| packages(s, ARCH, min, OffsetDateTime::now_utc());
        assert_eq!(selected(&list, [0; 3]).unwrap().version, V);
        assert!(selected(&list, [21, 17, 11]).is_err());
        for bad in [
            entry("19.0.0", ARCH),
            entry("../21.3", ARCH),
            entry("21.0.1.4", ARCH),
            valid.replace("pool/main", "/tmp"),
            valid.replace("Size: 1024", "Size: 1073741825"),
            valid.replace("Version:", "Version: 1\nVersion:"),
            valid.replace(&"a".repeat(64), "invalid"),
            format!("{valid}\n\n{valid}"),
        ] {
            assert!(selected(&bad, [0; 3]).is_err());
        }
    }

    #[test]
    fn package_and_session_are_separate() {
        let temp = tempfile::tempdir().unwrap();
        let (pkg, app) = (temp.path().join("package"), temp.path().join("session"));
        fs::create_dir(&pkg).unwrap();
        fs::create_dir(&app).unwrap();
        let r = release();
        contexts(&pkg, &app, &r).unwrap();
        let recipe = fs::read_to_string(pkg.join("Containerfile")).unwrap();
        assert!(recipe.contains(&r.deb.sha256) && !recipe.contains(ORIGINAL_SHA));
        let recipe = fs::read_to_string(app.join("Containerfile")).unwrap();
        assert!(recipe.starts_with(&format!("FROM localhost/claude-us-package:{V}\n")));
        for line in recipe.lines().filter_map(|line| line.strip_prefix("COPY ")) {
            for name in line.split_whitespace().filter(|s| !s.starts_with(['-', '/'])) {
                assert!(app.join(name).is_file(), "missing guest file {name}");
            }
        }
        assert_eq!(app.join("browser").metadata().unwrap().mode() & 0o777, 0o755);
        assert!(!app.join("claude.deb").exists() && !pkg.join("bridge.py").exists());
    }

    fn viewer_tar(extra: tar::EntryType) -> Vec<u8> {
        let mut out = tar::Builder::new(Vec::new());
        for (name, kind) in [
            ("core/rfb.js", tar::EntryType::Regular),
            ("vendor/test.js", extra),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            h.set_size(1);
            h.set_mode(0o755);
            out.append_data(&mut h, name, &b"x"[..]).unwrap();
        }
        out.into_inner().unwrap()
    }

    #[test]
    fn viewer_accepts_regular_js_only() {
        for bad in [
            "/core/rfb.js",
            "core/../x",
            "other/a.js",
            "vendor/.hidden/x",
            "core//x",
        ] {
            assert!(!viewer_path(bad));
        }
        for kind in [
            tar::EntryType::Symlink,
            tar::EntryType::Link,
            tar::EntryType::Regular,
        ] {
            let temp = tempfile::tempdir().unwrap();
            assert_eq!(
                extract_viewer(&viewer_tar(kind), temp.path()).is_ok(),
                kind.is_file()
            );
        }
    }

    #[test]
    fn activation_preserves_previous_selection_until_smoke_succeeds() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let old = "a".repeat(32);
        let pin = dir.join("active.json");
        let initial = format!(r#"[{{"id":"{old}","version":"21.1.0"}}]"#);
        fs::write(&pin, &initial).unwrap();
        let candidate = dir.join("candidate");
        fs::create_dir(&candidate).unwrap();
        let previous = || {
            Some(Record {
                id: old.clone(),
                version: "21.1.0".into(),
            })
        };
        assert!(activate(dir, &candidate, &release(), previous(), || Err("offline".into())).is_err());
        assert_eq!(fs::read_to_string(&pin).unwrap(), initial);
        activate(dir, &candidate, &release(), previous(), || {
            assert_eq!(fs::read_to_string(&pin).unwrap(), initial);
            Ok(())
        })
        .unwrap();
        let records: Vec<Record> = serde_json::from_slice(&fs::read(&pin).unwrap()).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].id, old);
        assert!(dir.join(&records[0].id).is_dir());
        let old_root = dir.join(&old);
        let state = select(dir, dir, |root| Ok(root == old_root)).unwrap();
        assert_eq!(state.current.unwrap().0, old_root);
        assert_eq!(state.minimum, version(V).unwrap());
    }

    #[test]
    fn old_bundle_bad_pointer_and_concurrent_update() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let lock = lock_releases(dir).unwrap();
        assert!(lock_releases(dir).is_err());
        drop(lock);
        let state = select(dir, dir, |_| Ok(true)).unwrap();
        assert_eq!(state.current.unwrap(), (dir.to_path_buf(), MIN_VERSION.into()));
        fs::write(
            dir.join("active.json"),
            r#"[{"id":"../escape","version":"21.0.1"}]"#,
        )
        .unwrap();
        assert!(select(dir, dir, |_| Ok(true)).is_err());
    }
}
