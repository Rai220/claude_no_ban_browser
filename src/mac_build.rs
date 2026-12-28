//! Debian layers for both clients. Only Context::download can access the network.
//! APT verifies the signed distribution metadata inside a networkless Podman build.
use crate::apps::Context;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::Mutex;

const LABEL: &str = "local.minibrowser.offline-base";
const MIRROR: &str = "https://deb.debian.org/";
const SUITES: [&str; 3] = [
    "debian/dists/trixie",
    "debian/dists/trixie-updates",
    "debian-security/dists/trixie-security",
];
// Match the original deps.py recipe byte-for-byte, including five spaces after &&.
const PLAN: &str = "FROM scratch
ADD rootfs.tar.gz /
COPY --chmod=755 repo /repo
RUN sed -i 's#http://deb.debian.org/#file:/repo/#g' /etc/apt/sources.list.d/debian.sources &&     apt-get -o Acquire::By-Hash=no -o Acquire::Languages=none -o APT::Update::Error-Mode=any update
";
const INSTALL: &str = "apt-get install -y --no-install-recommends ";
const DISK: &str = "Не удалось подготовить файлы Debian. Проверьте свободное место и права доступа.";
const BAD_INDEX: &str = "APT вернул некорректный путь, размер или SHA-256 пакета Debian.";

// Official debuerreotype trixie-slim OCI layers, 2026-12-18.
fn rootfs(arch: &str) -> Result<(&'static str, &'static str), String> {
    match arch {
        "arm64" => Ok((
            "c6456e3451089a15330de6fa33c75d47fa1ef247",
            "9ecb652be573c707bd41b8b97f2597c2edd52a5ca421b966f5c8fc8a118ba6ed",
        )),
        "amd64" => Ok((
            "487d9833dca11a746bb161bf9c7d7277a17c41b3",
            "95e67d9a68c49a4851abf3fb57c4ce47e2062edebb16dd0a4bd711b40f37a13b",
        )),
        _ => Err("Нужна машина Podman arm64 или amd64.".into()),
    }
}

fn fingerprint(digest: &str, recipe: &str) -> String {
    format!("{:x}", Sha256::digest(format!("{digest}{PLAN}{recipe}")))
}

fn cached(stdout: &[u8], expected: &str) -> bool {
    let Ok(images) = serde_json::from_slice::<Vec<serde_json::Value>>(stdout) else {
        return false;
    };
    let [image] = images.as_slice() else { return false };
    let labels = image["Labels"]
        .as_object()
        .filter(|m| !m.is_empty())
        .or_else(|| image["Config"]["Labels"].as_object());
    labels.and_then(|m| m.get(LABEL)).and_then(|v| v.as_str()) == Some(expected)
}

// Only parse our embedded Containerfile.base templates. Package names are
// passed to APT as separate arguments and reused in the final Containerfile.
fn recipe_parts(recipe: &str) -> Result<(String, String), String> {
    let invalid = "Не удалось прочитать рецепт установки Debian.";
    let body = recipe.replace("\\\n", " ");
    let (_, install) = body.split_once(INSTALL).ok_or(invalid)?;
    let (names, cleanup) = install.split_once("&&").ok_or(invalid)?;
    let names: Vec<_> = names.split_ascii_whitespace().collect();
    let cleanup = cleanup.trim();
    if names.is_empty()
        || names.iter().any(|s| {
            s.starts_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
        })
        || cleanup.is_empty()
        || cleanup.contains(['\n', '\r'])
    {
        return Err(invalid.into());
    }
    Ok((names.join(" "), cleanup.to_owned()))
}

#[derive(Debug, PartialEq)]
struct Package {
    size: u64,
    digest: String,
}

fn pool_path(field: &str) -> Result<String, String> {
    // APT escapes '+' and '~' in Debian versions. Never decode separators.
    let path = field
        .strip_prefix("'file:/repo/")
        .and_then(|s| s.strip_suffix('\''))
        .ok_or(BAD_INDEX)?
        .replace("%2b", "+")
        .replace("%2B", "+")
        .replace("%7e", "~")
        .replace("%7E", "~");
    let rest = path
        .strip_prefix("debian/pool/main/")
        .or_else(|| path.strip_prefix("debian-security/pool/updates/main/"))
        .ok_or(BAD_INDEX)?;
    if !rest.ends_with(".deb")
        || !rest.contains('/')
        || rest.split('/').any(|part| {
            part.is_empty()
                || part.starts_with('.')
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.+~-".contains(&b))
        })
    {
        return Err(BAD_INDEX.into());
    }
    Ok(path)
}

fn packages(output: &[u8]) -> Result<BTreeMap<String, Package>, String> {
    let mut result = BTreeMap::new();
    for line in std::str::from_utf8(output)
        .map_err(|_| BAD_INDEX)?
        .lines()
        .filter(|s| s.starts_with('\''))
    {
        let mut fields = line.split_ascii_whitespace();
        let (Some(uri), Some(_), Some(size), Some(hash), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(BAD_INDEX.into());
        };
        let path = pool_path(uri)?;
        let digest = hash.strip_prefix("SHA256:").ok_or(BAD_INDEX)?;
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BAD_INDEX.into());
        }
        let size = size
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=1 << 30).contains(n))
            .ok_or(BAD_INDEX)?;
        let package = Package {
            size,
            digest: digest.to_ascii_lowercase(),
        };
        if result.get(&path).is_some_and(|prior| prior != &package) {
            return Err(BAD_INDEX.into());
        }
        result.insert(path, package);
    }
    if result.is_empty() {
        return Err("APT не вернул список пакетов Debian.".into());
    }
    Ok(result)
}

fn fetch(
    ctx: &Context,
    url: &str,
    dest: &Path,
    hash: Option<&str>,
    size: Option<u64>,
    label: &str,
) -> Result<(), String> {
    fs::create_dir_all(dest.parent().ok_or(DISK)?).map_err(|_| DISK)?;
    for attempt in 1..=3 {
        ctx.check()?;
        match ctx.download(url, dest, hash, size, label) {
            Ok(()) => {
                return fs::set_permissions(dest, fs::Permissions::from_mode(0o644)).map_err(|_| DISK.into());
            }
            Err(err) if attempt == 3 => return Err(err),
            Err(_) => {
                // A partially written file must not count toward a retry.
                let _ = fs::remove_file(dest);
            }
        }
    }
    unreachable!()
}

fn fetch_packages(ctx: &Context, root: &Path, files: &BTreeMap<String, Package>) -> Result<(), String> {
    let total = files.values().map(|p| p.size).sum();
    let queue = Mutex::new(files.iter());
    let completed = Mutex::new(Ok(0_u64));
    ctx.progress("Пакеты Debian", 0, Some(total));
    std::thread::scope(|scope| {
        for _ in 0..files.len().min(8) {
            scope.spawn(|| {
                loop {
                    let Some((path, package)) = queue.lock().unwrap().next() else {
                        return;
                    };
                    if completed.lock().unwrap().is_err() {
                        return;
                    }
                    let result = fetch(
                        ctx,
                        &format!("{MIRROR}{path}"),
                        &root.join(path),
                        Some(&package.digest),
                        Some(package.size),
                        "",
                    );
                    // Announce only verified bytes. Concurrent retries cannot count
                    // partial files twice or overwrite the first error.
                    let mut state = completed.lock().unwrap();
                    let Ok(bytes) = &mut *state else { return };
                    if let Err(err) = result {
                        *state = Err(err);
                        return;
                    }
                    *bytes += package.size;
                    ctx.progress("Пакеты Debian", *bytes, Some(total));
                }
            });
        }
    });
    completed.into_inner().unwrap()?;
    // _apt needs to traverse the mounted pool even if the launcher has umask 077.
    let mut dirs = std::collections::BTreeSet::new();
    for path in files.keys() {
        dirs.extend(
            Path::new(path)
                .ancestors()
                .skip(1)
                .filter(|d| !d.as_os_str().is_empty()),
        );
    }
    for path in dirs {
        fs::set_permissions(root.join(path), fs::Permissions::from_mode(0o755)).map_err(|_| DISK)?;
    }
    Ok(())
}

fn build_layer(ctx: &Context, base_tag: &str, recipe: &str, digest: &str, plan: &Path) -> Result<(), String> {
    let (names, cleanup) = recipe_parts(recipe)?;
    let tag = format!("localhost/mb-apt-plan:{}", uuid::Uuid::new_v4().simple());
    let mut untag = ctx.podman()?;
    ctx.status("Проверка индексов Debian…");
    ctx.build(plan, &tag)?;
    let result = (|| {
        ctx.check()?;
        // Use signed APT lists from the offline plan layer. Plain --print-uris
        // defaults to MD5. Force SHA256 and refuse any other hash in packages().
        let output = ctx
            .podman()?
            .args([
                "run",
                "--rm",
                "--network=none",
                "--pull=never",
                "--http-proxy=false",
                "--entrypoint=/usr/bin/apt-get",
                &tag,
                "--print-uris",
                "-o",
                "Acquire::ForceHash=SHA256",
                "--no-install-recommends",
                "-y",
                "install",
            ])
            .args(names.split_ascii_whitespace())
            .stdin(Stdio::null())
            .output()
            .map_err(|_| "Не удалось запустить APT внутри Podman.")?;
        if !output.status.success() {
            return Err("APT не смог подобрать пакеты для установки.".into());
        }
        let files = packages(&output.stdout)?;
        let context = tempfile::tempdir().map_err(|_| DISK)?;
        let root = context.path();
        fetch_packages(ctx, root, &files)?;
        let mut mounts = String::new();
        for dir in ["debian", "debian-security"] {
            if root.join(dir).is_dir() {
                mounts.push_str(&format!(
                    " --mount=type=bind,source={dir}/pool,target=/repo/{dir}/pool"
                ));
            }
        }
        let file = format!(
            "FROM {tag}\nENV DEBIAN_FRONTEND=noninteractive\nRUN{mounts} {INSTALL}{names} && {cleanup}\nLABEL {LABEL}=\"{digest}\"\n"
        );
        fs::write(root.join("Containerfile"), file).map_err(|_| DISK)?;
        ctx.check()?;
        ctx.status("Сборка образа…");
        ctx.build(root, base_tag)
    })();
    // The same image may carry tags of other concurrent builds. Remove only ours.
    let _ = untag.args(["untag", &tag, &tag]).output();
    result
}

// Upgrade a pinned Desktop image without fetching the vendor package again.
// Revalidate the signed APT indexes included in that image. Older indexes may
// have expired, in which case use a fresh set via the profile's SSH tunnel.
pub fn audio_layer(ctx: &Context, image: &str) -> Result<String, String> {
    if !crate::guest::is_id(image) {
        return Err(DISK.into());
    }
    let recipe = "apt-get install -y --no-install-recommends pulseaudio pulseaudio-utils && rm -rf /var/lib/apt/lists/*";
    let digest = fingerprint(image, recipe);
    let tag = format!("localhost/mb-desktop-audio:{digest}");
    let inspect = ctx
        .podman()?
        .args(["image", "inspect", &tag])
        .output()
        .map_err(|_| DISK)?;
    if inspect.status.success() && cached(&inspect.stdout, &digest) {
        return Ok(tag);
    }
    let work = tempfile::tempdir().map_err(|_| DISK)?;
    let plan = work.path();
    let update =
        "apt-get -o Acquire::By-Hash=no -o Acquire::Languages=none -o APT::Update::Error-Mode=any update";
    let fresh = ctx
        .podman()?
        .args([
            "run",
            "--network=none",
            "--http-proxy=false",
            "--pull=never",
            "--rm",
            "--user=0:0",
            "--entrypoint=/bin/sh",
            image,
            "-ec",
            update,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| DISK)?
        .status
        .success();
    let indices = if fresh {
        ""
    } else {
        fetch_indices(ctx, plan)?;
        "COPY --chmod=755 repo /repo"
    };
    let file = format!("FROM {image}\nUSER 0:0\n{indices}\nRUN {update}\n");
    fs::write(plan.join("Containerfile"), file).map_err(|_| DISK)?;
    build_layer(ctx, &tag, recipe, &digest, plan)?;
    Ok(tag)
}

pub fn ensure(ctx: &Context, base_tag: &str, recipe: &str) -> Result<(), String> {
    if !matches!(
        base_tag,
        "localhost/minibrowser-cli-base:1" | "localhost/claude-us-base:1"
    ) {
        return Err("Неизвестный базовый образ Podman.".into());
    }
    ctx.check()?;
    let arch = ctx.arch();
    let (revision, root_hash) = rootfs(arch)?;
    let recipe = recipe.replace("\r\n", "\n");
    let digest = fingerprint(root_hash, &recipe);
    let inspect = ctx
        .podman()?
        .args(["image", "inspect", base_tag])
        .output()
        .map_err(|_| "Не удалось проверить образ Podman.")?;
    if inspect.status.success() && cached(&inspect.stdout, &digest) {
        return Ok(());
    }

    let stage = tempfile::tempdir().map_err(|_| DISK)?;
    let plan = stage.path();
    fs::write(plan.join("Containerfile"), PLAN).map_err(|_| DISK)?;
    let url = format!(
        "https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts/{revision}/trixie/slim/oci/blobs/rootfs.tar.gz"
    );
    fetch(
        ctx,
        &url,
        &plan.join("rootfs.tar.gz"),
        Some(root_hash),
        None,
        "Базовая система Debian",
    )?;
    fetch_indices(ctx, plan)?;
    ctx.check()?;
    build_layer(ctx, base_tag, &recipe, &digest, plan)
}

fn fetch_indices(ctx: &Context, plan: &Path) -> Result<(), String> {
    let arch = ctx.arch();
    let index = format!("main/binary-{arch}/Packages.xz");
    for suite in SUITES {
        let name = suite.rsplit('/').next().unwrap();
        for (file, label) in [("InRelease", "Подпись Debian"), (index.as_str(), "Индекс Debian")]
        {
            let url = format!("{MIRROR}{suite}/{file}");
            let dest = plan.join("repo").join(suite).join(file);
            fetch(ctx, &url, &dest, None, None, &format!("{label} · {name}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

    #[test]
    fn apt_uris_and_hashes() {
        let line = format!(
            "'file:/repo/debian/pool/main/s/sample/fixture_123%7edeb1%2b6_arm64.deb' sample_123~deb1+6_arm64.deb 456 SHA256:{SHA}\n"
        );
        let files = packages(format!("Reading package lists...\n{line}{line}").as_bytes()).unwrap();
        assert_eq!(files.len(), 1);
        let item = &files["debian/pool/main/s/sample/fixture_123~deb1+6_arm64.deb"];
        assert_eq!(item.size, 456);
        assert_eq!(item.digest, SHA);
        assert!(
            packages(
                line.replace("debian/pool", "debian-security/pool/updates")
                    .as_bytes()
            )
            .is_ok()
        );
        for bad in [
            line.replace("SHA256:", "MD5Sum:"),
            line.replace(SHA, "0"),
            line.replace("456 SHA", "0 SHA"),
            line.replace("file:/repo/", "https://example.org/"),
            line.replace("/sample/", "/../"),
            line.replace("/sample/", "/%2e%2e/"),
            line.replace("/sample/", "/x%2Fy/"),
            format!("{line}{}", line.replace("456 SHA", "900 SHA")),
        ] {
            assert!(packages(bad.as_bytes()).is_err());
        }
        assert!(packages(b"").is_err());
    }

    #[test]
    fn legacy_cache_and_recipe() {
        let recipe = "# Template for desktop/deps.py only. No remote FROM or networked apt.\nFROM scratch\nRUN apt-get install -y --no-install-recommends \\\n    ca-certificates curl git gpg gpgv iproute2 libstdc++6 python3 ripgrep tzdata && \\\n    rm -rf /var/lib/apt/lists/* && useradd -m -u 1000 -s /bin/bash claude && \\\n    install -d -o 1000 -g 1000 /opt/cli /project\n";
        assert_eq!(
            fingerprint(rootfs("arm64").unwrap().1, recipe),
            "7166b91ad5732768354656eb216b71d66f72ddca48af8c28e9650201919b6e35"
        );
        assert_eq!(
            fingerprint(rootfs("amd64").unwrap().1, recipe),
            "1b1a27dde61b1d59219cbec1b50f6c35cc78b4c74d63fa0b5b0fff78cd80c007"
        );
        assert!(rootfs("other").is_err());
        assert!(recipe_parts(recipe).unwrap().0.contains("libstdc++6"));
        assert!(recipe_parts(&recipe.replace("curl", "a;touch")).is_err());
        assert!(cached(
            br#"[{"Labels":{"local.minibrowser.offline-base":"valid"}}]"#,
            "valid"
        ));
        assert!(cached(
            br#"[{"Config":{"Labels":{"local.minibrowser.offline-base":"valid"}}}]"#,
            "valid"
        ));
        assert!(!cached(
            br#"[{"Labels":{"local.minibrowser.offline-base":"old"}}]"#,
            "valid"
        ));
        assert!(!cached(b"[]", "valid"));
    }
}
