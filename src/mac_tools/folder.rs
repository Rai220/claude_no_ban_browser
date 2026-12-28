//! Descriptor-relative access to one directory granted by the native user.
//! The guest supplies only relative, validated file names.
use icu_properties::{
    CodePointMapData,
    props::{GeneralCategory, GeneralCategoryGroup},
};
use objc2_foundation::{NSString, NSStringCompareOptions};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::path::{Component, Path};

const LIMIT: usize = 1024 * 1024;
const ITEMS: usize = 200;
const DIRECTORY: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
const DATALESS: u32 = 0x40000000;
type Result<T> = io::Result<T>;

const PRIVATE: &[&str] = &[
    "access.json",
    "agents.local.md",
    "agents.md",
    "applications",
    "auth",
    "authorized_keys",
    "claude.local.md",
    "claude.md",
    "claude_desktop_config.json",
    "cloudstorage",
    "config",
    "config.json",
    "cookies",
    "copilot-instructions.md",
    "dropbox",
    "env",
    "gemini.md",
    "gnupg",
    "icloud drive",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa",
    "instructions.md",
    "keychains",
    "known_hosts",
    "library",
    "login data",
    "mcp.json",
    "mobile documents",
    "netrc",
    "onedrive",
    "private",
    "profiles",
    "secrets",
    "settings",
    "settings.json",
    "skill.md",
    "soul.md",
    "ssh",
    "vault",
    "vault.bin",
    "vault.json",
    "wallet",
];
const SUFFIXES: &[&str] = &[
    ".action",
    ".alias",
    ".app",
    ".bundle",
    ".command",
    ".config",
    ".desktop",
    ".env",
    ".framework",
    ".gpg",
    ".icloud",
    ".jks",
    ".kdbx",
    ".kext",
    ".key",
    ".keychain",
    ".keychain-db",
    ".mobileconfig",
    ".p12",
    ".pem",
    ".pfx",
    ".photoslibrary",
    ".plist",
    ".plugin",
    ".ppk",
    ".ssh",
    ".webloc",
    ".workflow",
];
const SENSITIVE: &[&str] = &[
    ".env.",
    "api-key",
    "api_key",
    "apikey",
    "auth.json",
    "cookie",
    "credential",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa",
    "keychain",
    "keyfile",
    "keyring",
    "password",
    "private-key",
    "private_key",
    "secret",
    "seed_phrase",
    "token",
    "парол",
    "секрет",
    "токен",
];

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or_else(denied)
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn fold(text: &str) -> String {
    // NFKC before locale-independent Unicode case folding. In particular, full-width
    // characters must not circumvent dot, path, extension or sensitive-name checks.
    objc2::rc::autoreleasepool(|_| {
        NSString::from_str(text)
            .precomposedStringWithCompatibilityMapping()
            .stringByFoldingWithOptions_locale(NSStringCompareOptions::CaseInsensitiveSearch, None)
            .to_string()
    })
}

fn forbidden(c: char) -> bool {
    GeneralCategoryGroup::Other.contains(CodePointMapData::<GeneralCategory>::new().get(c))
}

fn printable(c: char) -> bool {
    c == ' '
        || (!forbidden(c)
            && !GeneralCategoryGroup::Separator.contains(CodePointMapData::<GeneralCategory>::new().get(c)))
}

fn check_name(name: &str) -> Result<String> {
    let folded = fold(name);
    let s = folded.as_str();
    require(
        !s.is_empty()
            && !s.starts_with('.')
            && !s.ends_with('.')
            && s == s.trim()
            && !s.contains(['/', ':', '\\'])
            && !s.chars().any(forbidden)
            && !name.chars().any(forbidden)
            && !PRIVATE.contains(&s)
            && !SUFFIXES.iter().any(|suffix| s.ends_with(suffix))
            && !SENSITIVE.iter().any(|word| s.contains(word)),
    )?;
    Ok(folded)
}

fn parts(path: &str, listing: bool) -> Result<Vec<&str>> {
    if listing && path == "." {
        return Ok(Vec::new());
    }
    require((1..=1024).contains(&path.chars().count()))?;
    let names: Vec<_> = path.split('/').collect();
    require(names.len() <= 48)?;
    for part in &names {
        check_name(part)?;
    }
    Ok(names)
}

fn c_text(raw: &[libc::c_char]) -> Result<String> {
    let end = raw.iter().position(|&c| c == 0).ok_or_else(denied)?;
    String::from_utf8(raw[..end].iter().map(|&c| c as u8).collect()).map_err(|_| denied())
}

fn local(fs: &libc::statfs) -> bool {
    fs.f_flags & libc::MNT_LOCAL as u32 != 0
        && c_text(&fs.f_fstypename).is_ok_and(|name| matches!(name.as_str(), "apfs" | "hfs"))
}

// Consult only the cached mount table before looking up a child. Avoid even a
// metadata query into a network mount or a non-local file provider.
fn excluded_mounts() -> Result<HashSet<String>> {
    // SAFETY: the first call only counts mounts, the second is bounded by the buffer size.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    require((1..8192).contains(&count))?;
    let mut entries = vec![MaybeUninit::<libc::statfs>::uninit(); count as usize + 16];
    let bytes = size_of_val(entries.as_slice());
    let used = unsafe { libc::getfsstat(entries.as_mut_ptr().cast(), bytes as i32, libc::MNT_NOWAIT) };
    require(used > 0 && (used as usize) < entries.len())?;
    let mut excluded = HashSet::new();
    for entry in &entries[..used as usize] {
        // SAFETY: only the entries initialized by getfsstat are visited.
        let fs = unsafe { entry.assume_init_ref() };
        if !local(fs) {
            let mount = c_text(&fs.f_mntonname)?;
            require(mount.starts_with('/'))?;
            excluded.insert(fold(mount.trim_end_matches('/')));
        }
    }
    Ok(excluded)
}

fn name_cstr(name: &str) -> Result<CString> {
    CString::new(name).map_err(|_| denied())
}

fn open_at(dir: &File, name: &CStr, flags: i32) -> Result<File> {
    // SAFETY: name is a single NUL-terminated component. A fresh descriptor is
    // transferred to File exactly once, including the temporary O_EXCL case.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn stat(dir: &File, name: Option<&CStr>) -> Result<libc::stat> {
    let mut st = MaybeUninit::uninit();
    // SAFETY: the descriptor and optional C string outlive the call. On success
    // either fstat or fstatat has initialized st. Never follow a symbolic link.
    let status = unsafe {
        if let Some(name) = name {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } else {
            libc::fstat(dir.as_raw_fd(), st.as_mut_ptr())
        }
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { st.assume_init() })
}

fn directory(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFDIR
}

fn same(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

fn same_version(a: &libc::stat, b: &libc::stat) -> bool {
    same(a, b) && a.st_ctime == b.st_ctime && a.st_ctime_nsec == b.st_ctime_nsec
}

fn check_stat(st: &libc::stat, dev: libc::dev_t) -> Result<()> {
    // SAFETY: geteuid has no pointer arguments.
    require(st.st_dev == dev && st.st_uid == unsafe { libc::geteuid() } && st.st_flags & DATALESS == 0)?;
    require(
        directory(st)
            || (st.st_mode & libc::S_IFMT == libc::S_IFREG
                && st.st_nlink == 1
                && st.st_mode & 0o111 == 0
                && (0..=LIMIT as i64).contains(&st.st_size)),
    )
}

fn valid_text(text: &str) -> Result<()> {
    require(
        text.len() <= LIMIT
            && text
                .bytes()
                .all(|c| c >= 32 || matches!(c, b'\r' | b'\n' | b'\t')),
    )
}

pub(super) struct Folder {
    root: File,
    path: String,
    dev: libc::dev_t,
    writable: bool,
}

/// Bind the prompt to the directory and file version seen *before* confirmation.
pub(super) struct WritePlan<'a> {
    path: &'a str,
    text: &'a str,
    parent: libc::stat,
    previous: Option<libc::stat>,
}

impl Folder {
    pub(super) fn open(path: &Path, writable: bool) -> Result<Self> {
        let home = dirs::home_dir().ok_or_else(denied)?;
        Self::open_in(path, &home, writable)
    }

    pub(super) fn open_in(path: &Path, home: &Path, writable: bool) -> Result<Self> {
        require(home.is_absolute() && home.components().count() >= 3 && path != home)?;
        for component in path.strip_prefix(home).map_err(|_| denied())?.components() {
            let Component::Normal(part) = component else {
                return Err(denied());
            };
            check_name(part.to_str().ok_or_else(denied)?)?;
        }
        let mounts = excluded_mounts()?;
        let mut prefix = String::new();
        let mut root = File::open("/")?;
        for part in path.components().skip(1) {
            let Component::Normal(part) = part else {
                return Err(denied());
            };
            let part = part.to_str().ok_or_else(denied)?;
            prefix.push('/');
            prefix.push_str(part);
            require(!mounts.contains(&fold(&prefix)))?;
            let name = name_cstr(part)?;
            let before = stat(&root, Some(&name))?;
            require(directory(&before) && before.st_flags & DATALESS == 0)?;
            root = open_at(&root, &name, DIRECTORY)?;
            require(same(&before, &stat(&root, None)?))?;
        }
        let mut fs = MaybeUninit::uninit();
        // SAFETY: fstatfs initializes fs on success.
        require(unsafe { libc::fstatfs(root.as_raw_fd(), fs.as_mut_ptr()) } == 0)?;
        require(local(unsafe { fs.assume_init_ref() }))?;
        let st = stat(&root, None)?;
        check_stat(&st, st.st_dev)?;
        Ok(Self {
            root,
            path: prefix,
            dev: st.st_dev,
            writable,
        })
    }

    fn inspect(&self, dir: &File, name: &CStr) -> Result<libc::stat> {
        let meta = stat(dir, Some(name))?;
        check_stat(&meta, self.dev)?;
        Ok(meta)
    }

    fn walk(&self, parts: &[&str], mounts: &HashSet<String>) -> Result<(File, String)> {
        let mut dir = open_at(&self.root, c".", DIRECTORY)?;
        let mut prefix = self.path.clone();
        check_stat(&stat(&dir, None)?, self.dev)?;
        for &name in parts {
            prefix.push('/');
            prefix.push_str(name);
            require(!mounts.contains(&fold(&prefix)))?;
            let component = name_cstr(name)?;
            let before = self.inspect(&dir, &component)?;
            require(directory(&before))?;
            dir = open_at(&dir, &component, DIRECTORY)?;
            let after = stat(&dir, None)?;
            check_stat(&after, self.dev)?;
            require(same(&before, &after))?;
        }
        Ok((dir, prefix))
    }

    fn target(&self, path: &str) -> Result<(File, CString)> {
        let names = parts(path, false)?;
        let (name, parent) = names.split_last().ok_or_else(denied)?;
        let mounts = excluded_mounts()?;
        let (dir, prefix) = self.walk(parent, &mounts)?;
        require(!mounts.contains(&fold(&format!("{prefix}/{name}"))))?;
        Ok((dir, name_cstr(name)?))
    }

    pub(super) fn list(&self, path: &str) -> Result<Value> {
        let mounts = excluded_mounts()?;
        let (dir, prefix) = self.walk(&parts(path, true)?, &mounts)?;
        let mut entries = Vec::new();
        let mut scan = Directory::open(&dir)?;
        let mut count = 0;
        let mut truncated = false;
        while let Some(name) = scan.next()? {
            if name == "." || name == ".." {
                continue;
            }
            if count >= ITEMS * 10 || entries.len() >= ITEMS {
                truncated = true;
                break;
            }
            count += 1;
            let Ok(sort_key) = check_name(&name) else {
                continue;
            };
            if mounts.contains(&fold(&format!("{prefix}/{name}"))) {
                continue;
            }
            let Ok(meta) = self.inspect(&dir, &name_cstr(&name)?) else {
                continue;
            };
            let (kind, size) = if directory(&meta) {
                ("directory", None)
            } else {
                ("file", Some(meta.st_size))
            };
            entries.push((sort_key, json!({"name": name, "kind": kind, "bytes": size})));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let entries: Vec<_> = entries.into_iter().map(|(_, item)| item).collect();
        Ok(json!({"entries": entries, "truncated": truncated, "writable": self.writable}))
    }

    fn read_at(&self, dir: &File, name: &CStr, previous: &libc::stat) -> Result<String> {
        require(!directory(previous))?;
        let file = open_at(dir, name, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY)?;
        let current = stat(&file, None)?;
        check_stat(&current, self.dev)?;
        require(same_version(previous, &current))?;
        let mut text = String::new();
        (&file).take(LIMIT as u64 + 1).read_to_string(&mut text)?;
        valid_text(&text)?;
        require(same_version(&current, &stat(&file, None)?))?;
        Ok(text)
    }

    pub(super) fn read(&self, path: &str) -> Result<Value> {
        let (dir, name) = self.target(path)?;
        let meta = self.inspect(&dir, &name)?;
        Ok(json!({"text":self.read_at(&dir, &name, &meta)?}))
    }

    fn current(&self, dir: &File, name: &CStr) -> Result<Option<libc::stat>> {
        match self.inspect(dir, name) {
            Ok(meta) => Ok(Some(meta)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(super) fn prepare<'a>(&self, path: &'a str, text: &'a str) -> Result<WritePlan<'a>> {
        require(self.writable && path.len() <= 800 && path.chars().all(printable))?;
        require(matches!(
            fold(path).rsplit_once('.'),
            Some((_, "txt" | "md" | "csv" | "tsv"))
        ))?;
        valid_text(text)?;
        require(!text.starts_with("#!"))?;
        let (dir, name) = self.target(path)?;
        let previous = self.current(&dir, &name)?;
        if let Some(old) = &previous {
            require(old.st_mode & libc::S_IWUSR != 0 && !self.read_at(&dir, &name, old)?.starts_with("#!"))?;
        }
        Ok(WritePlan {
            path,
            text,
            parent: stat(&dir, None)?,
            previous,
        })
    }

    pub(super) fn commit(&self, plan: WritePlan<'_>, active: impl Fn() -> bool) -> Result<Value> {
        let (path, text) = (plan.path, plan.text);
        require(self.writable && active())?;
        let (dir, name) = self.target(path)?;
        require(same(&stat(&dir, None)?, &plan.parent))?;
        let temp = name_cstr(&format!(".claude-edit-{}", uuid::Uuid::new_v4().simple()))?;
        let mut output = open_at(&dir, &temp, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        let mut publish = || -> Result<()> {
            output.write_all(text.as_bytes())?;
            output.sync_all()?;
            let written = stat(&output, None)?;
            check_stat(&written, self.dev)?;
            let source = self.inspect(&dir, &temp)?;
            require(same_version(&written, &source))?;
            let current = self.current(&dir, &name)?;
            let flags = match (plan.previous, current) {
                (Some(old), Some(now)) if same_version(&old, &now) => 0,
                (None, None) => libc::RENAME_EXCL,
                _ => return Err(denied()),
            };
            require(active())?;
            let fd = dir.as_raw_fd();
            // SAFETY: both names are NUL-terminated and anchored to the same
            // checked directory. A new file may never replace an existing name.
            require(unsafe { libc::renameatx_np(fd, temp.as_ptr(), fd, name.as_ptr(), flags) } == 0)
        };
        if let Err(e) = publish() {
            // Only clean up our own temporary file, even if its name was raced.
            if let (Ok(a), Ok(b)) = (stat(&output, None), stat(&dir, Some(&temp)))
                && same(&a, &b)
            {
                // SAFETY: dir and temp are live and temp is a single component.
                unsafe { libc::unlinkat(dir.as_raw_fd(), temp.as_ptr(), 0) };
            }
            return Err(e);
        }
        Ok(json!({"bytes": text.len()}))
    }
}

struct Directory(*mut libc::DIR);

impl Directory {
    fn open(dir: &File) -> Result<Self> {
        let copy = open_at(dir, c".", DIRECTORY)?;
        // SAFETY: fdopendir obtains exclusive ownership of copy on success.
        let ptr = unsafe { libc::fdopendir(copy.as_raw_fd()) };
        if ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _ = copy.into_raw_fd();
        Ok(Self(ptr))
    }

    fn next(&mut self) -> Result<Option<String>> {
        // SAFETY: readdir returns a NUL-terminated name, valid until the next
        // operation on this directory stream. Copy it before returning.
        unsafe {
            *libc::__error() = 0;
            let record = libc::readdir(self.0);
            if record.is_null() {
                return if *libc::__error() == 0 {
                    Ok(None)
                } else {
                    Err(io::Error::last_os_error())
                };
            }
            let name = CStr::from_ptr(std::ptr::addr_of!((*record).d_name).cast());
            Ok(Some(name.to_str().unwrap_or_default().to_owned()))
        }
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        // SAFETY: fdopendir succeeded, and this is the sole owner.
        unsafe { libc::closedir(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    struct Fixture {
        _tmp: tempfile::TempDir,
        home: PathBuf,
        selected: PathBuf,
        folder: Folder,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let home = tmp.path().canonicalize().unwrap();
            let selected = home.join("selected");
            fs::create_dir(&selected).unwrap();
            let folder = Folder::open_in(&selected, &home, true).unwrap();
            Self {
                _tmp: tmp,
                home,
                selected,
                folder,
            }
        }
    }

    #[test]
    fn no_aliases_mounts_or_sensitive_unicode_names() {
        for name in [
            ".env",
            ".hidden.txt",
            "config.json",
            "TOKEN.txt",
            "API-KEY.md",
            "user.secret",
            "private_key.md",
            "claude.md",
            "AGENTS.md",
            "skill.md",
            "one.app",
            "Library",
            "приПароль.txt",
            "токен",
            "ＣＬＡＵＤＥ.md",
            "．dot",
            "ſecret",
            "ｘ／ｘ",
            "ｘ：ｘ",
            "a\u{202e}b",
            "a\u{e100}",
            "a\u{0001}",
            "a\u{200b}b",
            "a\u{00a0}",
            "a.key",
            "a.iCloud",
            "a.photOsLibrary",
        ] {
            assert!(check_name(name).is_err(), "unexpected name: {name}");
        }
        for path in [
            "../outside",
            ".",
            "",
            "dir//file",
            "/abs",
            "a\\b",
            "./name",
            "x/../y",
        ] {
            assert!(parts(path, false).is_err());
        }
        assert!(parts(&"q/".repeat(49), true).is_err());
        let t = Fixture::new();
        let alias = t.home.join("alias");
        symlink(&t.selected, &alias).unwrap();
        for bad in [
            &t.home,
            &alias,
            &t.home.join("Library"),
            &t.home.join(".ssh"),
            Path::new("/"),
        ] {
            assert!(Folder::open_in(bad, &t.home, true).is_err());
        }
        fs::create_dir(t.selected.join("mount")).unwrap();
        let excluded = HashSet::from([fold(t.selected.join("mount").to_str().unwrap())]);
        assert!(t.folder.walk(&["mount"], &excluded).is_err());
    }

    #[test]
    fn anchored_directory_and_atomic_publication() {
        let t = Fixture::new();
        let moved = t.home.join("moved");
        fs::rename(&t.selected, &moved).unwrap();
        fs::create_dir(&t.selected).unwrap();
        let file = moved.join("заметка.md");
        for text in ["тест", "тест номер два\n"] {
            let plan = t.folder.prepare("заметка.md", text).unwrap();
            let result = t.folder.commit(plan, || true).unwrap();
            assert_eq!(result["bytes"], text.len());
            assert_eq!(t.folder.read("заметка.md").unwrap()["text"], text);
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            assert!(!t.selected.join("заметка.md").exists());
        }
        let ro = Folder::open_in(&moved, &t.home, false).unwrap();
        assert!(ro.prepare("заметка.md", "deny").is_err());
        let listed = ro.list(".").unwrap();
        assert_eq!(listed["entries"].as_array().unwrap().len(), 1);
        assert_eq!(listed["writable"], false);
        assert_eq!(ro.list(".").unwrap(), listed);
    }

    #[test]
    fn changed_files_at_confirmation_are_never_overwritten() {
        let t = Fixture::new();
        let file = t.selected.join("memo.txt");
        let plan = t.folder.prepare("memo.txt", "replace").unwrap();
        fs::write(&file, "arrived").unwrap();
        assert!(t.folder.commit(plan, || true).is_err());
        let plan = t.folder.prepare("memo.txt", "replace").unwrap();
        fs::rename(&file, t.selected.join("previous")).unwrap();
        fs::write(&file, "new").unwrap();
        assert!(t.folder.commit(plan, || true).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "new");
        let plan = t.folder.prepare("memo.txt", "replace").unwrap();
        let calls = std::cell::Cell::new(0);
        assert!(
            t.folder
                .commit(plan, || {
                    calls.set(calls.get() + 1);
                    calls.get() == 1
                })
                .is_err()
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "new");
        assert_eq!(fs::read_dir(&t.selected).unwrap().count(), 2);
    }

    #[test]
    fn limited_listing_and_no_overwrite_of_scripts_or_readonly_files() {
        let t = Fixture::new();
        for i in 0..=ITEMS {
            fs::write(t.selected.join(format!("item-{i}")), b"x").unwrap();
        }
        let listing = t.folder.list(".").unwrap();
        assert_eq!(listing["entries"].as_array().unwrap().len(), ITEMS);
        assert_eq!(listing["truncated"], true);
        let file = t.selected.join("source.txt");
        fs::write(&file, b"#!/bin/sh").unwrap();
        assert!(t.folder.prepare("source.txt", "replacement").is_err());
        fs::write(&file, b"read only").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(t.folder.prepare("source.txt", "replacement").is_err());
    }

    #[test]
    fn no_links_special_files_binaries_scripts_or_executables() {
        let t = Fixture::new();
        let outside = t.home.join("outside.txt");
        fs::write(&outside, "private").unwrap();
        symlink(&outside, t.selected.join("alias.txt")).unwrap();
        symlink(&t.home, t.selected.join("parent")).unwrap();
        fs::hard_link(&outside, t.selected.join("linked.txt")).unwrap();
        let fifo = name_cstr(t.selected.join("pipe.txt").to_str().unwrap()).unwrap();
        // SAFETY: fifo is a temporary NUL-terminated fixture path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let file = t.selected.join("exec.txt");
        fs::write(&file, "executable").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        for name in [
            "alias.txt",
            "parent/outside.txt",
            "linked.txt",
            "pipe.txt",
            "exec.txt",
        ] {
            assert!(t.folder.read(name).is_err());
            assert!(t.folder.prepare(name, "x").is_err());
        }
        assert_eq!(t.folder.list(".").unwrap()["entries"], json!([]));
        assert_eq!(fs::read_to_string(&outside).unwrap(), "private");
        for text in ["a\0b", "#!/bin/sh", &"ж".repeat(LIMIT)] {
            assert!(t.folder.prepare("example.md", text).is_err());
        }
        for data in [vec![0xff], vec![0], vec![b'x'; LIMIT + 1]] {
            fs::write(t.selected.join("binary.txt"), data).unwrap();
            assert!(t.folder.read("binary.txt").is_err());
            assert!(t.folder.prepare("binary.txt", "x").is_err());
        }
        for name in ["file.sh", "script.py", "info.plist"] {
            assert!(t.folder.prepare(name, "test").is_err());
        }
    }
}
