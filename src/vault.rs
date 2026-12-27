//! Собственное зашифрованное хранилище секретов: пароли сайтов всех профилей и
//! SSH-ключи. Не зависит от ОС (никаких Keychain / Credential Manager / Secret Service):
//! папку minibrowser можно целиком перенести на другой компьютер.
//!
//! `vault.bin`  — XChaCha20-Poly1305: "MBV1" | nonce (24 байта) | шифротекст JSON.
//! `vault.key`  — 32 случайных байта, права 0600. Лежит рядом: кто скопирует папку
//!                целиком, прочитает и секреты (как с файлами в ~/.ssh).
//! `vault.lock` — межпроцессная блокировка: окна профилей и список профилей
//!                работают с хранилищем одновременно.

use crate::profile::base_dir;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAGIC: &[u8; 4] = b"MBV1";
const NONCE_LEN: usize = 24;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Credential {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshKey {
    /// Содержимое файла закрытого ключа (OpenSSH/PEM).
    pub private_key: String,
    /// Откуда импортирован — только для показа.
    #[serde(default)]
    pub source: String,
}

#[derive(Default, Debug, Serialize, Deserialize)]
pub struct Data {
    /// профиль → origin → учётные записи (последняя использованная первой).
    #[serde(default)]
    pub passwords: BTreeMap<String, BTreeMap<String, Vec<Credential>>>,
    /// имя → ключ. Профили ссылаются на ключи по имени (ProxySettings::vault_keys).
    #[serde(default)]
    pub ssh_keys: BTreeMap<String, SshKey>,
    /// Для одного ключа, импортированного из разных мест, у профилей разные пути.
    /// None отмечает вставку текста без файла.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ssh_paths: BTreeMap<String, (String, Option<String>)>,
}

fn dir() -> PathBuf {
    base_dir()
}

fn key_path(dir: &Path) -> PathBuf {
    dir.join("vault.key")
}

fn data_path(dir: &Path) -> PathBuf {
    dir.join("vault.bin")
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| format!("нет источника случайных чисел: {e}"))?;
    Ok(b)
}

/// Создаёт файл с правами 0600 (на Unix) и записывает в него данные атомарно.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp{}", uuid::Uuid::new_v4().simple()));
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{Foundation::GENERIC_WRITE, Storage::FileSystem::{READ_CONTROL, WRITE_DAC}};
        o.access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC).share_mode(0);
    }
    let mut f = o.open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let result = (|| {
        #[cfg(windows)]
        crate::win::restrict_to_owner(&f)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("{}: {e}", path.display()))
}

fn cipher(dir: &Path) -> Result<XChaCha20Poly1305, String> {
    let kp = key_path(dir);
    let key = match fs::read(&kp) {
        Ok(k) if k.len() == 32 => k,
        Ok(_) => return Err(format!("{} повреждён", kp.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if data_path(dir).exists() {
                // Новый ключ сделал бы старые секреты нечитаемыми навсегда.
                return Err(format!(
                    "нет ключа хранилища {} — без него сохранённые пароли и ключи не прочитать",
                    kp.display()
                ));
            }
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            let k = random::<32>()?;
            write_private(&kp, &k)?;
            k.to_vec()
        }
        Err(e) => return Err(format!("{}: {e}", kp.display())),
    };
    XChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())
}

fn load(dir: &Path) -> Result<Data, String> {
    let path = data_path(dir);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Data::default()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if bytes.len() < MAGIC.len() + NONCE_LEN || &bytes[..4] != MAGIC {
        return Err(format!("{}: неизвестный формат", path.display()));
    }
    let nonce = XNonce::from_slice(&bytes[4..4 + NONCE_LEN]);
    let plain = cipher(dir)?
        .decrypt(nonce, Payload { msg: &bytes[4 + NONCE_LEN..], aad: MAGIC })
        .map_err(|_| format!("{}: не расшифровывается (чужой vault.key?)", path.display()))?;
    serde_json::from_slice(&plain).map_err(|e| format!("{}: {e}", path.display()))
}

fn store(dir: &Path, data: &Data) -> Result<(), String> {
    let plain = serde_json::to_vec(data).map_err(|e| e.to_string())?;
    let nonce = random::<NONCE_LEN>()?;
    let ct = cipher(dir)?
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: MAGIC })
        .map_err(|_| "ошибка шифрования".to_string())?;
    let mut out = Vec::with_capacity(4 + NONCE_LEN + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    write_private(&data_path(dir), &out)
}

fn lock(dir: &Path, exclusive: bool) -> Result<File, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("vault.lock"))
        .map_err(|e| e.to_string())?;
    if exclusive { crate::flock::exclusive(&f) } else { crate::flock::shared(&f) }
        .map_err(|e| e.to_string())?;
    Ok(f)
}

fn read_in(dir: &Path) -> Result<Data, String> {
    let _l = lock(dir, false)?;
    load(dir)
}

fn update_in<T>(dir: &Path, f: impl FnOnce(&mut Data) -> Result<T, String>) -> Result<T, String> {
    let _l = lock(dir, true)?;
    let mut data = load(dir)?;
    let r = f(&mut data)?;
    store(dir, &data)?;
    Ok(r)
}

/// Снимок хранилища.
pub fn read() -> Result<Data, String> {
    read_in(&dir())
}

/// Чтение-изменение-запись под межпроцессной блокировкой.
pub fn update<T>(f: impl FnOnce(&mut Data) -> Result<T, String>) -> Result<T, String> {
    update_in(&dir(), f)
}

// ---------------------------------------------------------------- SSH-ключи

/// Кладёт ключ в хранилище; одинаковое содержимое не дублируется. Возвращает имя.
pub fn import_ssh_key(path: &Path) -> Result<String, String> {
    import_ssh_key_in(&dir(), path)
}

fn read_key_file(path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !text.contains("PRIVATE KEY-----") {
        return Err(format!("{} — не закрытый ключ SSH", path.display()));
    }
    Ok(text.trim_start_matches('\u{feff}').replace("\r\n", "\n"))
}

fn import_ssh_key_in(vault_dir: &Path, path: &Path) -> Result<String, String> {
    let text = read_key_file(path)?;
    let base: String = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("key")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' })
        .collect();
    store_ssh_key(vault_dir, &text, &base, path.display().to_string())
}

fn store_ssh_key(vault_dir: &Path, text: &str, base: &str, source: String) -> Result<String, String> {
    update_in(vault_dir, |d| {
        // Один и тот же ключ может поступить из файла с CRLF и из формы с LF.
        if let Some((name, _)) = d.ssh_keys.iter().find(|(_, k)| k.private_key.lines().eq(text.lines())) {
            return Ok(name.clone());
        }
        let mut name = base.to_owned();
        let mut i = 2;
        while d.ssh_keys.contains_key(&name) {
            name = format!("{base}-{i}");
            i += 1;
        }
        d.ssh_keys.insert(name.clone(), SshKey { private_key: text.to_owned(), source });
        Ok(name)
    })
}

/// Текст из формы, не часть ProxySettings. В профиль передаётся только имя из import().
pub struct PastedKey(String);

impl PastedKey {
    pub fn parse(text: &str) -> Result<Self, String> {
        Self::parse_in(text, &dir())
    }

    fn parse_in(text: &str, root: &Path) -> Result<Self, String> {
        if text.len() > 64 * 1024 {
            return Err("Закрытый ключ SSH должен быть не больше 64 КиБ.".into());
        }
        let text = text.trim().trim_start_matches('\u{feff}').trim().replace("\r\n", "\n");
        let invalid = "Вставьте один закрытый ключ OpenSSH или PEM целиком, включая строки BEGIN и END.";
        let (first, rest) = text.split_once('\n').ok_or(invalid)?;
        let (body, last) = rest.rsplit_once('\n').ok_or(invalid)?;
        let kind = first.strip_prefix("-----BEGIN ").and_then(|s| s.strip_suffix("-----")).ok_or(invalid)?;
        if !matches!(
            kind,
            "OPENSSH PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY"
                | "PRIVATE KEY" | "ENCRYPTED PRIVATE KEY"
        ) || last != format!("-----END {kind}-----")
            || body.is_empty()
            || body.lines().any(|s| {
                !(s.starts_with("Proc-Type: ") || s.starts_with("DEK-Info: ")
                    || s.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)))
            })
        {
            return Err(invalid.into());
        }

        // ssh-keygen принимает закрытый ключ из файла. Блокировка префикса
        // защищает его от cleanup_orphans, пока проверка не завершена.
        let key = Self(text + "\n");
        let folder = root.join("tunnels");
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(folder.join("verify.lock")).map_err(|e| e.to_string())?;
        crate::flock::shared(&lock).map_err(|e| e.to_string())?;
        let tmp = key.temporary(&folder, "verify")?;
        let status = keygen()
            .arg("-lf")
            .arg(&tmp.0[0])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| "Не удалось запустить ssh-keygen. Проверьте установку OpenSSH Client.")?;
        if !status.success() {
            return Err("OpenSSH не распознал закрытый ключ. Проверьте формат и полноту текста.".into());
        }
        Ok(key)
    }

    pub fn import(&self) -> Result<String, String> {
        self.import_in(&dir())
    }

    fn import_in(&self, root: &Path) -> Result<String, String> {
        // Имя ключа входит в tunnel_id. Старый туннель может пережить
        // удаление ключа из vault при редактировании профиля.
        let name = format!("pasted-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        store_ssh_key(root, &self.0, &name, "Вставлен вручную".into())
    }

    /// Вызывается под блокировкой префикса. Файл удаляется при Drop KeyFiles.
    pub fn temporary(&self, dir: &Path, prefix: &str) -> Result<KeyFiles, String> {
        let path = dir.join(format!("{prefix}.{}.key", uuid::Uuid::new_v4().simple()));
        write_private(&path, self.0.as_bytes())?;
        Ok(KeyFiles(vec![path]))
    }
}

#[cfg(not(windows))]
pub(crate) fn keygen() -> Command {
    Command::new("/usr/bin/ssh-keygen")
}

#[cfg(windows)]
pub(crate) fn keygen() -> Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(crate::win::ssh_path().with_file_name("ssh-keygen.exe"));
    cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    cmd
}

/// Возвращается только путь для формы. Для старых профилей он есть в source.
pub fn display_path(profile: &crate::profile::Profile) -> Option<String> {
    let [name] = profile.proxy.vault_keys.as_slice() else { return None };
    let data = read().ok()?;
    let key = data.ssh_keys.get(name)?;
    if let Some((id, path)) = data.ssh_paths.get(&profile.store_id) && id == name {
        return path.clone();
    }
    (!key.source.is_empty() && key.source != "Вставлен вручную").then(|| key.source.clone())
}

/// Удаляем ненужные ключи и пути. При замене ключа меняем путь только его профиля.
pub fn sync_key_paths(
    used: &BTreeMap<String, Vec<String>>, change: Option<(&str, Option<String>)>,
) -> Result<(), String> {
    update(|d| {
        d.ssh_keys.retain(|name, _| used.values().any(|keys| keys.contains(name)));
        d.ssh_paths.retain(|id, (key, _)| used.get(id).is_some_and(|keys| keys.contains(key)));
        if let Some((store, path)) = change
            && let Some([key]) = used.get(store).map(Vec::as_slice)
        {
            d.ssh_paths.insert(store.to_owned(), (key.clone(), path));
        }
        Ok(())
    })
}

/// Временные файлы ключей для одного запуска ssh: права 0600, удаляются при Drop
/// (ssh читает ключ только при входе, дальше файл не нужен).
pub struct KeyFiles(pub Vec<PathBuf>);

impl KeyFiles {
    pub fn for_ssh(proxy: &crate::proxy::ProxySettings, dir: &Path, prefix: &str) -> Result<Self, String> {
        if !proxy.vault_keys.is_empty() {
            return Self::write_from(read()?, &proxy.vault_keys, dir, prefix);
        }
        // У исходного файла Windows может быть любой ACL. OpenSSH получает
        // приватную копию, даже при проверке до импорта или с --ssh-key.
        let mut files = KeyFiles(Vec::new());
        if cfg!(windows) && let Some(path) = &proxy.key {
            files.stage(dir, prefix, &read_key_file(Path::new(path))?)?;
        }
        Ok(files)
    }

    fn stage(&mut self, dir: &Path, prefix: &str, key: &str) -> Result<(), String> {
        let path = dir.join(format!("{prefix}.{}.key", self.0.len()));
        let mut text = key.replace("\r\n", "\n");
        if !text.ends_with('\n') {
            text.push('\n');
        }
        write_private(&path, text.as_bytes())?;
        self.0.push(path);
        Ok(())
    }

    fn write_from(data: Data, names: &[String], dir: &Path, prefix: &str) -> Result<KeyFiles, String> {
        let mut files = KeyFiles(Vec::new());
        for name in names {
            let key = data
                .ssh_keys
                .get(name)
                .ok_or_else(|| format!("ключа «{name}» нет в хранилище браузера"))?;
            files.stage(dir, prefix, &key.private_key)?;
        }
        Ok(files)
    }
}

impl Drop for KeyFiles {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mb-vault-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn roundtrip_and_encrypted_at_rest() {
        let d = tmp("rt");
        update_in(&d, |data| {
            data.passwords.entry("usa".into()).or_default().insert(
                "https://example.com".into(),
                vec![Credential { username: "bob".into(), password: "s3cr3t-pass".into() }],
            );
            Ok(())
        })
        .unwrap();
        let raw = fs::read(data_path(&d)).unwrap();
        assert_eq!(&raw[..4], MAGIC);
        assert!(!String::from_utf8_lossy(&raw).contains("s3cr3t"), "пароль не должен лежать открыто");
        let back = read_in(&d).unwrap();
        assert_eq!(back.passwords["usa"]["https://example.com"][0].password, "s3cr3t-pass");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(key_path(&d)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn refuses_to_replace_lost_key_and_detects_tampering() {
        let d = tmp("lost");
        update_in(&d, |_| Ok(())).unwrap();
        let mut raw = fs::read(data_path(&d)).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        fs::write(data_path(&d), &raw).unwrap();
        assert!(read_in(&d).is_err(), "изменённый файл не должен читаться");
        fs::remove_file(key_path(&d)).unwrap();
        assert!(read_in(&d).is_err());
        assert!(!key_path(&d).exists(), "новый ключ поверх старых данных не создаётся");
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn pasted_key_rejects_non_private_and_damaged_text_without_echo_or_storage() {
        let d = tmp("reject");
        let body = "REDACTED";
        let block = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----");
        for input in [
            String::new(), "  \r\n ".into(), format!("ssh-ed25519 {body} test"), block.clone(),
            format!("{block}\n{block}"), block.replace("END OPENSSH", "END EC"),
            format!("{block}\ntrailing"), format!("{block}{}", " ".repeat(64 * 1024)),
        ] {
            let error = PastedKey::parse_in(&input, &d).err().expect("invalid input");
            assert!(!error.contains(body));
        }
        assert!(!key_path(&d).exists() && !data_path(&d).exists());
        assert!(fs::read_dir(d.join("tunnels")).unwrap().all(|e| e.unwrap().file_name() == "verify.lock"));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn pasted_key_checks_privately_and_imports_only_on_save() {
        let d = tmp("paste");
        fs::create_dir_all(&d).unwrap();
        let key = d.join("id_test");
        let created = keygen().args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"])
            .arg(&key).status();
        if matches!(&created, Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            fs::remove_dir_all(d).unwrap();
            return;
        }
        assert!(created.unwrap().success());
        let original = fs::read_to_string(&key).unwrap();
        let win = format!(" \r\n{}\t ", original.trim_end().replace('\n', "\r\n"));
        let vault = d.join("vault");
        let pasted = PastedKey::parse_in(&win, &vault).unwrap();
        assert!(PastedKey::parse_in(&format!("{original}{original}"), &vault).is_err());
        assert!(PastedKey::parse_in(&fs::read_to_string(key.with_extension("pub")).unwrap(), &vault).is_err());

        let a = pasted.temporary(&d, "tun").unwrap();
        let b = pasted.temporary(&d, "tun").unwrap();
        let path = a.0[0].clone();
        assert_ne!(path, b.0[0]);
        assert!(fs::read_to_string(&path).unwrap() == original);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        drop(a);
        assert!(!path.exists() && b.0[0].exists());
        drop(b);
        assert!(!key_path(&vault).exists() && !data_path(&vault).exists());

        let name = pasted.import_in(&vault).unwrap();
        assert!(name.starts_with("pasted-"));
        assert_eq!(pasted.import_in(&vault).unwrap(), name);
        fs::write(&key, original.trim_end().replace('\n', "\r\n")).unwrap();
        assert_eq!(import_ssh_key_in(&vault, &key).unwrap(), name);
        let stored = read_in(&vault).unwrap();
        assert_eq!(stored.ssh_keys.len(), 1);
        assert!(stored.ssh_keys[&name].private_key == original);
        assert_eq!(stored.ssh_keys[&name].source, "Вставлен вручную");

        let from_file = d.join("from-file");
        let file_name = import_ssh_key_in(&from_file, &key).unwrap();
        assert_eq!(pasted.import_in(&from_file).unwrap(), file_name);
        let files = KeyFiles::write_from(read_in(&from_file).unwrap(), &[file_name], &d, "file").unwrap();
        assert!(fs::read_to_string(&files.0[0]).unwrap() == original);
        drop(files);
        assert!(!String::from_utf8_lossy(&fs::read(data_path(&vault)).unwrap()).contains("BEGIN OPENSSH"));
        fs::remove_dir_all(d).unwrap();
    }

    /// Ключ из хранилища доходит до ssh в рабочем виде: импорт → временный файл 0600,
    /// который понимает ssh-keygen; файл исчезает после использования.
    #[test]
    fn ssh_key_roundtrip() {
        let d = tmp("ssh");
        fs::create_dir_all(&d).unwrap();
        let key = d.join("id_test");
        let ok = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "t", "-f"])
            .arg(&key)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            eprintln!("ssh-keygen недоступен — пропуск");
            return;
        }
        let vd = d.join("vault");
        let name = import_ssh_key_in(&vd, &key).unwrap();
        assert_eq!(name, "id_test");
        assert_eq!(import_ssh_key_in(&vd, &key).unwrap(), name, "повторный импорт не дублирует");
        assert!(import_ssh_key_in(&vd, &key.with_extension("pub")).is_err(), "открытый ключ не принимается");
        fs::remove_file(&key).unwrap(); // дальше ключ есть только в хранилище

        let files = KeyFiles::write_from(read_in(&vd).unwrap(), &[name], &d, "tun").unwrap();
        let tmp_key = files.0[0].clone();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&tmp_key).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let out = std::process::Command::new("ssh-keygen").arg("-y").arg("-f").arg(&tmp_key).output().unwrap();
        let pubkey = fs::read_to_string(key.with_extension("pub")).unwrap();
        let derived = String::from_utf8_lossy(&out.stdout);
        assert_eq!(derived.split_whitespace().nth(1), pubkey.split_whitespace().nth(1));
        drop(files);
        assert!(!tmp_key.exists(), "временный ключ удаляется");
        assert!(
            KeyFiles::write_from(read_in(&vd).unwrap(), &["nope".into()], &d, "x").is_err(),
            "неизвестный ключ — понятная ошибка"
        );
        let _ = fs::remove_dir_all(d);
    }
}

#[cfg(all(test, windows))]
#[test]
fn windows_ssh_accepts_private_copy_of_readable_key_without_changing_source_acl() {
    use crate::profile::{base_dir, tests::Home};
    let _home = Home::new();
    let dir = base_dir();
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("sample key");
    assert!(keygen().args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
            .arg(&src).status().unwrap().success());
    // Grant read access only to a disposable, unregistered fixture.
    assert!(Command::new("icacls").arg(&src).args(["/grant", "*S-1-1-0:R"])
            .output().unwrap().status.success());
    let acl = || Command::new("icacls").arg(&src).output().unwrap().stdout;
    let before = acl();
    let mut proxy = crate::proxy::ProxySettings::parse("ssh://user@example.test").unwrap();
    proxy.key = Some(src.to_str().unwrap().to_string());
    proxy.require().unwrap();
    let staged = KeyFiles::for_ssh(&proxy, &dir, "probe").unwrap();
    let key = staged.0[0].clone();
    assert_ne!(src, key);
    assert!(fs::read(&key).unwrap() == fs::read(&src).unwrap());
    assert!(keygen().args(["-y", "-f"]).arg(&key).stdin(Stdio::null())
            .output().unwrap().status.success());
    drop(staged);
    assert!(!key.exists() && acl() == before);
}
