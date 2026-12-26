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
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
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

fn import_ssh_key_in(vault_dir: &Path, path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !text.contains("PRIVATE KEY-----") {
        return Err(format!("{} — не закрытый ключ SSH", path.display()));
    }
    let base: String = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("key")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' })
        .collect();
    update_in(vault_dir, |d| {
        if let Some((name, _)) = d.ssh_keys.iter().find(|(_, k)| k.private_key == text) {
            return Ok(name.clone());
        }
        let mut name = base.clone();
        let mut i = 2;
        while d.ssh_keys.contains_key(&name) {
            name = format!("{base}-{i}");
            i += 1;
        }
        let source = path.display().to_string();
        d.ssh_keys.insert(name.clone(), SshKey { private_key: text, source });
        Ok(name)
    })
}

/// Удаляет ключи, на которые не ссылается ни один профиль.
pub fn forget_unused_keys(used: &[String]) -> Result<(), String> {
    update(|d| {
        d.ssh_keys.retain(|name, _| used.contains(name));
        Ok(())
    })
}

/// Временные файлы ключей для одного запуска ssh: права 0600, удаляются при Drop
/// (ssh читает ключ только при входе, дальше файл не нужен).
pub struct KeyFiles(pub Vec<PathBuf>);

impl KeyFiles {
    pub fn write(names: &[String], dir: &Path, prefix: &str) -> Result<KeyFiles, String> {
        if names.is_empty() {
            return Ok(KeyFiles(Vec::new()));
        }
        Self::write_from(read()?, names, dir, prefix)
    }

    fn write_from(data: Data, names: &[String], dir: &Path, prefix: &str) -> Result<KeyFiles, String> {
        let mut files = KeyFiles(Vec::new());
        for (i, name) in names.iter().enumerate() {
            let key = data
                .ssh_keys
                .get(name)
                .ok_or_else(|| format!("ключа «{name}» нет в хранилище браузера"))?;
            let path = dir.join(format!("{prefix}.{i}.key"));
            let mut text = key.private_key.clone();
            if !text.ends_with('\n') {
                text.push('\n'); // ssh не принимает ключ без перевода строки в конце
            }
            write_private(&path, text.as_bytes())?;
            files.0.push(path);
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
