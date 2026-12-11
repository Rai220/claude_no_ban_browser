//! Хранилище паролей. Сами пароли лежат в системном хранилище секретов
//! (macOS Keychain / Windows Credential Manager / Secret Service), по одной
//! записи на origin. На диске хранится только индекс «origin → логины» без паролей.

use crate::profile::Profile;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Credential {
    pub username: String,
    pub password: String,
}

pub struct PasswordStore {
    service: String,
    index_path: PathBuf,
    index: BTreeMap<String, Vec<String>>,
}

impl PasswordStore {
    pub fn open(profile: &Profile) -> Self {
        let index_path = profile.dir().join("passwords-index.json");
        let index = fs::read_to_string(&index_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self {
            service: format!("minibrowser.{}", profile.name),
            index_path,
            index,
        }
    }

    fn entry(&self, origin: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(&self.service, origin).map_err(|e| e.to_string())
    }

    pub fn get(&self, origin: &str) -> Vec<Credential> {
        if !self.index.contains_key(origin) {
            return Vec::new(); // не дёргаем Keychain без нужды
        }
        self.entry(origin)
            .and_then(|e| e.get_password().map_err(|e| e.to_string()))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// true, если такая пара логин/пароль уже сохранена.
    pub fn is_known(&self, origin: &str, cred: &Credential) -> bool {
        self.get(origin).iter().any(|c| c == cred)
    }

    pub fn save(&mut self, origin: &str, cred: Credential) -> Result<(), String> {
        let mut creds = self.get(origin);
        creds.retain(|c| c.username != cred.username);
        creds.insert(0, cred); // последний использованный — первым
        self.write(origin, creds)
    }

    pub fn delete(&mut self, origin: &str, username: &str) -> Result<(), String> {
        let mut creds = self.get(origin);
        creds.retain(|c| c.username != username);
        self.write(origin, creds)
    }

    fn write(&mut self, origin: &str, creds: Vec<Credential>) -> Result<(), String> {
        let entry = self.entry(origin)?;
        if creds.is_empty() {
            let _ = entry.delete_credential();
            self.index.remove(origin);
        } else {
            let json = serde_json::to_string(&creds).map_err(|e| e.to_string())?;
            entry.set_password(&json).map_err(|e| e.to_string())?;
            self.index.insert(
                origin.to_string(),
                creds.iter().map(|c| c.username.clone()).collect(),
            );
        }
        self.save_index()
    }

    fn save_index(&self) -> Result<(), String> {
        if let Some(dir) = self.index_path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let text = serde_json::to_string_pretty(&self.index).map_err(|e| e.to_string())?;
        fs::write(&self.index_path, text).map_err(|e| e.to_string())
    }

    /// Удаляет все пароли профиля из связки ключей (при удалении профиля).
    pub fn delete_all(&mut self) -> Result<(), String> {
        let origins: Vec<String> = self.index.keys().cloned().collect();
        for origin in origins {
            if let Ok(e) = self.entry(&origin) {
                let _ = e.delete_credential();
            }
            self.index.remove(&origin);
        }
        Ok(())
    }

    /// Индекс для окна управления паролями (без самих паролей).
    pub fn index(&self) -> &BTreeMap<String, Vec<String>> {
        &self.index
    }
}
