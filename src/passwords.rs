//! Пароли сайтов профиля. Лежат в собственном зашифрованном хранилище браузера
//! ([`crate::vault`]), а не в системном — по списку учётных записей на origin.

use crate::profile::Profile;
use crate::vault;
use std::collections::BTreeMap;

pub use crate::vault::Credential;

pub struct PasswordStore {
    profile: String,
    /// origin → учётные записи; копия раздела профиля из хранилища.
    creds: BTreeMap<String, Vec<Credential>>,
}

impl PasswordStore {
    pub fn open(profile: &Profile) -> Self {
        Self::open_named(&profile.name)
    }

    fn open_named(profile: &str) -> Self {
        let creds = match vault::read() {
            Ok(mut d) => d.passwords.remove(profile).unwrap_or_default(),
            Err(e) => {
                eprintln!("хранилище паролей: {e}");
                BTreeMap::new()
            }
        };
        Self { profile: profile.to_string(), creds }
    }

    pub fn get(&self, origin: &str) -> Vec<Credential> {
        self.creds.get(origin).cloned().unwrap_or_default()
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
        let profile = self.profile.clone();
        let fresh = vault::update(|d| {
            let section = d.passwords.entry(profile.clone()).or_default();
            if creds.is_empty() {
                section.remove(origin);
            } else {
                section.insert(origin.to_string(), creds);
            }
            if section.is_empty() {
                d.passwords.remove(&profile);
            }
            Ok(d.passwords.get(&profile).cloned().unwrap_or_default())
        })?;
        self.creds = fresh;
        Ok(())
    }

    /// Удаляет все пароли профиля (при удалении профиля).
    pub fn delete_all(&mut self) -> Result<(), String> {
        let profile = self.profile.clone();
        vault::update(|d| {
            d.passwords.remove(&profile);
            Ok(())
        })?;
        self.creds.clear();
        Ok(())
    }

    /// Индекс для окна управления паролями: origin → логины (без паролей).
    pub fn index(&self) -> BTreeMap<String, Vec<String>> {
        self.creds
            .iter()
            .map(|(o, c)| (o.clone(), c.iter().map(|c| c.username.clone()).collect()))
            .collect()
    }
}
