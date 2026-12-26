//! «Личность» профиля: страна, геопозиция, часовой пояс, языки и локаль,
//! которые браузер сообщает сайтам.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Geo {
    pub latitude: f64,
    pub longitude: f64,
    #[serde(default = "default_accuracy")]
    pub accuracy: f64,
}

fn default_accuracy() -> f64 {
    50.0
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    /// Код страны ISO 3166-1 (US, AE, …) — для отображения и пресетов.
    pub country: String,
    /// Языки ОС в порядке предпочтения: navigator.languages и Accept-Language.
    pub languages: Vec<String>,
    /// Системная локаль (форматы дат/чисел, Intl по умолчанию), например en-US.
    pub locale: String,
    /// Часовой пояс IANA, например America/New_York.
    #[serde(default = "utc")]
    pub timezone: String,
    /// Геопозиция для navigator.geolocation; None — сайтам отказывается в доступе.
    #[serde(default)]
    pub geo: Option<Geo>,
}

fn utc() -> String {
    "UTC".into()
}

/// Имя из профиля может стать TZ и частью пути в дереве zoneinfo.
fn timezone_name(value: &str) -> bool {
    value.len() <= 128 && value.split('/').all(|part| {
        !part.is_empty()
            && !part.starts_with('-')
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-+".contains(&b))
    })
}

impl Identity {
    pub fn validate(&self) -> Result<(), String> {
        let tag_ok = |t: &str| {
            !t.is_empty()
                && t.len() <= 35
                && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        };
        if self.languages.is_empty() || !self.languages.iter().all(|l| tag_ok(l)) {
            return Err("языки: список тегов вида en-US, en".into());
        }
        if !tag_ok(&self.locale) {
            return Err("локаль: тег вида en-US".into());
        }
        if !timezone_name(&self.timezone) {
            return Err("часовой пояс: имя IANA вида Asia/Dubai".into());
        }
        if let Some(g) = &self.geo
            && (!(-90.0..=90.0).contains(&g.latitude) || !(-180.0..=180.0).contains(&g.longitude))
        {
            return Err("геопозиция вне допустимого диапазона".into());
        }
        Ok(())
    }

    pub fn summary(&self) -> String {
        format!("{} · {} · {}", self.country, self.timezone, self.languages.join(","))
    }

    /// Аргументы NSUserDefaults для процесса: WebKit берёт из них
    /// navigator.language и заголовок Accept-Language.
    #[cfg(any(test, target_os = "macos"))]
    pub fn apple_args(&self) -> Vec<String> {
        let langs = self
            .languages
            .iter()
            .map(|l| format!("\"{l}\""))
            .collect::<Vec<_>>()
            .join(", ");
        vec![
            "-AppleLanguages".into(),
            format!("({langs})"),
            "-AppleLocale".into(),
            self.locale.replace('-', "_"),
        ]
    }
}

fn preset(country: &str, langs: &[&str], locale: &str, tz: &str, lat: f64, lon: f64) -> Identity {
    Identity {
        country: country.into(),
        languages: langs.iter().map(|s| s.to_string()).collect(),
        locale: locale.into(),
        timezone: tz.into(),
        geo: Some(Geo { latitude: lat, longitude: lon, accuracy: 50.0 }),
    }
}

/// Эмодзи флага по коду страны ISO 3166-1 (US → 🇺🇸). Пустая строка для неверного кода.
pub fn flag(country: &str) -> String {
    let cc = country.trim().to_ascii_uppercase();
    if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
        return String::new();
    }
    cc.chars()
        .filter_map(|c| char::from_u32(0x1F1E6 + (c as u32 - 'A' as u32)))
        .collect()
}

/// Готовые пресеты — лишь отправная точка, всё редактируется в профиле.
/// Названия начинаются с флага страны.
pub fn presets() -> Vec<(String, Identity)> {
    let list: Vec<(&str, Identity)> = vec![
        ("США (Нью-Йорк)", preset("US", &["en-US", "en"], "en-US", "America/New_York", 40.7128, -74.0060)),
        ("США (Лос-Анджелес)", preset("US", &["en-US", "en"], "en-US", "America/Los_Angeles", 34.0522, -118.2437)),
        ("ОАЭ (Дубай)", preset("AE", &["en-AE", "en", "ar"], "en-AE", "Asia/Dubai", 25.2048, 55.2708)),
        ("ОАЭ (Абу-Даби), арабский", preset("AE", &["ar-AE", "ar", "en"], "ar-AE", "Asia/Dubai", 24.4539, 54.3773)),
        ("Великобритания (Лондон)", preset("GB", &["en-GB", "en"], "en-GB", "Europe/London", 51.5072, -0.1276)),
        ("Германия (Берлин)", preset("DE", &["de-DE", "de", "en"], "de-DE", "Europe/Berlin", 52.5200, 13.4050)),
        ("Нидерланды (Амстердам)", preset("NL", &["nl-NL", "nl", "en"], "nl-NL", "Europe/Amsterdam", 52.3676, 4.9041)),
        ("Франция (Париж)", preset("FR", &["fr-FR", "fr", "en"], "fr-FR", "Europe/Paris", 48.8566, 2.3522)),
        ("Турция (Стамбул)", preset("TR", &["tr-TR", "tr", "en"], "tr-TR", "Europe/Istanbul", 41.0082, 28.9784)),
        ("Россия (Москва)", preset("RU", &["ru-RU", "ru", "en"], "ru-RU", "Europe/Moscow", 55.7558, 37.6173)),
        ("Казахстан (Алматы)", preset("KZ", &["ru-KZ", "ru", "kk", "en"], "ru-KZ", "Asia/Almaty", 43.2389, 76.8897)),
        ("Сингапур", preset("SG", &["en-SG", "en"], "en-SG", "Asia/Singapore", 1.3521, 103.8198)),
        ("Япония (Токио)", preset("JP", &["ja-JP", "ja", "en"], "ja-JP", "Asia/Tokyo", 35.6762, 139.6503)),
    ];
    list.into_iter()
        .map(|(name, id)| (format!("{} {name}", flag(&id.country)), id))
        .collect()
}

/// Политика геолокации нужна и профилям без пресета. Применяем её
/// до настройки Intl, чтобы ошибка браузера в Intl не снимала запрет.
pub fn page_script(id: Option<&Identity>, desktop: bool) -> String {
    let cfg = id.map(|i| serde_json::json!({
        "languages": i.languages,
        "locale": i.locale,
        "timezone": i.timezone,
        "geo": if desktop { None } else { i.geo.as_ref() },
    }));
    let identity = if let Some(cfg) = cfg {
        format!("const __MB_ID = {cfg};\n{}", include_str!("spoof.js"))
    } else {
        String::new()
    };
    format!(
        "(function(){{ const desktopProfile = {desktop};\n{}\n{identity}\n}})();",
        include_str!("deny_location.js")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_valid() {
        for (name, p) in presets() {
            p.validate().unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    #[test]
    fn timezone_has_no_path_or_option_components() {
        for tz in ["Etc/GMT+3", "UTC", "America/Argentina/Buenos_Aires", "America/New_York"] {
            assert!(timezone_name(tz));
        }
        for tz in ["", "/UTC", "UTC/", "Asia//Dubai", "America/../UTC", ".hidden", "Asia/-local", ":UTC", "AA BB"] {
            assert!(!timezone_name(tz));
        }
        assert!(!timezone_name(&"a".repeat(129)));
        let mut raw = serde_json::to_value(&presets()[0].1).unwrap();
        raw.as_object_mut().unwrap().remove("timezone");
        assert_eq!(serde_json::from_value::<Identity>(raw).unwrap().timezone, "UTC");
    }

    #[test]
    fn desktop_page_does_not_receive_preset_coordinates() {
        let (_, us) = &presets()[0];
        let script = page_script(Some(us), true);
        assert!(script.contains("America/New_York"));
        assert!(script.contains(r#""geo":null"#));
        assert!(!script.contains("40.7128"));
        assert!(page_script(Some(us), false).contains("40.7128"));
        assert!(page_script(None, true).contains("PERMISSION_DENIED"));
        assert!(!page_script(None, false).contains("Intl.DateTimeFormat"));
    }

    #[test]
    fn flags() {
        assert_eq!(flag("US"), "🇺🇸");
        assert_eq!(flag("ae"), "🇦🇪");
        assert_eq!(flag("USA"), "");
        assert!(presets()[0].0.starts_with("🇺🇸 "));
    }

    #[test]
    fn apple_args_format() {
        let (_, us) = &presets()[0];
        assert_eq!(us.apple_args(), ["-AppleLanguages", "(\"en-US\", \"en\")", "-AppleLocale", "en_US"]);
    }
}
