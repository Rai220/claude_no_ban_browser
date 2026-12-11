//! Маскировка под Google Chrome для macOS: User-Agent (в HTTP-заголовке и в JS),
//! navigator.vendor, navigator.userAgentData (Client Hints API) и window.chrome.

/// Мажорная версия Chrome, которой представляется браузер. Обновляйте вместе
/// с выходом стабильного Chrome (раз в ~4 недели); для отдельного профиля
/// можно задать свой "user_agent" в profile.json.
pub const CHROME_MAJOR: u32 = 156;

/// Строка User-Agent в формате Chrome (с 2022 года Chrome «замораживает»
/// версию macOS на 10_15_7 и минорные части версии на 0.0.0).
pub fn user_agent() -> String {
    format!(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
         (KHTML, like Gecko) Chrome/{CHROME_MAJOR}.0.0.0 Safari/537.36"
    )
}

/// Версия macOS для navigator.userAgentData.getHighEntropyValues (Chrome отдаёт настоящую).
fn platform_version() -> String {
    std::process::Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|v| !v.is_empty())
        .map(|v| if v.matches('.').count() < 2 { format!("{v}.0") } else { v })
        .unwrap_or_else(|| "15.0.0".into())
}

/// Скрипт для всех фреймов, выполняется до скриптов страницы.
/// `block_rtc` — отключить WebRTC (через STUN он раскрывает реальный IP в обход прокси).
pub fn script(user_agent: &str, block_rtc: bool) -> String {
    let major = user_agent
        .split("Chrome/")
        .nth(1)
        .and_then(|s| s.split('.').next())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(CHROME_MAJOR);
    let cfg = serde_json::json!({
        "major": major.to_string(),
        "full": format!("{major}.0.0.0"),
        "arch": if cfg!(target_arch = "aarch64") { "arm" } else { "x86" },
        "platformVersion": platform_version(),
        "blockRtc": block_rtc,
    });
    format!("(function(){{ const __MB_CH = {cfg};\n{}\n}})();", include_str!("chrome.js"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn ua_looks_like_chrome() {
        let ua = super::user_agent();
        assert!(ua.contains("Chrome/") && ua.ends_with("Safari/537.36"));
        assert!(!ua.contains("Version/"), "токен Version/ выдаёт Safari");
        assert!(super::script(&ua, true).contains(&format!("\"major\":\"{}\"", super::CHROME_MAJOR)));
    }
}
