//! Встроенный интерфейс не должен открывать внешние страницы.

pub fn local_navigation() -> impl Fn(String) -> bool {
    |url| {
        let allowed = url == "about:blank";
        if std::env::var_os("MINIBROWSER_DEBUG").is_some() {
            let kind = if url.starts_with("data:") {
                "data"
            } else if url.starts_with("about:") {
                "about"
            } else {
                "other"
            };
            eprintln!("LocalNavigation({kind}, {allowed})");
        }
        allowed
    }
}
