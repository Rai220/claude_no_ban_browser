//! Встроенный интерфейс в отдельном WebView. В Linux используем GTK-контейнеры,
//! чтобы окна работали и в Wayland, и в X11, включая изменение размера.
use tao::window::Window;
use wry::{WebView, WebViewBuilder};

pub fn set_icon(window: &Window) {
    #[cfg(target_os = "macos")]
    {
        let _ = window;
        crate::macos::set_app_icon();
    }
    #[cfg(windows)]
    {
        use tao::{platform::windows::IconExtWindows, window::Icon};
        if let Ok(icon) = Icon::from_resource(1, None) {
            window.set_window_icon(Some(icon));
        }
    }
    #[cfg(target_os = "linux")]
    {
        let image = std::io::Cursor::new(include_bytes!("../assets/icon.png"));
        if let Ok(pixbuf) = gtk::gdk_pixbuf::Pixbuf::from_read(image) {
            window.gtk_window().set_icon(Some(&pixbuf));
        }
    }
}

#[cfg(target_os = "linux")]
use {
    gtk::prelude::*,
    tao::platform::unix::WindowExtUnix,
    wry::{WebViewBuilderExtUnix, WebViewExtUnix},
};

pub fn local_html(source: &'static str) -> std::borrow::Cow<'static, str> {
    #[cfg(target_os = "macos")]
    return source.into();
    #[cfg(not(target_os = "macos"))]
    source
        .replace("Cmd", "Ctrl")
        .replace("window.isMac = true", "window.isMac = false")
        .into()
}

/// WebView2 может сообщить data:text/html на старте NavigateToString.
/// Разрешаем эту форму ровно для первой загрузки встроенного интерфейса.
pub fn local_navigation() -> impl Fn(String) -> bool {
    let initial = std::cell::Cell::new(true);
    move |url| {
        let first = initial.replace(false);
        let allowed =
            url == "about:blank" || (cfg!(windows) && first && url.starts_with("data:text/html"));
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

pub fn local_context() -> wry::WebContext {
    // WebView2 по умолчанию создаёт данные рядом с exe (часто нет прав на запись).
    // У служебных окон нет доступа к каталогу веб-страниц ни одного профиля.
    #[cfg(windows)]
    return wry::WebContext::new(Some(crate::profile::base_dir().join("ui")));
    #[cfg(not(windows))]
    wry::WebContext::default()
}

pub fn launcher<'a>(builder: WebViewBuilder<'a>, window: &'a Window) -> wry::Result<WebView> {
    #[cfg(target_os = "linux")]
    return builder.build_gtk(window.default_vbox().expect("GTK window"));
    #[cfg(not(target_os = "linux"))]
    builder.build(window)
}

pub struct Layout {
    #[cfg(target_os = "linux")]
    top: gtk::Box,
    #[cfg(target_os = "linux")]
    content: gtk::Box,
}

impl Layout {
    pub fn new(window: &Window, menu: &muda::Menu) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            let root = window.default_vbox().ok_or("нет GTK-контейнера")?;
            menu.init_for_gtk_window(window.gtk_window(), Some(root))
                .map_err(|e| e.to_string())?;
            let top = gtk::Box::new(gtk::Orientation::Vertical, 0);
            let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
            root.pack_start(&top, false, true, 0);
            root.pack_start(&content, true, true, 0);
            top.show();
            content.show();
            Ok(Self { top, content })
        }
        #[cfg(windows)]
        {
            use tao::platform::windows::WindowExtWindows;
            // SAFETY: меню принадлежит циклу событий этого окна.
            unsafe { menu.init_for_hwnd(window.hwnd()) }.map_err(|e| e.to_string())?;
            Ok(Self {})
        }
        #[cfg(target_os = "macos")]
        {
            let _ = (window, menu);
            Ok(Self {})
        }
    }

    pub fn toolbar<'a>(
        &'a self,
        builder: WebViewBuilder<'a>,
        window: &'a Window,
    ) -> wry::Result<WebView> {
        #[cfg(target_os = "linux")]
        {
            let _ = window;
            builder.build_gtk(&self.top)
        }
        #[cfg(not(target_os = "linux"))]
        builder.build_as_child(window)
    }

    pub fn page<'a>(
        &'a self,
        builder: WebViewBuilder<'a>,
        window: &'a Window,
    ) -> wry::Result<WebView> {
        #[cfg(target_os = "linux")]
        {
            let _ = window;
            builder.build_gtk(&self.content)
        }
        #[cfg(not(target_os = "linux"))]
        builder.build_as_child(window)
    }

    #[cfg(target_os = "linux")]
    pub fn resize(&self, window: &Window, toolbar: &WebView, height: f64, full: bool) {
        let root = window.default_vbox().expect("GTK window");
        root.set_child_expand(&self.top, full);
        self.content.set_visible(!full);
        toolbar
            .webview()
            .set_size_request(-1, if full { 1 } else { height.ceil() as i32 });
    }
}
