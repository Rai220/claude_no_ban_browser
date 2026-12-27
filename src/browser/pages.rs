//! Обычные и дочерние WebView одного окна профиля. WebKit запрашивает новое
//! окно синхронно, а список вкладок меняется в цикле событий tao.

use super::{PageEvent, Tab, UserEvent};
use crate::{identity, profile::Profile};
use std::cell::Cell;
use std::rc::Rc;
use tao::event_loop::EventLoopProxy;
use tao::window::Window;
use wry::{NewWindowResponse, PageLoadEvent, Rect, WebView, WebViewBuilder};

pub(super) struct Pages {
    pub window: Window,
    pub layout: crate::desktop::Layout,
    #[cfg(not(target_os = "macos"))]
    context: std::cell::RefCell<wry::WebContext>,
    #[cfg(target_os = "linux")]
    languages: Vec<String>,
    pub(super) events: EventLoopProxy<UserEvent>,
    allowed: Cell<bool>,
    user_agent: Option<String>,
    identity_script: String,
    #[cfg(target_os = "macos")]
    store:
        std::cell::OnceCell<Result<objc2::rc::Retained<objc2_web_kit::WKWebsiteDataStore>, String>>,
    pending: std::cell::RefCell<std::collections::HashMap<usize, Tab>>,
}

impl Pages {
    pub fn new(
        window: Window,
        layout: crate::desktop::Layout,
        events: EventLoopProxy<UserEvent>,
        profile: &Profile,
    ) -> Result<Rc<Self>, String> {
        #[cfg(not(target_os = "macos"))]
        let context = {
            let dir = std::path::absolute(profile.web_dir()).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            if dir.to_str().is_none() {
                return Err("путь к хранилищу профиля должен быть в UTF-8".into());
            }
            std::cell::RefCell::new(wry::WebContext::new(Some(dir)))
        };
        #[cfg(target_os = "macos")]
        let desktop = profile.proxy.is_ssh()
            && super::pair::directory().is_some_and(|p| super::pair::enabled(&p));
        #[cfg(not(target_os = "macos"))]
        let desktop = false;
        Ok(Rc::new(Self {
            window,
            layout,
            #[cfg(not(target_os = "macos"))]
            context,
            #[cfg(target_os = "linux")]
            languages: profile
                .identity
                .as_ref()
                .map(|i| i.languages.clone())
                .unwrap_or_default(),
            events,
            allowed: Cell::new(false),
            user_agent: profile.user_agent.clone(),
            identity_script: identity::page_script(profile.identity.as_ref(), desktop),
            #[cfg(target_os = "macos")]
            store: Default::default(),
            pending: Default::default(),
        }))
    }

    #[cfg(target_os = "macos")]
    fn desktop_return(&self, id: usize, url: String) {
        if self.allowed.get() {
            let event = PageEvent::DesktopReturn(url);
            let _ = self.events.send_event(UserEvent::Page(id, event));
        }
    }

    pub fn block(&self) {
        self.allowed.set(false);
        for (_, tab) in self.pending.take() {
            if let Some(view) = tab.view {
                let _ = view.load_url("about:blank");
            }
        }
    }

    fn configure<'a>(
        self: &Rc<Self>,
        id: usize,
        builder: WebViewBuilder<'a>,
    ) -> WebViewBuilder<'a> {
        let ipc = self.events.clone();
        let load = self.events.clone();
        let title = self.events.clone();
        let host = Rc::downgrade(self);
        let navigation = host.clone();
        let mut builder = builder
            .with_general_autofill_enabled(false)
            .with_ipc_handler(move |req| {
                let event = PageEvent::ContentIpc {
                    frame_url: req.uri().to_string(),
                    body: req.into_body(),
                };
                let _ = ipc.send_event(UserEvent::Page(id, event));
            })
            .with_on_page_load_handler(move |event, url| {
                let started = matches!(event, PageLoadEvent::Started);
                let _ = load.send_event(UserEvent::Page(id, PageEvent::PageLoad { started, url }));
            })
            .with_document_title_changed_handler(move |t| {
                let _ = title.send_event(UserEvent::Page(id, PageEvent::Title(t)));
            })
            .with_navigation_handler(move |url| {
                #[cfg(target_os = "macos")]
                if super::pair::callback(&url) {
                    if let Some(pages) = navigation.upgrade() {
                        pages.desktop_return(id, url);
                    }
                    return false;
                }
                match url
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "http" | "https" => navigation.upgrade().is_some_and(|p| p.allowed.get()),
                    "about" | "data" | "blob" => true,
                    _ => false,
                }
            })
            .with_new_window_req_handler(move |url, features| {
                let Some(pages) = host.upgrade().filter(|p| p.allowed.get()) else {
                    return NewWindowResponse::Deny;
                };
                #[cfg(target_os = "macos")]
                if super::pair::callback(&url) {
                    pages.desktop_return(id, url);
                    return NewWindowResponse::Deny;
                }
                pages.popup(id, url, features)
            })
            .with_back_forward_navigation_gestures(true)
            .with_initialization_script_for_main_only(include_str!("../block_webrtc.js"), false);

        if let Some(ua) = &self.user_agent {
            builder = builder.with_user_agent(ua);
        }
        builder
            .with_initialization_script_for_main_only(&self.identity_script, false)
            .with_initialization_script(include_str!("../inject.js"))
    }

    pub fn build(
        self: &Rc<Self>,
        tab: &Tab,
        bounds: Rect,
        profile: &Profile,
        proxy: wry::ProxyConfig,
    ) -> wry::Result<WebView> {
        #[cfg(target_os = "macos")]
        let builder = WebViewBuilder::new();
        #[cfg(not(target_os = "macos"))]
        let mut context = self
            .context
            .try_borrow_mut()
            .map_err(|_| std::io::Error::other("хранилище занято"))?;
        #[cfg(not(target_os = "macos"))]
        let builder = {
            let _ = profile;
            WebViewBuilder::new_with_web_context(&mut context)
        };
        let builder = self.configure(tab.id, builder).with_bounds(bounds);
        #[cfg(target_os = "macos")]
        let builder = {
            use wry::WebViewBuilderExtMacos;
            let store = self
                .store
                .get_or_init(|| crate::macos::profile_store(profile))
                .as_ref()
                .map_err(|e| std::io::Error::other(e.clone()))?;
            let mtm = objc2::MainThreadMarker::new().ok_or(wry::Error::NotMainThread)?;
            // SAFETY: конфигурация и хранилище созданы на главном потоке.
            let config = unsafe { objc2_web_kit::WKWebViewConfiguration::new(mtm) };
            unsafe { config.setWebsiteDataStore(store) };
            builder.with_webview_configuration(config)
        };
        let view = self
            .layout
            .page(builder.with_proxy_config(proxy), &self.window)?;
        #[cfg(not(target_os = "macos"))]
        {
            drop(context);
            self.prepare(&view)?;
        }
        #[cfg(target_os = "macos")]
        {
            use wry::WebViewExtMacOS;
            // Проверяем реальную конфигурацию до первого запроса к сайту.
            let actual = unsafe { view.webview().configuration().websiteDataStore() };
            if !self.owns_store(&actual) {
                return Err(
                    std::io::Error::other("вкладка не привязана к хранилищу профиля").into(),
                );
            }
        }
        self.allowed.set(true);
        view.load_url(&tab.url)?;
        Ok(view)
    }

    #[cfg(target_os = "macos")]
    fn owns_store(&self, store: &objc2_web_kit::WKWebsiteDataStore) -> bool {
        matches!(self.store.get(), Some(Ok(own)) if std::ptr::eq(&**own, store))
    }

    #[cfg(target_os = "macos")]
    fn popup(
        self: &Rc<Self>,
        opener: usize,
        url: String,
        features: wry::NewWindowFeatures,
    ) -> NewWindowResponse {
        use objc2::MainThreadOnly;
        use objc2_web_kit::WKUserContentController;
        use wry::{WebViewBuilderExtMacos, WebViewExtMacOS};

        let Some(url) = popup_url(url) else {
            return NewWindowResponse::Deny;
        };
        let mut tab = Tab::new(url);
        tab.opener = Some(opener);
        let id = tab.id;
        let config = features.opener.target_configuration;
        // SAFETY: вызов WKUIDelegate на главном потоке. Оставляем исходный
        // data store (включая прокси), связь окон и загрузку запроса самому WebKit.
        // С отдельным контроллером wry направит IPC и автозаполнение в эту вкладку.
        unsafe {
            let source = features.opener.webview.configuration().websiteDataStore();
            if !self.owns_store(&source) || !self.owns_store(&config.websiteDataStore()) {
                return NewWindowResponse::Deny;
            }
            config.setUserContentController(&WKUserContentController::new(config.mtm()));
        }
        // Без with_url: повторная навигация потеряла бы POST, referrer и window.opener.
        let view = match self
            .configure(id, WebViewBuilder::new())
            .with_webview_configuration(config)
            .with_visible(false)
            .build_as_child(&self.window)
        {
            Ok(view) => view,
            Err(e) => {
                eprintln!("Не удалось открыть дочернее окно: {e}");
                return NewWindowResponse::Deny;
            }
        };
        let webview = view.webview().into_super();
        let actual = unsafe { webview.configuration().websiteDataStore() };
        if !self.owns_store(&actual) {
            return NewWindowResponse::Deny;
        }
        let events = self.events.clone();
        tab.close_delegate = crate::macos::PopupDelegate::install(&webview, move || {
            let _ = events.send_event(UserEvent::Page(id, PageEvent::Close));
        });
        self.publish(tab, view, NewWindowResponse::Create { webview })
    }

    // До первой навигации сверяем фактический каталог движка. В частности,
    // WebView2 может получить системное переопределение UserDataFolder.
    #[cfg(not(target_os = "macos"))]
    fn verify_directory(&self, actual: &std::path::Path) -> wry::Result<()> {
        let context = self
            .context
            .try_borrow()
            .map_err(|_| std::io::Error::other("контекст занят"))?;
        let expected = context
            .data_directory()
            .ok_or_else(|| std::io::Error::other("нет папки профиля"))?;
        if actual.canonicalize()? != expected.canonicalize()? {
            return Err(std::io::Error::other("движок открыл чужую папку профиля").into());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn prepare(&self, view: &WebView) -> wry::Result<()> {
        use webkit2gtk::{SettingsExt, WebContextExt, WebViewExt, WebsiteDataManagerExt};
        use wry::WebViewExtUnix;
        let webview = view.webview();
        let context = webview
            .context()
            .ok_or_else(|| std::io::Error::other("нет контекста WebKit"))?;
        let directory = context
            .website_data_manager()
            .and_then(|manager| manager.base_data_directory())
            .ok_or_else(|| std::io::Error::other("нет каталога данных WebKitGTK"))?;
        self.verify_directory(std::path::Path::new(directory.as_str()))?;
        if !self.languages.is_empty() {
            let languages: Vec<_> = self.languages.iter().map(String::as_str).collect();
            context.set_preferred_languages(&languages);
        }
        let settings = webview
            .settings()
            .ok_or_else(|| std::io::Error::other("нет настроек WebKit"))?;
        settings.set_enable_webrtc(false);
        settings.set_javascript_can_open_windows_automatically(true);
        Ok(())
    }

    #[cfg(windows)]
    fn prepare(&self, view: &WebView) -> wry::Result<()> {
        use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment7;
        use windows_core::{Interface, PWSTR};
        use wry::WebViewExtWindows;
        let env = view
            .environment()
            .cast::<ICoreWebView2Environment7>()
            .map_err(std::io::Error::other)?;
        let mut folder = PWSTR::null();
        // SAFETY: WebView2 возвращает строку, освобождаемую через CoTaskMemFree.
        unsafe { env.UserDataFolder(&mut folder) }.map_err(std::io::Error::other)?;
        self.verify_directory(std::path::Path::new(&webview2_com::take_pwstr(folder)))?;
        let events = self.events.clone();
        crate::win::shortcuts(view, move |cmd| {
            let _ = events.send_event(UserEvent::Menu(cmd.into()));
        })
        .map_err(|e| std::io::Error::other(e).into())
    }

    #[cfg(not(target_os = "macos"))]
    fn popup(
        self: &Rc<Self>,
        opener: usize,
        url: String,
        features: wry::NewWindowFeatures,
    ) -> NewWindowResponse {
        let Some(url) = popup_url(url) else {
            return NewWindowResponse::Deny;
        };
        let mut tab = Tab::new(url);
        let id = tab.id;
        tab.opener = Some(opener);
        // WebKitGTK берёт прокси и данные из related_view. WebView2 требует
        // тот же Environment. Повторная навигация потеряла бы POST и opener.
        let builder = self
            .configure(id, WebViewBuilder::new())
            .with_visible(false);
        #[cfg(target_os = "linux")]
        let builder = {
            use wry::WebViewBuilderExtUnix;
            builder.with_related_view(features.opener.webview.clone())
        };
        #[cfg(windows)]
        let builder = {
            use wry::WebViewBuilderExtWindows;
            builder.with_environment(features.opener.environment)
        };
        let view = match self.layout.page(builder, &self.window) {
            Ok(view) => view,
            Err(e) => {
                eprintln!("Не удалось открыть дочернее окно: {e}");
                return NewWindowResponse::Deny;
            }
        };
        if self.prepare(&view).is_err() {
            return NewWindowResponse::Deny;
        }
        let events = self.events.clone();
        let close = move || {
            let _ = events.send_event(UserEvent::Page(id, PageEvent::Close));
        };
        #[cfg(target_os = "linux")]
        let webview = {
            use gtk::prelude::WidgetExt;
            use webkit2gtk::WebViewExt;
            use wry::WebViewExtUnix;
            let webview = view.webview();
            if webview.context() != features.opener.webview.context() {
                return NewWindowResponse::Deny;
            }
            webview.connect_destroy(move |_| close());
            webview
        };
        #[cfg(windows)]
        let webview = {
            use webview2_com::WindowCloseRequestedEventHandler;
            use wry::WebViewExtWindows;
            let webview = view.webview();
            let handler = WindowCloseRequestedEventHandler::create(Box::new(move |_, _| {
                close();
                Ok(())
            }));
            let mut token = 0;
            if unsafe { webview.add_WindowCloseRequested(&handler, &mut token) }.is_err() {
                return NewWindowResponse::Deny;
            }
            webview
        };
        self.publish(tab, view, NewWindowResponse::Create { webview })
    }

    fn publish(
        &self,
        mut tab: Tab,
        view: WebView,
        response: NewWindowResponse,
    ) -> NewWindowResponse {
        let id = tab.id;
        tab.view = Some(view);
        self.pending.borrow_mut().insert(id, tab);
        if self.events.send_event(UserEvent::PopupReady(id)).is_err() {
            self.pending.borrow_mut().remove(&id);
            return NewWindowResponse::Deny;
        }
        response
    }

    pub fn take_popup(&self, id: usize) -> Option<Tab> {
        self.pending.borrow_mut().remove(&id)
    }
}

fn popup_url(url: String) -> Option<String> {
    if url.is_empty() {
        return Some("about:blank".into());
    }
    (url == "about:blank" || super::origin_of(&url).is_some()).then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popup_accepts_web_pages_and_blank_but_not_local_or_external_schemes() {
        assert_eq!(popup_url(String::new()).as_deref(), Some("about:blank"));
        for url in [
            "about:blank",
            "http://127.0.0.1:8080/",
            "https://login.test/",
        ] {
            assert_eq!(popup_url(url.into()).as_deref(), Some(url));
        }
        for url in [
            "file:///tmp/test",
            "javascript:void(0)",
            "mailto:user@example.org",
            "data:text/plain,test",
        ] {
            assert!(popup_url(url.into()).is_none());
        }
    }
}
