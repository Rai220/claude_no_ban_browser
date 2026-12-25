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
    events: EventLoopProxy<UserEvent>,
    allowed: Cell<bool>,
    user_agent: Option<String>,
    identity_script: Option<String>,
    #[cfg(target_os = "macos")]
    store: std::cell::OnceCell<Result<objc2::rc::Retained<objc2_web_kit::WKWebsiteDataStore>, String>>,
    #[cfg(target_os = "macos")]
    pending: std::cell::RefCell<std::collections::HashMap<usize, Tab>>,
}

impl Pages {
    pub fn new(window: Window, events: EventLoopProxy<UserEvent>, profile: &Profile) -> Rc<Self> {
        Rc::new(Self {
            window,
            events,
            allowed: Cell::new(false),
            user_agent: profile.user_agent.clone(),
            identity_script: profile.identity.as_ref().map(identity::spoof_script),
            #[cfg(target_os = "macos")]
            store: Default::default(),
            #[cfg(target_os = "macos")]
            pending: Default::default(),
        })
    }

    pub fn block(&self) {
        self.allowed.set(false);
        #[cfg(target_os = "macos")]
        for (_, tab) in self.pending.take() {
            if let Some(view) = tab.view {
                let _ = view.load_url("about:blank");
            }
        }
    }

    fn builder(self: &Rc<Self>, id: usize) -> WebViewBuilder<'static> {
        let ipc = self.events.clone();
        let load = self.events.clone();
        let title = self.events.clone();
        let host = Rc::downgrade(self);
        let navigation = host.clone();
        let mut builder = WebViewBuilder::new()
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
                {
                    pages.popup(id, url, features)
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = features;
                    let _ = pages
                        .events
                        .send_event(UserEvent::Page(id, PageEvent::OpenUrl(url)));
                    NewWindowResponse::Deny
                }
            })
            .with_back_forward_navigation_gestures(true)
            .with_initialization_script_for_main_only(include_str!("../block_webrtc.js"), false);

        if let Some(ua) = &self.user_agent {
            builder = builder.with_user_agent(ua);
        }
        if let Some(script) = &self.identity_script {
            builder = builder.with_initialization_script_for_main_only(script, false);
        }
        builder.with_initialization_script(include_str!("../inject.js"))
    }

    pub fn build(
        self: &Rc<Self>,
        tab: &Tab,
        bounds: Rect,
        profile: &Profile,
        proxy: wry::ProxyConfig,
    ) -> wry::Result<WebView> {
        let builder = self.builder(tab.id).with_bounds(bounds);
        #[cfg(target_os = "macos")]
        let builder = {
            use wry::WebViewBuilderExtMacos;
            let store = self.store.get_or_init(|| crate::macos::profile_store(profile))
                .as_ref().map_err(|e| std::io::Error::other(e.clone()))?;
            let mtm = objc2::MainThreadMarker::new().ok_or(wry::Error::NotMainThread)?;
            // SAFETY: конфигурация и хранилище созданы на главном потоке.
            let config = unsafe { objc2_web_kit::WKWebViewConfiguration::new(mtm) };
            unsafe { config.setWebsiteDataStore(store) };
            builder.with_webview_configuration(config)
        };
        let view = builder.with_proxy_config(proxy).build_as_child(&self.window)?;
        #[cfg(target_os = "macos")]
        {
            use wry::WebViewExtMacOS;
            // Проверяем реальную конфигурацию до первого запроса к сайту.
            let actual = unsafe { view.webview().configuration().websiteDataStore() };
            if !self.owns_store(&actual) {
                return Err(std::io::Error::other("вкладка не привязана к хранилищу профиля").into());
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
            .builder(id)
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
        tab.view = Some(view);
        self.pending.borrow_mut().insert(id, tab);
        if self.events.send_event(UserEvent::PopupReady(id)).is_err() {
            self.pending.borrow_mut().remove(&id);
            return NewWindowResponse::Deny;
        }
        NewWindowResponse::Create { webview }
    }

    #[cfg(target_os = "macos")]
    pub fn take_popup(&self, id: usize) -> Option<Tab> {
        self.pending.borrow_mut().remove(&id)
    }
}

#[cfg(target_os = "macos")]
fn popup_url(url: String) -> Option<String> {
    if url.is_empty() {
        return Some("about:blank".into());
    }
    (url == "about:blank" || super::origin_of(&url).is_some()).then_some(url)
}

#[cfg(all(test, target_os = "macos"))]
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
