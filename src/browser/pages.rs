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
    pub(super) events: EventLoopProxy<UserEvent>,
    allowed: Cell<bool>,
    user_agent: Option<String>,
    identity_script: String,
    store:
        std::cell::OnceCell<Result<objc2::rc::Retained<objc2_web_kit::WKWebsiteDataStore>, String>>,
    pending: std::cell::RefCell<std::collections::HashMap<usize, Tab>>,
}

impl Pages {
    pub fn new(
        window: Window,
        events: EventLoopProxy<UserEvent>,
        profile: &Profile,
    ) -> Result<Rc<Self>, String> {
        let desktop = profile.proxy.is_ssh()
            && super::pair::directory().is_some_and(|p| super::pair::enabled(&p));
        Ok(Rc::new(Self {
            window,
            events,
            allowed: Cell::new(false),
            user_agent: profile.user_agent.clone(),
            identity_script: identity::page_script(profile.identity.as_ref(), desktop),
            store: Default::default(),
            pending: Default::default(),
        }))
    }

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
        let builder = WebViewBuilder::new();
        let builder = self.configure(tab.id, builder).with_bounds(bounds);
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
        let view = builder.with_proxy_config(proxy).build_as_child(&self.window)?;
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

    fn owns_store(&self, store: &objc2_web_kit::WKWebsiteDataStore) -> bool {
        matches!(self.store.get(), Some(Ok(own)) if std::ptr::eq(&**own, store))
    }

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
