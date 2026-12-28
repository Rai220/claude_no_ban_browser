//! A separate, nonpersistent local display. No profile controls or grant IPC here.
use super::{Event, Events, bounds};
use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
use objc2_foundation::{NSError, NSString, NSURL};
use objc2_web_kit::{
    WKContentRuleList, WKContentRuleListStore, WKScriptMessage, WKScriptMessageHandler,
    WKUserContentController,
};
use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};
use tao::window::Window;
use wry::{
    NewWindowResponse, PageLoadEvent, WebView, WebViewBuilder, WebViewBuilderExtDarwin, WebViewExtMacOS,
};

const LIMIT: usize = 1_048_576;
const DENIED: &str = "Не удалось ограничить сетевой доступ локального окна Claude Desktop.";
const FAILED: &str = "Не удалось открыть локальное окно Claude Desktop.";

fn endpoint(address: &str) -> Option<u16> {
    let (port, path) = address.strip_prefix("http://127.0.0.1:")?.split_once('/')?;
    let value = port.parse::<u16>().ok()?;
    let token = path.strip_suffix('/')?;
    (value > 0
        && value.to_string() == port
        && (16..=128).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(value)
}

fn rules(port: u16) -> String {
    let filter = |scheme| format!(r"^{scheme}://127\.0\.0\.1:{port}/");
    serde_json::json!([
        {"trigger":{"url-filter":"^[a-z]+://"},"action":{"type":"block"}},
        {"trigger":{"url-filter":filter("http")},"action":{"type":"ignore-previous-rules"}},
        {"trigger":{"url-filter":filter("ws")},"action":{"type":"ignore-previous-rules"}}
    ])
    .to_string()
}

struct ClipboardState {
    address: String,
    requested: Rc<Cell<Option<Instant>>>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "MinibrowserDesktopClipboard"]
    #[thread_kind = MainThreadOnly]
    #[ivars = ClipboardState]
    struct Clipboard;

    unsafe impl NSObjectProtocol for Clipboard {}

    unsafe impl WKScriptMessageHandler for Clipboard {
        #[unsafe(method(userContentController:didReceiveScriptMessage:))]
        fn receive(&self, _controller: &WKUserContentController, message: &WKScriptMessage) {
            let state = self.ivars();
            let Some(stamp) = state.requested.get() else {
                return;
            };
            if stamp.elapsed() > Duration::from_secs(2) {
                return;
            }
            // SAFETY: WebKit callback on the main thread, with a handler private
            // to this one display. Check both the current page and source frame.
            unsafe {
                let frame = message.frameInfo();
                let current = |url: Option<Retained<NSURL>>| {
                    url.and_then(|u| u.absoluteString())
                        .is_some_and(|s| s.to_string() == state.address)
                };
                if !frame.isMainFrame()
                    || !current(frame.request().URL())
                    || !current(message.webView().and_then(|web| web.URL()))
                {
                    return;
                }
                let Ok(body) = message.body().downcast::<NSString>() else {
                    return;
                };
                if body.to_string().len() > LIMIT {
                    return;
                }
                state.requested.set(None);
                let board = NSPasteboard::generalPasteboard();
                board.clearContents();
                board.setString_forType(&body, NSPasteboardTypeString);
            }
        }
    }
);

pub(super) struct Display {
    pub web: WebView,
    pub ready: bool,
    address: String,
    requested: Rc<Cell<Option<Instant>>>,
    _dir: tempfile::TempDir,
    _store: Retained<WKContentRuleListStore>,
}

impl Display {
    pub fn new(window: &Window, events: Events, address: &str, scale: u8) -> Result<Self, String> {
        let port = endpoint(address).ok_or("Недопустимый локальный адрес Claude Desktop.")?;
        let mtm = MainThreadMarker::new().ok_or(DENIED)?;
        let target = address.to_owned();
        let attempted = Cell::new(false);
        let load = events.clone();
        let stopped = events.clone();
        let web = WebViewBuilder::new()
            .with_bounds(bounds(window))
            .with_initialization_script(format!("window.desktopScale = {scale}"))
            .with_visible(false)
            .with_incognito(true)
            .with_allow_link_preview(false)
            .with_general_autofill_enabled(false)
            .with_navigation_handler(move |url| url == target && !attempted.replace(true))
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_on_page_load_handler(move |event, _| {
                if matches!(event, PageLoadEvent::Finished) {
                    let _ = load.send_event(Event::Loaded);
                }
            })
            .with_on_web_content_process_terminate_handler(move || {
                let _ = stopped.send_event(Event::ViewFailed);
            })
            .build_as_child(window)
            .map_err(|_| FAILED)?;
        let requested = Rc::new(Cell::new(None));
        let dir = tempfile::tempdir().map_err(|_| DENIED)?;
        let folder = NSURL::from_directory_path(dir.path()).ok_or(DENIED)?;
        // SAFETY: We use the WebView's actual manager on the UI thread. Do not
        // load any URL until WebKit confirms the per-window rule set is active.
        let store = unsafe {
            let config = web.webview().configuration();
            if config.websiteDataStore().isPersistent() {
                return Err(DENIED.into());
            }
            let manager = config.userContentController();
            let obj = mtm.alloc::<Clipboard>().set_ivars(ClipboardState {
                address: address.to_owned(),
                requested: requested.clone(),
            });
            let sink: Retained<Clipboard> = msg_send![super(obj), init];
            manager.addScriptMessageHandler_name(
                ProtocolObject::from_ref(&*sink),
                &NSString::from_str("clipboard"),
            );
            let store = WKContentRuleListStore::storeWithURL(Some(&folder), mtm).ok_or(DENIED)?;
            let done = RcBlock::new(move |result: *mut WKContentRuleList, failure: *mut NSError| {
                let ok = !result.is_null() && failure.is_null() && MainThreadMarker::new().is_some();
                if ok {
                    manager.addContentRuleList(&*result);
                }
                let _ = events.send_event(if ok { Event::Filtered } else { Event::ViewFailed });
            });
            store.compileContentRuleListForIdentifier_encodedContentRuleList_completionHandler(
                Some(&NSString::from_str("Desktop")),
                Some(&NSString::from_str(&rules(port))),
                Some(&done),
            );
            store
        };
        Ok(Self {
            web,
            address: address.to_owned(),
            ready: false,
            requested,
            _dir: dir,
            _store: store,
        })
    }

    pub fn load(&self) -> Result<(), String> {
        self.web.load_url(&self.address).map_err(|_| FAILED.into())
    }

    pub fn show(&mut self) -> Result<(), String> {
        if self.web.url().ok().as_ref() != Some(&self.address) {
            return Err(DENIED.into());
        }
        self.web.set_visible(true).map_err(|_| FAILED)?;
        let _ = self.web.focus();
        self.ready = true;
        Ok(())
    }

    pub fn shortcut(&self, key: &str) -> Result<Option<Vec<u8>>, &'static str> {
        if !self.ready || self.web.url().ok().as_ref() != Some(&self.address) {
            return Ok(None);
        }
        match key {
            "c" | "x" => self.requested.set(Some(Instant::now())),
            "v" => {
                self.requested.set(None);
                // Native menu action only. noVNC's clipboard carries text, never images.
                let board = NSPasteboard::generalPasteboard();
                if let Some(bytes) = super::paste::image(&board)? {
                    return Ok(Some(bytes));
                }
                let text = unsafe { board.stringForType(NSPasteboardTypeString) };
                if let Some(text) = text.map(|s| s.to_string()).filter(|s| s.len() <= LIMIT) {
                    let _ = self
                        .web
                        .evaluate_script(&format!("window.hostKey('v',{})", crate::js(text)));
                }
                return Ok(None);
            }
            "z" | "y" | "a" | "f" | "r" | "l" | "t" => {}
            _ => return Ok(None),
        }
        let _ = self.web.evaluate_script(&format!("window.hostKey('{key}')"));
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_canonical_private_viewer_endpoints() {
        let url = "http://127.0.0.1:34321/0123456789_-abcd/";
        assert_eq!(endpoint(url), Some(34321));
        for bad in [
            "https://127.0.0.1:34321/0123456789_-abcd/",
            "http://127.0.0.1:9/",
            "http://127.0.0.1:99999/0123456789_-abcd/",
            "http://127.0.0.1:34321/0123456789_-abcd/?",
            "http://127.0.0.1:34321@localhost/0123456789_-abcd/",
            "http://127.0.0.1:0/0123456789_-abcd/",
            "http://127.0.0.1:34321/01234567/89_-abcd/",
            "http://127.0.0.1:34321/0123456789_-ab%64/",
        ] {
            assert_eq!(endpoint(bad), None, "{bad}");
        }
        let policy: serde_json::Value = serde_json::from_str(&rules(34321)).unwrap();
        assert_eq!(policy[0]["action"]["type"], "block");
        assert_eq!(policy[1]["trigger"]["url-filter"], r"^http://127\.0\.0\.1:34321/");
        assert_eq!(policy[2]["trigger"]["url-filter"], r"^ws://127\.0\.0\.1:34321/");
    }
}
