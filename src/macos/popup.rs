//! wry обрабатывает создание окна, но не уведомление WebKit о window.close().
//! Добавляем только webViewDidClose:, остальные методы остаются у wry.

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, NSObjectProtocol, ProtocolObject, Sel};
use objc2::{DefinedClass, MainThreadOnly, define_class, msg_send};
use objc2_web_kit::{WKUIDelegate, WKWebView};

pub struct Callbacks {
    original: Retained<ProtocolObject<dyn WKUIDelegate>>,
    close: Box<dyn Fn()>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "MinibrowserPopupDelegate"]
    #[thread_kind = MainThreadOnly]
    #[ivars = Callbacks]
    pub struct PopupDelegate;

    unsafe impl NSObjectProtocol for PopupDelegate {}

    unsafe impl WKUIDelegate for PopupDelegate {
        #[unsafe(method(webViewDidClose:))]
        fn did_close(&self, _view: &WKWebView) {
            (self.ivars().close)();
        }
    }

    impl PopupDelegate {
        #[unsafe(method(respondsToSelector:))]
        fn responds(&self, selector: Sel) -> bool {
            // SAFETY: проверяем собственные методы через реализацию NSObject.
            let own: bool = unsafe { msg_send![super(self), respondsToSelector: selector] };
            own || self.ivars().original.respondsToSelector(selector)
        }

        #[unsafe(method(forwardingTargetForSelector:))]
        fn forward(&self, selector: Sel) -> *const AnyObject {
            let original = &self.ivars().original;
            if original.respondsToSelector(selector) {
                Retained::as_ptr(original).cast()
            } else {
                std::ptr::null()
            }
        }
    }
);

impl PopupDelegate {
    pub fn install(view: &WKWebView, close: impl Fn() + 'static) -> Option<Retained<Self>> {
        // SAFETY: на главном потоке. WKWebView хранит слабую ссылку на делегат,
        // его владелец — вкладка. Исходный делегат живёт до удаления обёртки.
        unsafe {
            let original = view.UIDelegate()?;
            let instance = view.mtm().alloc::<Self>().set_ivars(Callbacks {
                original,
                close: Box::new(close),
            });
            let delegate: Retained<Self> = msg_send![super(instance), init];
            view.setUIDelegate(Some(ProtocolObject::from_ref(&*delegate)));
            Some(delegate)
        }
    }
}
