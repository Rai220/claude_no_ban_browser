//! Только активная страница WebKit. Нет захвата рабочего стола, событий ОС,
//! чтения cookies или выполнения кода, полученного от клиента.
use super::{App, NetState, Profile, UserEvent, pair};
use block2::RcBlock;
use objc2::{MainThreadMarker, runtime::AnyObject};
use objc2_app_kit::{
    NSAlert, NSAlertSecondButtonReturn, NSBitmapImageFileType, NSBitmapImageRep, NSImage,
};
use objc2_foundation::{NSDataBase64EncodingOptions, NSDictionary, NSError, NSNumber, NSString};
use objc2_web_kit::{WKContentWorld, WKSnapshotConfiguration, WKWebView};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};
use tao::event_loop::EventLoopProxy;
use url::Url;
use wry::WebViewExtMacOS;

const TTL: Duration = Duration::from_secs(300);
const WAIT: Duration = Duration::from_secs(25);
const DENIED: &str =
    "Доступ закрыт. Выберите обычную страницу HTTPS и разрешите доступ в меню minibrowser.";
const BLOCKED: &str =
    "Страница или действие недоступны. Проверьте вкладку и сделайте новый снимок.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    profile: String,
    store_id: String,
    name: String,
    arguments: Value,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Action {
    View,
    Click(i64, i64),
    Scroll(i64),
}

fn parse(line: &[u8], profile: &Profile) -> Option<Action> {
    let msg: Message = serde_json::from_slice(line).ok()?;
    if msg.profile != profile.name || msg.store_id != profile.store_id {
        return None;
    }
    let args = msg.arguments.as_object()?;
    match msg.name.as_str() {
        "tab_view" if args.is_empty() => Some(Action::View),
        "tab_click" if args.len() == 2 => {
            let (x, y) = (args.get("x")?.as_i64()?, args.get("y")?.as_i64()?);
            (x >= 0 && y >= 0).then_some(Action::Click(x, y))
        }
        "tab_scroll" if args.len() == 1 => {
            let dy = args.get("dy")?.as_i64()?;
            (dy != 0 && (-2000..=2000).contains(&dy)).then_some(Action::Scroll(dy))
        }
        _ => None,
    }
}

fn origin(uri: &str) -> Option<String> {
    let u = Url::parse(uri).ok()?;
    let host = u.domain()?;
    if u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || host == "localhost"
        || host.ends_with(".local")
        || uri.contains('%')
        || u.fragment().is_some()
        || u.query().is_some_and(|q| q.len() > 512)
    {
        return None;
    }
    let raw = uri.to_lowercase();
    if [
        "login",
        "log-in",
        "signin",
        "sign-in",
        "signup",
        "sign-up",
        "auth",
        "password",
        "sso",
        "token",
        "code=",
        "passkey",
        "secret",
        "credential",
        "account",
        "bank",
        "checkout",
        "billing",
        "payment",
        "wallet",
        "security",
        "verify",
        "recovery",
        "2fa",
        "session",
        "otp",
        "claude.ai",
        "claude.com",
        "anthropic.com",
    ]
    .iter()
    .any(|s| raw.contains(s))
    {
        return None;
    }
    Some(u.origin().ascii_serialization())
}

pub(super) struct Grant {
    tab: usize,
    origin: String,
    until: Instant,
    alive: Arc<AtomicBool>,
    shot: Option<(i64, i64)>,
}
impl Drop for Grant {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
    }
}

fn confirm(title: &str, text: &str, action: &str) -> bool {
    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(title));
    alert.setInformativeText(&NSString::from_str(text));
    alert.addButtonWithTitle(&NSString::from_str("Отмена"));
    alert.addButtonWithTitle(&NSString::from_str(action));
    alert.runModal() == NSAlertSecondButtonReturn
}

#[derive(Clone)]
struct Call {
    alive: Arc<AtomicBool>,
    stream: Arc<UnixStream>,
    deadline: Instant,
    reply: mpsc::Sender<Value>,
    events: EventLoopProxy<UserEvent>,
}

enum Step {
    Start(Action),
    Snapshot,
    CheckImage(Value, i64, i64),
    Publish(Value, i64, i64),
    Approve(String),
    Done,
    Denied,
}
pub(super) struct Event(Call, Step);

impl Call {
    fn active(&self) -> bool {
        Instant::now() < self.deadline
            && self.alive.load(Ordering::Acquire)
            && pair::connected(&self.stream)
    }
    fn send(&self, step: Step) {
        let _ = self
            .events
            .send_event(UserEvent::TabControl(Box::new(Event(self.clone(), step))));
    }
    fn fail(&self) {
        let _ = self.reply.send(json!({"error":BLOCKED}));
    }
}

// Одна операция за раз. Сокет появляется только после разрешения, живёт не
// дольше текущего сеанса, не блокирует главный поток при выдаче снимка.
fn serve(
    listener: pair::Listener,
    p: Profile,
    alive: Arc<AtomicBool>,
    until: Instant,
    events: EventLoopProxy<UserEvent>,
) {
    while alive.load(Ordering::Acquire) && Instant::now() < until {
        let Ok((mut stream, _)) = listener.socket.accept() else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .is_err()
        {
            continue;
        }
        let op = pair::read_message(&stream).and_then(|line| parse(&line, &p));
        let Some(op) = op.filter(|_| pair::paired(&p)) else {
            let _ = writeln!(stream, "{}", json!({"error":DENIED}));
            continue;
        };
        let Ok(check) = stream.try_clone() else {
            continue;
        };
        let (tx, rx) = mpsc::channel();
        let call = Call {
            alive: alive.clone(),
            stream: Arc::new(check),
            deadline: until.min(Instant::now() + WAIT),
            reply: tx,
            events: events.clone(),
        };
        call.send(Step::Start(op));
        while call.active() {
            if let Ok(response) = rx.recv_timeout(Duration::from_millis(100)) {
                let result = response.to_string();
                if result.len() < 8 * 1024 * 1024 && call.active() && pair::paired(&p) {
                    let _ = writeln!(stream, "{result}");
                }
                break;
            }
        }
    }
    alive.store(false, Ordering::Release);
}

impl App {
    fn current_page(&self) -> Option<String> {
        let window = &self.pages.window;
        let tab = &self.tabs[self.active];
        if self.net != NetState::Ok
            || !window.is_visible()
            || window.is_minimized()
            || self.desktop.is_some()
            || self.pending_cred.is_some()
            || self.toolbar_full
            || tab.opener.is_some()
            || tab.loading
        {
            return None;
        }
        origin(&tab.view.as_ref()?.url().ok()?)
    }

    pub(super) fn revoke(&mut self) {
        self.grant = None;
    }

    pub(super) fn validate_grant(&mut self) {
        if let Some(g) = self.grant.as_ref()
            && (Instant::now() >= g.until
                || !g.alive.load(Ordering::Acquire)
                || self.tabs[self.active].id != g.tab
                || self.current_page().as_ref() != Some(&g.origin))
        {
            self.revoke();
        }
    }

    pub(super) fn toggle_grant(&mut self, events: EventLoopProxy<UserEvent>) {
        if self.grant.take().is_some() {
            return;
        }
        let Some(host) = self.current_page().filter(|_| pair::paired(&self.profile)) else {
            self.toast(DENIED, true);
            return;
        };
        let tab = self.tabs[self.active].id;
        if !confirm(
            "Разрешить Claude доступ к этой вкладке?",
            &format!(
                "Профиль «{}» · {host}\n\nВ течение 5 минут Claude сможет видеть снимки страницы и прокручивать её. Для каждого нажатия потребуется подтверждение. Не разрешайте доступ к конфиденциальным данным. Чтобы остановить доступ, смените вкладку или повторно откройте это меню.",
                self.profile.name
            ),
            "Разрешить на 5 минут",
        ) {
            return;
        }
        let Some(folder) =
            pair::directory().and_then(|d| pair::socket_directory(&d, &self.profile))
        else {
            return;
        };
        if self.current_page().as_ref() != Some(&host) || !pair::paired(&self.profile) {
            return;
        }
        let Ok(listener) = pair::Listener::named(&folder, "v", "view.lock") else {
            self.toast(
                "Не удалось открыть канал к вкладке. Повторите попытку.",
                true,
            );
            return;
        };
        let alive = Arc::new(AtomicBool::new(true));
        let until = Instant::now() + TTL;
        let profile = self.profile.clone();
        self.grant = Some(Grant {
            tab,
            origin: host,
            until,
            alive: alive.clone(),
            shot: None,
        });
        std::thread::spawn(move || serve(listener, profile, alive, until, events));
        self.toast("Claude видит эту вкладку. Для остановки смените вкладку или откройте меню minibrowser.",false);
    }

    pub(super) fn control(&mut self, Event(call, step): Event) {
        self.validate_grant();
        let Some(grant) = self
            .grant
            .as_mut()
            .filter(|g| Arc::ptr_eq(&g.alive, &call.alive))
        else {
            return call.fail();
        };
        if !call.active() || !pair::paired(&self.profile) {
            return call.fail();
        }
        let Some(view) = &self.tabs[self.active].view else {
            return call.fail();
        };
        let web = view.webview();
        let host = grant.origin.clone();
        match step {
            Step::Start(Action::View) => {
                grant.shot = None;
                script(&web, &host, "inspect", 0., 0., call, |_| Step::Snapshot);
            }
            Step::Snapshot => snapshot(&web, call),
            Step::CheckImage(v, w, h) => {
                script(&web, &host, "check", 0., 0., call, move |_| {
                    Step::Publish(v, w, h)
                });
            }
            Step::Publish(v, w, h) => {
                grant.shot = Some((w, h));
                let _ = call.reply.send(v);
            }
            Step::Start(Action::Scroll(dy)) => {
                grant.shot = None;
                script(&web, &host, "scroll", dy as f64, 0., call, |_| Step::Done);
            }
            Step::Start(Action::Click(x, y)) => {
                let Some((w, h)) = grant.shot.take().filter(|&(w, h)| x < w && y < h) else {
                    return call.fail();
                };
                script(
                    &web,
                    &host,
                    "preview",
                    (x as f64 + 0.5) / w as f64,
                    (y as f64 + 0.5) / h as f64,
                    call,
                    Step::Approve,
                );
            }
            Step::Approve(label) => {
                crate::macos::activate_self();
                if confirm(
                    "Разрешить одно нажатие?",
                    &format!("Сайт {host}\nЭлемент страницы «{label}»"),
                    "Нажать",
                ) && call.active()
                    && self.current_page().as_ref() == Some(&host)
                    && pair::paired(&self.profile)
                {
                    script(&web, &host, "click", 0., 0., call, |_| Step::Done);
                } else {
                    call.fail();
                }
            }
            Step::Done => {
                let _ = call.reply.send(
                    json!({"content":[{"type":"text","text":"Готово. Запросите новый снимок."}]}),
                );
            }
            Step::Denied => call.fail(),
        }
    }
}

// Статическая операция в изолированном мире WebKit, в главном документе.
// Нет передачи в движок инструкций, строк или селекторов от клиента.
// Метки элементов приходят с сайта, используются только в системном диалоге.
const PAGE: &str = r#"((host,mode,x,y)=>{
 if (location.origin!==host || document.visibilityState!=='visible' ||
     document.querySelector('iframe,frame,object,embed,input[type=password],input[type=file],input[type=email],input[autocomplete*=password],input[autocomplete^="cc-"],input[autocomplete=one-time-code]')) return '';
 const viewport=[location.href,innerWidth,innerHeight,scrollX,scrollY].join('\n');
 if(mode==='inspect'){window.mbShot=viewport; return 'ok';}
 if(mode==='scroll'){window.scrollBy(0,x);return 'ok';}
 if(window.mbShot!==viewport) return '';
 if(mode==='check')return 'ok';
 if(mode==='click'){
   if(!window.mbPreview) return '';
   [x,y]=window.mbPreview;
 }
 const el=document.elementFromPoint(x*innerWidth,y*innerHeight)?.closest('button,summary,[role=button]');
 if(!el || !(el instanceof HTMLElement) || el.shadowRoot || el.isContentEditable ||
    el.closest('a,form,[contenteditable],label,[aria-disabled=true],[disabled]') ||
    el.querySelector('input,textarea,select,a') || el.form || el.hasAttribute('formaction'))return '';
 const label=(el.innerText||el.getAttribute('aria-label')||'').trim().replace(/\s+/g,' ');
 if(!label || label.length>96 || /[\x00-\x1f\u202a-\u202e\u2066-\u2069]/.test(label) ||
    /pass(word|key)|auth|sign[ -]?(in|up)|log[ -]?in|pay|card|wallet|парол|войти|вход|плат[её]|ключ/i.test(label))return '';
 if(mode==='preview'){window.mbPreview=[x,y,el,label];return label;}
 if(mode!=='click'||window.mbPreview[2]!==el||window.mbPreview[3]!==label) return '';
 delete window.mbPreview;
 delete window.mbShot;
 HTMLElement.prototype.click.call(el);
 return 'ok';
})"#;

fn script(
    web: &WKWebView,
    host: &str,
    mode: &'static str,
    x: f64,
    y: f64,
    call: Call,
    next: impl FnOnce(String) -> Step + 'static,
) {
    let args = serde_json::json!([host, mode, x, y]);
    let code = NSString::from_str(&format!("{PAGE}(...{args})"));
    let next = std::cell::RefCell::new(Some(next));
    let done = RcBlock::new(move |result: *mut AnyObject, error: *mut NSError| {
        let Some(next) = next.take() else {
            return;
        };
        // SAFETY: WebKit передаёт результат до возврата из completion handler.
        let answer = unsafe { result.as_ref() }
            .and_then(|v| v.downcast_ref::<NSString>())
            .map(|s| s.to_string());
        if let Some(message) =
            answer.filter(|s| error.is_null() && !s.is_empty() && s.len() <= 384 && call.active())
        {
            call.send(next(message));
        } else {
            call.send(Step::Denied);
        }
    });
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    // SAFETY: код выполняется на главном потоке в отдельном мире, без IPC страницы.
    unsafe {
        web.evaluateJavaScript_inFrame_inContentWorld_completionHandler(
            &code,
            None,
            &WKContentWorld::defaultClientWorld(mtm),
            Some(&done),
        );
    }
}

fn image_reply(image: &NSImage) -> Option<Step> {
    let tiff = image.TIFFRepresentation()?;
    let rep = NSBitmapImageRep::imageRepWithData(&tiff)?;
    let (w, h) = (rep.pixelsWide() as i64, rep.pixelsHigh() as i64);
    if w <= 0 || h <= 0 {
        return None;
    }
    // SAFETY: словарь свойств пуст и не содержит объектов неподходящего класса.
    let png = unsafe {
        rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new())?
    };
    if png.length() > 6 * 1024 * 1024 - 1024 {
        return None;
    }
    let data = png
        .base64EncodedStringWithOptions(NSDataBase64EncodingOptions(0))
        .to_string();
    let reply = json!({"content":[{"type":"image","mimeType":"image/png","data":data}]});
    Some(Step::CheckImage(reply, w, h))
}

fn snapshot(web: &WKWebView, call: Call) {
    let Some(mtm) = MainThreadMarker::new() else {
        return call.fail();
    };
    let done = RcBlock::new(move |image: *mut NSImage, error: *mut NSError| {
        // SAFETY: снимок принадлежит WebKit на время вызова блока.
        let result = unsafe { image.as_ref() }
            .filter(|_| error.is_null() && call.active())
            .and_then(image_reply);
        call.send(result.unwrap_or(Step::Denied));
    });
    // SAFETY: основной поток, только область текущего WebView.
    unsafe {
        let cfg = WKSnapshotConfiguration::new(mtm);
        cfg.setSnapshotWidth(Some(&NSNumber::new_f64(640.0)));
        web.takeSnapshotWithConfiguration_completionHandler(Some(&cfg), &done);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    fn profile() -> Profile {
        Profile {
            name: "tab-test".into(),
            store_id: uuid::Uuid::new_v4().simple().to_string(),
            proxy: crate::proxy::ProxySettings::parse("ssh://fixture.invalid:22").unwrap(),
            identity: None,
            user_agent: None,
        }
    }

    #[test]
    fn no_login_or_private_schemes() {
        assert_eq!(
            origin("https://example.org/news").as_deref(),
            Some("https://example.org")
        );
        for url in [
            "file:///tmp/fixture",
            "http://example.org",
            "data:text/html,example",
            "about:blank",
            "https://login.example.org",
            "https://example.org/sign-in",
            "https://example.org/oauth/authorize",
            "https://example.org/account",
            "https://example.org/safe?token=x",
            "https://example.org/safe#code=x",
            "https://example.org/%61uth",
            "https://example.org:443/login",
            "https://user@example.org",
            "https://localhost",
            "https://127.0.0.1",
            "https://claude.ai/new",
            "https://claude.com/cai/login/app-google-auth",
        ] {
            assert!(origin(url).is_none(), "{url}");
        }
    }

    #[test]
    fn only_three_typed_calls_for_the_exact_profile() {
        let p = profile();
        let encode = |name: &str, args: Value| {
            json!({"name":name, "arguments":args, "profile":p.name, "store_id":p.store_id})
                .to_string()
        };
        let verify = |name: &str, args| parse(encode(name, args).as_bytes(), &p);
        assert_eq!(verify("tab_view", json!({})), Some(Action::View));
        assert_eq!(
            verify("tab_scroll", json!({"dy":-100})),
            Some(Action::Scroll(-100))
        );
        assert_eq!(
            verify("tab_click", json!({"x":64,"y":1})),
            Some(Action::Click(64, 1))
        );
        for (name, args) in [
            ("tab_click", json!({"x":-1,"y":0})),
            ("tab_click", json!({"x":true,"y":0})),
            ("tab_click", json!({"x":"1","y":0})),
            ("tab_click", json!({"x":1,"y":0,"selector":"a"})),
            ("tab_scroll", json!({"dy":-2001})),
            ("tab_view", json!({"url":"https://example.org/"})),
            ("other", json!({})),
        ] {
            assert!(verify(name, args).is_none());
        }
        let mut other = profile();
        let line = encode("tab_view", json!({}));
        assert!(parse(line.as_bytes(), &other).is_none());
        other.store_id = p.store_id.clone();
        other.name = "another".to_owned();
        assert!(parse(line.as_bytes(), &other).is_none());
    }

    #[test]
    fn revocation_stops_pending_requests() {
        let alive = Arc::new(AtomicBool::new(true));
        let grant = Grant {
            tab: 1,
            origin: "https://example.org".into(),
            alive: alive.clone(),
            until: Instant::now() + TTL,
            shot: None,
        };
        drop(grant);
        assert!(!alive.load(Ordering::Acquire));
    }

    #[test]
    fn independent_local_access_socket_disappears_on_stop() {
        let dir =
            std::path::Path::new("/tmp").join(format!("mb-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let login = pair::Listener::named(&dir, "s", "browser.lock").unwrap();
        let view = pair::Listener::named(&dir, "v", "view.lock").unwrap();
        let p = profile();
        let mut client = UnixStream::connect(dir.join("v")).unwrap();
        writeln!(
            client,
            "{}",
            json!({"profile":p.name,"store_id":p.store_id,"name":"tab_view","arguments":{}})
        )
        .unwrap();
        let (peer, _) = view.socket.accept().unwrap();
        assert_eq!(
            parse(&pair::read_message(&peer).unwrap(), &p),
            Some(Action::View)
        );
        drop(view);
        assert!(!dir.join("v").exists());
        assert!(dir.join("s").exists());
        drop(login);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
