//! Local macOS runtime shared by the graphical client and terminal.
use crate::{desktop_tunnel, profile::Profile};
use serde_json::Value;
use sha2::Digest;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU16, Ordering},
};
use std::time::{Duration, Instant};

pub type Result<T> = std::result::Result<T, String>;
pub type Reporter =
    Arc<dyn Fn(&str, Option<u64>, Option<u64>, Option<&crate::mac_setup::Diagnostic>) + Send + Sync>;
const CMD_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
pub(crate) const VM: &str = "podman-machine-default";
const OFFLINE: &str = "Нет подтверждённого SSH-соединения. Прямой выход заблокирован.";
pub const WINDOW: &str = "Claude Desktop";

pub fn desktop_dir() -> Result<PathBuf> {
    let path = crate::browser::pair::directory().ok_or("Не найдена папка данных Desktop.")?;
    private(&path)?;
    Ok(path)
}

pub fn private(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|_| "Не удалось создать каталог данных.")?;
    let m = path
        .symlink_metadata()
        .map_err(|_| "Не удалось проверить каталог данных.")?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
        return Err("Нужен локальный каталог пользователя без символических ссылок.".into());
    }
    if m.mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| "Проверьте права на каталог данных.")?;
    }
    Ok(())
}

pub fn lock(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .map_err(|_| "Не удалось открыть блокировку.")?;
    if !crate::flock::try_exclusive(&f).unwrap_or(false) {
        return Err("Уже запущено другое окно или установка. Повторите попытку после завершения.".into());
    }
    Ok(f)
}

pub(crate) fn quiet(cmd: &mut Command) -> &mut Command {
    cmd.env("PATH", CMD_PATH)
        .env_remove("TZ")
        .env_remove(crate::ENV_IDENTITY);
    for (k, _) in std::env::vars_os() {
        let name = k.to_string_lossy().to_ascii_uppercase();
        if name.ends_with("_PROXY")
            || ["CONTAINER_", "PODMAN_", "DOCKER_"]
                .iter()
                .any(|p| name.starts_with(p))
        {
            cmd.env_remove(k);
        }
    }
    cmd
}

pub(crate) fn machine_info(bin: &Path) -> Result<Value> {
    let output = quiet(&mut Command::new(bin))
        .args(["machine", "inspect", VM])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "Podman недоступен.")?;
    let data: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    if !output.status.success() || data[0]["Name"] != VM || data[0]["Rootful"] != false {
        return Err(
            "Нужна машина podman-machine-default в режиме rootless. Существующие машины не изменены.".into(),
        );
    }
    Ok(data[0].clone())
}

pub(crate) fn podman_bin() -> Option<PathBuf> {
    CMD_PATH
        .split(':')
        .map(|d| Path::new(d).join("podman"))
        .find(|p| p.metadata().is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0))
}

struct Machine {
    bin: PathBuf,
    socket: PathBuf,
    arch: String,
}

impl Machine {
    fn command(&self) -> Result<Command> {
        let m = self
            .socket
            .symlink_metadata()
            .map_err(|_| "Сокет Podman недоступен.")?;
        if !self.socket.is_absolute() || !m.file_type().is_socket() || m.uid() != unsafe { libc::geteuid() } {
            return Err("Ожидался локальный сокет Podman текущего пользователя.".into());
        }
        let mut cmd = Command::new(&self.bin);
        quiet(&mut cmd)
            .arg("--url")
            .arg(format!("unix://{}", self.socket.display()));
        Ok(cmd)
    }

    fn start(ctx: &Context) -> Result<Self> {
        let bin = podman_bin().ok_or("Установите Podman для macOS.")?;
        let mut machine = machine_info(&bin)?;
        if machine["State"] == "stopped" {
            let r = quiet(&mut Command::new(&bin))
                .args(["machine", "start", VM])
                .stdin(Stdio::null())
                .output()
                .map_err(|_| "Не удалось запустить Podman.")?;
            if !r.status.success() {
                return Err(crate::mac_setup::start_error(ctx, &r));
            }
            machine = machine_info(&bin)?;
        }
        if machine["State"] != "running" {
            return Err("Дождитесь запуска Podman.".into());
        }
        let path = machine["ConnectionInfo"]["PodmanSocket"]["Path"]
            .as_str()
            .ok_or("Нет сокета Podman.")?;
        let mut vm = Self {
            bin,
            socket: path.into(),
            arch: String::new(),
        };
        let info = vm
            .command()?
            .args([
                "info",
                "--format",
                "{{.Host.OS}} {{.Host.Arch}} {{.Host.Security.Rootless}}",
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|_| "Podman не ответил.")?;
        let line = String::from_utf8_lossy(&info.stdout);
        vm.arch = match line.trim() {
            "linux arm64 true" if info.status.success() => "arm64",
            "linux amd64 true" if info.status.success() => "amd64",
            _ => return Err("Нужна машина Podman arm64 или amd64 в режиме rootless.".into()),
        }
        .into();
        Ok(vm)
    }
}

struct Lease {
    proc: Child,
    port: Arc<AtomicU16>,
    dead: Arc<AtomicBool>,
}

impl Lease {
    fn acquire(p: &Profile, cancelled: &AtomicBool) -> Result<Self> {
        if cancelled.load(Ordering::Acquire) {
            return Err(OFFLINE.into());
        }
        let mut child = crate::self_command()?
            .args(["--desktop-tunnel", &p.name, &p.store_id])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Не удалось запустить SSH-профиль.")?;
        let stdout = child.stdout.take().unwrap();
        let port = Arc::new(AtomicU16::new(0));
        let dead = Arc::new(AtomicBool::new(false));
        let lease = Self {
            proc: child,
            port: port.clone(),
            dead: dead.clone(),
        };
        std::thread::spawn(move || {
            for raw in BufReader::new(stdout).lines().map_while(std::result::Result::ok) {
                let Ok(v) = serde_json::from_str::<Value>(&raw) else {
                    break;
                };
                let value = match v["status"].as_str() {
                    Some("ready") => v["port"]
                        .as_u64()
                        .and_then(|n| u16::try_from(n).ok())
                        .unwrap_or(0),
                    Some("blocked") => 0,
                    _ => break,
                };
                port.store(value, Ordering::Release);
            }
            port.store(0, Ordering::Release);
            dead.store(true, Ordering::Release);
        });
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(75)
            && !lease.dead.load(Ordering::Acquire)
            && !cancelled.load(Ordering::Acquire)
        {
            if lease.port.load(Ordering::Acquire) != 0 {
                return Ok(lease);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(OFFLINE.into())
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        drop(self.proc.stdin.take());
        // EOF releases only our lease; the browser can still be sharing this SSH process.
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            if self.proc.try_wait().is_ok_and(|s| s.is_some()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

#[derive(Clone)]
pub struct Context {
    pub profile: Profile,
    machine: Option<Arc<Machine>>,
    lease: Arc<Mutex<Option<Lease>>>,
    reporter: Reporter,
    last: Arc<Mutex<Option<(String, Instant)>>>,
    cancelled: Arc<AtomicBool>,
}

impl Context {
    pub fn native(profile: Profile, reporter: Reporter) -> Result<Self> {
        Self::connect(profile, reporter, Arc::new(AtomicBool::new(false)))
    }

    pub fn desktop(profile: Profile, reporter: Reporter, setup: bool) -> Result<Self> {
        Self::desktop_session(profile, reporter, Arc::new(AtomicBool::new(false)), setup)
    }

    pub fn desktop_session(
        profile: Profile,
        reporter: Reporter,
        cancelled: Arc<AtomicBool>,
        setup: bool,
    ) -> Result<Self> {
        let mut ctx = Self::connect(profile, reporter, cancelled)?;
        if setup {
            crate::mac_setup::ensure(&ctx, crate::mac_setup::Target::Desktop)?;
        }
        ctx.status("Проверяю Podman…");
        ctx.machine = Some(Arc::new(Machine::start(&ctx)?));
        Ok(ctx)
    }

    fn connect(profile: Profile, reporter: Reporter, cancelled: Arc<AtomicBool>) -> Result<Self> {
        if !desktop_tunnel::unchanged(&profile) {
            return Err("Требуется действующий SSH-профиль.".into());
        }
        let ctx = Self {
            profile,
            machine: None,
            lease: Arc::new(Mutex::new(None)),
            reporter,
            last: Arc::new(Mutex::new(None)),
            cancelled,
        };
        ctx.reconnect()?;
        Ok(ctx)
    }
    pub fn reconnect(&self) -> Result<()> {
        self.status("Подключаюсь к SSH-профилю…");
        let conn = Lease::acquire(&self.profile, &self.cancelled)?;
        *self.lease.lock().unwrap() = Some(conn);
        self.check()
    }
    pub fn disconnect(&self) {
        let old = self.lease.lock().unwrap().take();
        drop(old);
    }
    pub fn port(&self) -> Result<u16> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(OFFLINE.into());
        }
        self.lease
            .lock()
            .unwrap()
            .as_ref()
            .filter(|s| !s.dead.load(Ordering::Acquire))
            .map(|s| s.port.load(Ordering::Acquire))
            .filter(|p| *p != 0)
            .ok_or_else(|| OFFLINE.into())
    }
    pub fn check(&self) -> Result<()> {
        self.port()?;
        if !desktop_tunnel::unchanged(&self.profile) {
            return Err("SSH-профиль изменён. Перезапустите клиент.".into());
        }
        Ok(())
    }
    fn desktop_machine(&self) -> Result<&Machine> {
        self.machine
            .as_deref()
            .ok_or_else(|| "Podman используется только для Claude Desktop.".into())
    }
    pub fn arch(&self) -> Result<&str> {
        Ok(&self.desktop_machine()?.arch)
    }
    pub fn podman(&self) -> Result<Command> {
        self.desktop_machine()?.command()
    }
    pub fn zone(&self) -> Result<String> {
        desktop_tunnel::choice(&self.profile)
            .map(|c| c.timezone)
            .ok_or("Проверьте часовой пояс профиля.".into())
    }
    pub fn uid(&self) -> Result<String> {
        Ok(uuid::Uuid::from_bytes(self.profile.store_identifier()?)
            .simple()
            .to_string())
    }
    pub fn status(&self, message: &str) {
        (self.reporter)(message, None, None, None);
    }
    pub(crate) fn setup_report(&self, message: &str, note: &crate::mac_setup::Diagnostic) {
        (self.reporter)(message, None, None, Some(note));
    }
    pub fn progress(&self, label: &str, current: u64, total: Option<u64>) {
        if label.is_empty() {
            return;
        }
        let mut last = self.last.lock().unwrap();
        if current > 0
            && Some(current) != total
            && last
                .as_ref()
                .is_some_and(|(l, t)| l == label && t.elapsed() < Duration::from_millis(180))
        {
            return;
        }
        *last = Some((label.to_owned(), Instant::now()));
        (self.reporter)(label, Some(current), total, None);
    }
    pub fn build(&self, dir: &Path, tag: &str) -> Result<()> {
        self.check()?;
        if !tag.starts_with("localhost/") || !dir.join("Containerfile").is_file() {
            return Err("Неизвестный образ Podman.".into());
        }
        let out = self
            .podman()?
            .current_dir(dir)
            .args([
                "build",
                "--network=none",
                "--pull=never",
                "--http-proxy=false",
                "-t",
                tag,
                "-f",
                "Containerfile",
                ".",
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|_| "Не удалось запустить сборку Podman.")?;
        if !out.status.success() {
            let step = String::from_utf8_lossy(&out.stdout)
                .lines()
                .rev()
                .find_map(|s| s.strip_prefix("STEP "))
                .and_then(|s| s.split_whitespace().next())
                .filter(|s| s.chars().all(|c| c.is_ascii_digit() || c == '/' || c == ':'))
                .unwrap_or("?")
                .to_owned();
            return Err(format!(
                "Сбой сборки Podman, шаг {step} код {}.",
                out.status.code().unwrap_or(-1)
            ));
        }
        self.check()
    }
    pub fn smoke_desktop(&self, _resources: &Path, candidate: &Path) -> Result<()> {
        crate::mac_session::smoke(self.clone(), candidate)
    }

    pub fn download(
        &self,
        url: &str,
        path: &Path,
        sha256: Option<&str>,
        size: Option<u64>,
        label: &str,
    ) -> Result<()> {
        use sha2::Sha256;
        let parsed = url::Url::parse(url).map_err(|_| "Недопустимый адрес.")?;
        if !valid_source(&parsed) || parsed.as_str() != url {
            return Err("Недопустимый адрес загрузки.".into());
        }
        let port = self.port()?;
        let proxy = ureq::Proxy::new(&format!("socks5h://127.0.0.1:{port}")).map_err(|_| OFFLINE)?;
        let agent = ureq::Agent::config_builder()
            .https_only(true)
            .proxy(Some(proxy))
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(600)))
            .timeout_connect(Some(Duration::from_secs(25)))
            .timeout_recv_response(Some(Duration::from_secs(45)))
            .timeout_per_read(Some(Duration::from_secs(25)))
            .build()
            .new_agent();
        let mut res = agent
            .get(url)
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-cache")
            .call()
            .map_err(|_| "Не удалось загрузить файл через SSH.")?;
        if res.status() != 200 {
            return Err(format!("Сервер загрузки вернул HTTP {}.", res.status().as_u16()));
        }
        let declared = res
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let total = size.or(declared);
        let cap = if sha256.is_some() {
            1024 * 1024 * 1024
        } else {
            16 * 1024 * 1024
        };
        if size.zip(declared).is_some_and(|(s, d)| s != d) || total.is_some_and(|n| n > cap) {
            return Err("Неверный размер загрузки.".into());
        }
        let mut temp = tempfile::NamedTempFile::new_in(path.parent().ok_or("Неверный путь.")?)
            .map_err(|_| "Не удалось создать файл загрузки.")?;
        let mut hash = Sha256::new();
        let mut reader = res.body_mut().as_reader();
        let mut data = vec![0; 128 * 1024];
        let mut count = 0u64;
        self.progress(label, 0, total);
        loop {
            if self.port()? != port {
                return Err(OFFLINE.into());
            }
            let n = reader
                .read(&mut data)
                .map_err(|_| "Загрузка через SSH прервана.")?;
            if n == 0 {
                break;
            }
            count += n as u64;
            if count > total.unwrap_or(cap) {
                return Err("Превышен ожидаемый размер файла.".into());
            }
            temp.write_all(&data[..n])
                .map_err(|_| "Проверьте свободное место на диске.")?;
            hash.update(&data[..n]);
            if Some(count) != total {
                self.progress(label, count, total);
            }
        }
        if count == 0
            || total.is_some_and(|n| n != count)
            || sha256.is_some_and(|s| format!("{:x}", hash.finalize()) != s)
        {
            return Err("Размер или SHA-256 файла не совпадает.".into());
        }
        self.check()?;
        temp.persist(path)
            .map_err(|_| "Не удалось сохранить файл загрузки.")?;
        self.progress(label, count, total);
        Ok(())
    }
}

fn valid_source(u: &url::Url) -> bool {
    u.scheme() == "https"
        && u.username().is_empty()
        && u.password().is_none()
        && u.port().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
        && matches!(
            u.host_str(),
            Some("downloads.claude.ai" | "raw.githubusercontent.com" | "deb.debian.org")
        )
        && u.path()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/+@.~_-".contains(&b))
}

pub fn browser_exe() -> Result<PathBuf> {
    let me = std::env::current_exe().map_err(|_| "Не найден minibrowser.")?;
    if me.file_name().is_some_and(|n| n == "minibrowser") {
        return Ok(me);
    }
    let saved = fs::read_to_string(desktop_dir()?.join("browser-path")).unwrap_or_default();
    for path in [
        PathBuf::from(saved),
        "/Applications/minibrowser.app/Contents/MacOS/minibrowser".into(),
    ] {
        if path.is_absolute() && path.ends_with("Contents/MacOS/minibrowser") && path.is_file() {
            return Ok(path);
        }
    }
    Err("Откройте клиент из панели «Приложения» в minibrowser.".into())
}

pub fn resources() -> Result<PathBuf> {
    // The original image pin and viewer are in the existing 0.x app bundle.
    if std::env::var_os("MINIBROWSER_HOME").is_some() {
        return Ok(desktop_dir()?.join("Applications/Claude US.app/Contents/Resources"));
    }
    Ok(dirs::home_dir()
        .ok_or("Нет домашнего каталога.")?
        .join("Applications/Claude US.app/Contents/Resources"))
}

fn window_bundle() -> Result<PathBuf> {
    let exe = browser_exe()?;
    let source = exe
        .parent()
        .and_then(Path::parent)
        .ok_or("Нет каталога программы.")?
        .join("Helpers")
        .join(format!("{WINDOW}.app"));
    let target = if std::env::var_os("MINIBROWSER_HOME").is_some() {
        desktop_dir()?.join("Applications")
    } else {
        dirs::home_dir()
            .ok_or("Нет домашнего каталога.")?
            .join("Applications")
    };
    fs::create_dir_all(&target).map_err(|_| "Нет доступа к Applications.")?;
    let dest = target.join(format!("{WINDOW}.app"));
    let _lock = lock(&desktop_dir()?.join("install-window.lock"))?;
    let verify = |bundle: &Path| {
        !bundle.is_symlink()
            && bundle.join("Contents/MacOS/ClaudeUS").is_file()
            && Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(bundle)
                .output()
                .is_ok_and(|r| r.status.success())
    };
    if !verify(&source) {
        return Err("Нужна полная сборка minibrowser.app с подписанной оболочкой Desktop.".into());
    }
    if dest.is_symlink() {
        return Err("Путь Desktop не должен быть ссылкой.".into());
    }
    let id = "Contents/MacOS/ClaudeUS";
    let same = verify(&dest)
        && fs::read(source.join(id))
            .is_ok_and(|expected| fs::read(dest.join(id)).is_ok_and(|b| b == expected));
    if !same {
        let tmp = tempfile::tempdir_in(&target).map_err(|_| "Не удалось подготовить Desktop.")?;
        let staged = tmp.path().join("ClaudeUS.app");
        if !Command::new("/usr/bin/ditto")
            .arg(&source)
            .arg(&staged)
            .output()
            .is_ok_and(|o| o.status.success())
            || !verify(&staged)
        {
            return Err("Не удалось проверить копию Desktop.".into());
        }
        if dest.exists() {
            if !verify(&dest)
                || !fs::read_to_string(dest.join("Contents/Info.plist"))
                    .is_ok_and(|s| s.contains("local.minibrowser.claude-us-desktop"))
            {
                return Err("Папка Desktop уже занята другим приложением.".into());
            }
            use std::os::unix::ffi::OsStrExt;
            let path = |p: &Path| {
                std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| "Неверный путь приложения.")
            };
            let (a, b) = (path(&staged)?, path(&dest)?);
            // SAFETY: both NUL-terminated paths remain live throughout the atomic swap.
            if unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) } != 0 {
                return Err("Не удалось обновить оболочку. Закройте Desktop.".into());
            }
        } else {
            fs::rename(staged, &dest).map_err(|_| "Не удалось установить Desktop.")?;
        }
    }
    crate::vault::write_private(
        &desktop_dir()?.join("browser-path"),
        exe.as_os_str().as_encoded_bytes(),
    )?;
    crate::vault::write_private(&desktop_dir()?.join("enabled"), b"")?;
    Ok(dest)
}

pub fn open_window(p: &Profile) -> Result<()> {
    let app = window_bundle()?;
    if !desktop_tunnel::unchanged(p) {
        return Err("SSH-профиль изменился.".into());
    }
    open_desktop_bundle(&app, &["--profile", &p.name, &p.store_id])
}

fn open_desktop_bundle(app: &Path, args: &[&str]) -> Result<()> {
    let mut open = Command::new("/usr/bin/open");
    if let Some(home) = std::env::var_os("MINIBROWSER_HOME") {
        let mut entry = std::ffi::OsString::from("MINIBROWSER_HOME=");
        entry.push(home);
        open.arg("--env").arg(entry);
    }
    let result = open
        .arg("-n")
        .arg(app)
        .arg("--args")
        .args(args)
        .output()
        .map_err(|_| "Не удалось открыть Desktop.")?;
    result
        .status
        .success()
        .then_some(())
        .ok_or("Не удалось открыть Desktop.".into())
}

pub fn install_desktop(ctx: &Context) -> Result<()> {
    crate::mac_desktop::install(ctx, &resources()?)?;
    window_bundle().map(|_| ())
}

pub fn handle(args: &[String]) -> Option<Result<i32>> {
    match args.first().map(String::as_str) {
        Some("--cli") => Some(crate::mac_cli::main(&args[1..])),
        Some("--create-command") => Some(crate::mac_cli::wrappers::create_from_args(&args[1..])),
        Some("--cli-network-probe") if args.len() == 1 => Some(crate::mac_cli::proxy::probe_direct()),
        Some("--desktop-mic-check") if args.len() == 1 => Some(crate::mac_view::mic_check().map(|_| 0)),
        Some("--desktop-backend") => Some(crate::mac_session::run(&args[1..]).map(|_| 0)),
        // The microphone usage description and grant belong to Claude Desktop only.
        Some("--desktop-window")
            if std::env::current_exe().is_ok_and(|exe| exe.ends_with("Contents/MacOS/minibrowser")) =>
        {
            Some(window_bundle().and_then(|app| {
                open_desktop_bundle(&app, &args.iter().map(String::as_str).collect::<Vec<_>>()).map(|_| 0)
            }))
        }
        Some("--desktop-window") => Some(crate::mac_view::run(&args[1..]).map(|_| 0)),
        Some("--desktop-install" | "--desktop-check-update") => Some((|| {
            if args.len() != 2 {
                return Err("Укажите имя SSH-профиля.".into());
            }
            let profile = Profile::load(args.get(1).ok_or("Укажите имя SSH-профиля.")?)?;
            if args[0] == "--desktop-check-update" {
                let ctx = Context::desktop(profile, terminal_reporter(), false)?;
                let active = crate::mac_desktop::resolve(&ctx, &resources()?)?
                    .map(|(_, v)| v)
                    .unwrap_or_default();
                let (version, _) = crate::mac_desktop::latest(&ctx, &active)?;
                println!(
                    "Claude Desktop · установлено {}, доступно {version}",
                    if active.is_empty() { "—" } else { &active }
                );
            } else {
                let ctx = Context::desktop(profile, terminal_reporter(), true)?;
                install_desktop(&ctx)?;
            }
            Ok(0)
        })()),
        Some("--desktop-tunnel" | "--desktop-profiles" | "--ssh-transport" | "--version" | "-V") => None,
        _ if std::env::current_exe().is_ok_and(|p| p.file_name().is_some_and(|n| n == "ClaudeUS")) => {
            Some(crate::mac_view::run(args).map(|_| 0))
        }
        _ => None,
    }
}

pub fn terminal_reporter() -> Reporter {
    Arc::new(|label, n, total, note| match (n, total) {
        (Some(n), Some(t)) if t != 0 => eprint!("\r{label} · {}%    ", n * 100 / t),
        (Some(n), _) => eprint!("\r{label} · {:.1} МиБ    ", n as f64 / 1048576.),
        _ => {
            if let Some(note) = note {
                eprintln!("\n{}", note.as_str());
            } else {
                eprintln!("\n{label}");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fixed_https_origins_for_installers() {
        for input in [
            "https://deb.debian.org/debian/pool/main/a/a/lib+ssl.deb",
            "https://downloads.claude.ai/claude-desktop/key.asc",
            "https://raw.githubusercontent.com/a/b",
        ] {
            assert!(valid_source(&url::Url::parse(input).unwrap()));
        }
        for input in [
            "http://downloads.claude.ai/key.asc",
            "https://deb.debian.org:8443/x",
            "https://guest@deb.debian.org/x",
            "https://deb.debian.org/x%2Fy",
            "https://deb.debian.org/x?u=1",
            "https://downloads.claude.ai.example.org/",
        ] {
            assert!(!valid_source(&url::Url::parse(input).unwrap()));
        }
    }
}
