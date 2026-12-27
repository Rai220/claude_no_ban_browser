//! SSH-туннель как прокси профиля.
//!
//! Браузер сам запускает `ssh -N -D 127.0.0.1:<порт>` и направляет WebKit в этот
//! локальный SOCKS5. Один туннель к одному серверу общий для всех окон: при старте
//! окно переиспользует уже поднятый туннель, последнее закрывшееся окно гасит ssh.
//!
//! Ключ: из хранилища браузера (vault_keys) — тогда ssh получает его во временном
//! файле 0600 только на время входа; иначе явно указанный файл; иначе из ~/.ssh/config — Host, чей HostName совпадает
//! с введённым адресом (или введено само имя Host), иначе ssh-agent и стандартные ключи.
//!
//! Обход VPN: с `interface` (например en0) ssh ходит к серверу через ProxyCommand,
//! которым служит сам minibrowser (`--ssh-transport`): сокет привязывается к
//! интерфейсу через IP_BOUND_IF, без запасного пути через VPN.

use crate::profile::base_dir;
#[cfg(windows)]
use crate::win::{is_ssh_process, kill_ssh};
use crate::proxy::ProxySettings;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
fn ssh_command() -> Command {
    Command::new("/usr/bin/ssh")
}

#[cfg(windows)]
fn ssh_command() -> Command {
    crate::win::ssh_command()
}
const START_TIMEOUT: Duration = Duration::from_secs(25);

// ---------------------------------------------------------------- ~/.ssh/config

/// Итоговые параметры подключения после разбора ~/.ssh/config.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Resolved {
    /// Что передаётся ssh: имя Host из конфига или адрес.
    pub dest: String,
    /// Имя Host из ~/.ssh/config, если найдено.
    pub alias: Option<String>,
    pub hostname: String,
    pub user: String,
    pub port: u16,
    /// Существующие файлы ключей, которые ssh попробует.
    pub keys: Vec<String>,
}

fn ssh_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".ssh")
}

/// Все конкретные (без * ? !) имена Host из ~/.ssh/config и его Include.
pub fn config_aliases() -> Vec<String> {
    fn walk(path: &Path, out: &mut Vec<String>, depth: u8) {
        let Ok(text) = fs::read_to_string(path) else { return };
        for line in text.lines() {
            let line = line.trim();
            let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
            let (Some(key), Some(val)) = (parts.next(), parts.next()) else { continue };
            match key.to_ascii_lowercase().as_str() {
                "host" => out.extend(
                    val.split_whitespace()
                        .filter(|h| !h.contains(['*', '?', '!']))
                        .map(str::to_string),
                ),
                "include" if depth < 4 => {
                    for inc in val.split_whitespace() {
                        let inc = inc.strip_prefix("~/").map_or_else(
                            || if inc.starts_with('/') { PathBuf::from(inc) } else { ssh_dir().join(inc) },
                            |r| dirs::home_dir().unwrap_or_default().join(r),
                        );
                        if let Some(dir) = inc.to_str().and_then(|s| s.strip_suffix("/*")) {
                            if let Ok(rd) = fs::read_dir(dir) {
                                let mut files: Vec<_> = rd.flatten().map(|e| e.path()).collect();
                                files.sort();
                                for f in files {
                                    walk(&f, out, depth + 1);
                                }
                            }
                        } else {
                            walk(&inc, out, depth + 1);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(&ssh_dir().join("config"), &mut out, 0);
    out.dedup();
    out
}

/// `ssh -G` — эффективная конфигурация для имени (учитывает Match, Include и т.д.).
fn ssh_g(args: &[String]) -> Option<Vec<(String, String)>> {
    let out = ssh_command().arg("-G").args(args).stderr(Stdio::null()).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.split_once(' ').map(|(k, v)| (k.to_string(), v.to_string())))
            .collect(),
    )
}

fn expand_tilde(p: &str) -> String {
    match p.strip_prefix("~/") {
        Some(r) => dirs::home_dir().unwrap_or_default().join(r).display().to_string(),
        None => p.to_string(),
    }
}

/// Определяет, как подключаться: подбирает Host из ~/.ssh/config и ключ.
pub fn resolve(p: &ProxySettings) -> Result<Resolved, String> {
    #[cfg(windows)]
    if !crate::win::ssh_path().is_file() {
        return Err("установите OpenSSH Client в дополнительных компонентах Windows".into());
    }
    let host = p.host.trim();
    let aliases = config_aliases();
    let alias = if aliases.iter().any(|a| a == host) {
        Some(host.to_string())
    } else {
        aliases.into_iter().find(|a| {
            ssh_g(std::slice::from_ref(a)).is_some_and(|cfg| {
                cfg.iter().any(|(k, v)| k == "hostname" && v.eq_ignore_ascii_case(host))
            })
        })
    };
    let dest = alias.clone().unwrap_or_else(|| host.to_string());
    let cfg = ssh_g(&connect_overrides(p, alias.is_some(), &dest, &explicit_keys(p)))
        .ok_or_else(|| format!("ssh не принимает адрес «{host}»"))?;
    let get = |k: &str| cfg.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
    let keys = match &p.key {
        _ if !p.vault_keys.is_empty() => p.vault_keys.iter().map(|k| format!("vault:{k}")).collect(),
        Some(k) => vec![k.clone()],
        None => cfg
            .iter()
            .filter(|(k, _)| k == "identityfile")
            .map(|(_, v)| expand_tilde(v))
            .filter(|v| Path::new(v).is_file())
            .collect(),
    };
    Ok(Resolved {
        hostname: get("hostname").unwrap_or_else(|| host.to_string()),
        user: get("user").unwrap_or_default(),
        port: get("port").and_then(|v| v.parse().ok()).unwrap_or(22),
        alias,
        dest,
        keys,
    })
}

/// Ключи, заданные в профиле явно. Для ключей из хранилища — их имена (для `ssh -G`
/// файлы не нужны; при запуске ssh вместо имён подставляются временные файлы).
fn explicit_keys(p: &ProxySettings) -> Vec<String> {
    if !p.vault_keys.is_empty() {
        p.vault_keys.clone()
    } else {
        p.key.iter().cloned().collect()
    }
}

/// Явные параметры профиля поверх ~/.ssh/config (в виде аргументов ssh).
fn connect_overrides(p: &ProxySettings, has_alias: bool, dest: &str, keys: &[String]) -> Vec<String> {
    let mut a = Vec::new();
    match (&p.user, has_alias) {
        (Some(u), _) => a.extend(["-l".into(), u.clone()]),
        // Голый IP без записи в конфиге — как правило, свежий сервер с root.
        (None, false) => a.extend(["-l".into(), "root".into()]),
        (None, true) => {}
    }
    if p.port != 0 {
        a.extend(["-p".into(), p.port.to_string()]);
    }
    for k in keys {
        a.extend(["-i".into(), k.clone()]);
    }
    if !keys.is_empty() {
        a.extend(["-o".into(), "IdentitiesOnly=yes".into()]);
    }
    a.push(dest.to_string());
    a
}

// ---------------------------------------------------------------- туннель

#[derive(Serialize, Deserialize)]
struct State {
    pid: i32,
    port: u16,
}

/// Туннель, которым пользуется этот процесс. Drop/[`Tunnel::release`] отпускает его;
/// если других пользователей нет — ssh останавливается.
pub struct Tunnel {
    pub port: u16,
    pub resolved: Resolved,
    settings: ProxySettings,
    id: String,
    users: Option<File>,
    child: Option<Child>,
}

fn tunnels_dir() -> PathBuf {
    base_dir().join("tunnels")
}

fn tunnel_id(p: &ProxySettings) -> String {
    // FNV-1a по параметрам подключения.
    let mut key = format!("{}|{:?}|{}|{:?}|{:?}", p.host, p.user, p.port, p.key, p.interface);
    if !p.vault_keys.is_empty() {
        key += &format!("|{:?}", p.vault_keys);
    }
    let mut h: u64 = 0xcbf29ce484222325;
    for b in key.bytes() {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

fn open_rw(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Глобальная (между процессами) блокировка операций с туннелем.
fn with_tunnel_lock<T>(id: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    fs::create_dir_all(tunnels_dir()).map_err(|e| e.to_string())?;
    let lock = open_rw(&tunnels_dir().join(format!("{id}.lock")))?;
    crate::flock::exclusive(&lock).map_err(|e| e.to_string())?;
    let r = f();
    let _ = crate::flock::unlock(&lock);
    Ok(r)
}

// Не задерживаем закрытие Desktop, если другой процесс ещё поднимает этот SSH.
fn with_connection_lock<T>(
    id: &str, cancelled: &dyn Fn() -> bool, f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let lock = open_rw(&tunnels_dir().join(format!("{id}.lock")))?;
    while !cancelled() {
        if crate::flock::try_exclusive(&lock).map_err(|e| e.to_string())? {
            return f();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("подключение отменено".into())
}

fn read_state(id: &str) -> Option<State> {
    serde_json::from_str(&fs::read_to_string(tunnels_dir().join(format!("{id}.json"))).ok()?).ok()
}

fn write_state(id: &str, s: &State) -> Result<(), String> {
    let data = serde_json::to_vec(s).map_err(|e| e.to_string())?;
    fs::write(tunnels_dir().join(format!("{id}.json")), data)
        .map_err(|e| format!("не удалось сохранить состояние SSH: {e}"))
}

#[cfg(unix)]
fn is_ssh_process(pid: i32) -> bool {
    if pid <= 0 || unsafe { libc::kill(pid, 0) } != 0 {
        return false;
    }
    Command::new("/bin/ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim().ends_with("ssh"))
}

#[cfg(unix)]
fn kill_ssh(pid: i32) {
    if is_ssh_process(pid) {
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
}

/// SOCKS5-рукопожатие на локальном порту: туннель жив и принимает соединения.
pub fn socks_alive(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let mut reply = [0u8; 2];
    s.write_all(&[5, 1, 0]).is_ok() && s.read_exact(&mut reply).is_ok() && reply == [5, 0]
}

fn free_port(preferred: Option<u16>) -> Result<u16, String> {
    if let Some(p) = preferred
        && TcpListener::bind(("127.0.0.1", p)).is_ok()
    {
        return Ok(p);
    }
    TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|e| format!("нет свободного локального порта: {e}"))
}

/// Последние строки stderr ssh — понятная причина отказа.
fn log_tail(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("Warning: Permanently added"))
        .collect();
    let tail = lines[lines.len().saturating_sub(3)..].join(" · ");
    if tail.is_empty() { "ssh завершился без объяснения".into() } else { tail }
}

impl Tunnel {
    /// Подключается к уже поднятому туннелю или поднимает новый.
    pub fn acquire(settings: &ProxySettings) -> Result<Tunnel, String> {
        Self::acquire_until(settings, &|| false)
    }

    pub fn acquire_until(settings: &ProxySettings, cancelled: &dyn Fn() -> bool) -> Result<Tunnel, String> {
        Self::acquire_inner(settings, cancelled, None)
    }

    /// Для проверки только что введённого ключа нужен отдельный вход по SSH.
    pub fn check_key(settings: &ProxySettings, key: &crate::vault::PastedKey) -> Result<Tunnel, String> {
        Self::acquire_inner(settings, &|| false, Some(key))
    }

    fn acquire_inner(
        settings: &ProxySettings, cancelled: &dyn Fn() -> bool, check_key: Option<&crate::vault::PastedKey>,
    ) -> Result<Tunnel, String> {
        let settings = settings.clone().normalized();
        settings.require()?;
        let resolved = resolve(&settings)?;
        let id = if check_key.is_some() {
            uuid::Uuid::new_v4().simple().to_string()
        } else {
            tunnel_id(&settings)
        };
        let mut t = Tunnel { port: 0, resolved, settings, id, users: None, child: None };
        fs::create_dir_all(tunnels_dir()).map_err(|e| e.to_string())?;
        let users = open_rw(&tunnels_dir().join(format!("{}.users", t.id)))?;
        with_connection_lock(&t.id.clone(), cancelled, || {
            t.connect_locked(cancelled, check_key)?;
            // Отмечаемся как пользователь туннеля — под той же блокировкой, чтобы
            // закрывающееся окно не погасило только что переиспользованный ssh.
            // Общая блокировка файла снимется ОС и при падении процесса.
            if let Err(e) = crate::flock::shared(&users) {
                t.cancel_start();
                return Err(e.to_string());
            }
            Ok(())
        })?;
        t.users = Some(users);
        Ok(t)
    }

    // Пока удерживаем блокировку запуска, этот новый дочерний процесс
    // не успели взять другие клиенты. Чужой переиспользуемый SSH не трогаем.
    fn cancel_start(&mut self) {
        if let Some(mut child) = self.child.take() {
            if read_state(&self.id).is_some_and(|s| s.pid == child.id() as i32) {
                let _ = fs::remove_file(tunnels_dir().join(format!("{}.json", self.id)));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Вызывается под глобальной блокировкой: переиспользовать или запустить ssh.
    fn connect_locked(
        &mut self, cancelled: &dyn Fn() -> bool, check_key: Option<&crate::vault::PastedKey>,
    ) -> Result<(), String> {
        let prev = read_state(&self.id);
        if let Some(s) = &prev
            && is_ssh_process(s.pid)
            && socks_alive(s.port)
        {
            self.port = s.port;
            return Ok(());
        }
        if let Some(s) = &prev {
            kill_ssh(s.pid); // завис или порт не отвечает
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let port = free_port(prev.map(|s| s.port))?;
        let log = tunnels_dir().join(format!("{}.log", self.id));
        // Ключи из хранилища — во временных файлах только до окончания входа.
        let vault_files = match check_key {
            Some(key) => key.temporary(&tunnels_dir(), &self.id)?,
            None => crate::vault::KeyFiles::for_ssh(&self.settings, &tunnels_dir(), &self.id)?,
        };
        let keys: Vec<String> = if vault_files.0.is_empty() {
            self.settings.key.iter().cloned().collect()
        } else {
            vault_files.0.iter().map(|p| p.display().to_string()).collect()
        };
        if cancelled() {
            return Err("подключение отменено".into());
        }
        let child = self.spawn_ssh(port, &log, &keys)?;
        let pid = child.id() as i32;
        self.child = Some(child);
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            if cancelled() || Instant::now() > deadline {
                self.cancel_start();
                return Err(if cancelled() { "подключение отменено".into() }
                           else { format!("SSH-туннель не поднялся за {} с: {}", START_TIMEOUT.as_secs(), log_tail(&log)) });
            }
            if let Some(c) = &mut self.child
                && let Ok(Some(_)) = c.try_wait()
            {
                self.child = None;
                return Err(format!("SSH-туннель не поднялся: {}", log_tail(&log)));
            }
            if socks_alive(port) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        if let Err(e) = write_state(&self.id, &State { pid, port }) {
            self.cancel_start();
            return Err(e);
        }
        self.port = port;
        Ok(())
    }

    fn spawn_ssh(&self, port: u16, log: &Path, keys: &[String]) -> Result<Child, String> {
        let p = &self.settings;
        let mut cmd = ssh_command();
        cmd.args(["-N", "-D", &format!("127.0.0.1:{port}")]);
        for o in [
            "ExitOnForwardFailure=yes",
            "BatchMode=yes", // никаких вопросов про пароль — только ключи
            "ConnectTimeout=10",
            "ServerAliveInterval=5",
            "ServerAliveCountMax=2",
            "StrictHostKeyChecking=accept-new",
            "ControlMaster=no",
            "ControlPath=none",
        ] {
            cmd.args(["-o", o]);
        }
        if let Some(iface) = &p.interface {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let exe = exe.display().to_string();
            if exe.contains(['"', '\'', '%', '\\']) {
                return Err("путь к программе содержит недопустимые символы".into());
            }
            cmd.args(["-o", "ProxyJump=none", "-o"]);
            cmd.arg(format!("ProxyCommand=\"{exe}\" --ssh-transport %h %p {iface}"));
        }
        cmd.args(connect_overrides(p, self.resolved.alias.is_some(), &self.resolved.dest, keys));
        let log_file = File::create(log).map_err(|e| e.to_string())?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log_file)
            .env_remove(crate::ENV_IDENTITY)
            .env_remove("TZ");
        // Отдельная группа процессов: Ctrl+C в терминале не роняет общий туннель.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        cmd.spawn().map_err(|e| format!("не удалось запустить ssh: {e}"))
    }

    /// Проверяет туннель; если ssh упал или порт не отвечает — поднимает заново.
    /// Возвращает текущий порт (может измениться после перезапуска).
    pub fn ensure(&mut self) -> Result<u16, String> {
        self.ensure_until(&|| false)
    }

    /// PID позволяет заметить смену SSH даже при повторном использовании порта.
    pub fn active_pid(&mut self) -> Option<i32> {
        if let Some(c) = &mut self.child {
            let _ = c.try_wait(); // не оставлять зомби
        }
        let state = read_state(&self.id)?;
        (state.port == self.port && is_ssh_process(state.pid) && socks_alive(state.port))
            .then_some(state.pid)
    }

    pub fn ensure_until(&mut self, cancelled: &dyn Fn() -> bool) -> Result<u16, String> {
        if self.active_pid().is_none() {
            with_connection_lock(&self.id.clone(), cancelled, || self.connect_locked(cancelled, None))?;
        }
        Ok(self.port)
    }

    /// Отпускает туннель; ssh останавливается, если им больше никто не пользуется.
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        let Some(users) = self.users.take() else { return };
        let id = self.id.clone();
        let _ = with_tunnel_lock(&id, || {
            let _ = crate::flock::unlock(&users);
            if crate::flock::try_exclusive(&users).unwrap_or(false) {
                if let Some(s) = read_state(&id) {
                    kill_ssh(s.pid);
                }
                let _ = fs::remove_file(tunnels_dir().join(format!("{id}.json")));
                let _ = crate::flock::unlock(&users);
            }
        });
        if let Some(mut c) = self.child.take() {
            let _ = c.try_wait();
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Гасит туннели, которыми никто не пользуется (окна упали и не успели их закрыть).
pub fn cleanup_orphans() {
    let Ok(rd) = fs::read_dir(tunnels_dir()) else { return };
    for e in rd.flatten() {
        let path = e.path();
        if path.extension().is_some_and(|x| x == "key") {
            // Ключ, оставшийся после падения: живёт только под блокировкой туннеля.
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            let id = name.split('.').next().unwrap_or_default().to_string();
            let _ = with_tunnel_lock(&id, || fs::remove_file(&path));
            continue;
        }
        if path.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()).map(str::to_string) else { continue };
        let _ = with_tunnel_lock(&id, || {
            let Ok(users) = open_rw(&tunnels_dir().join(format!("{id}.users"))) else { return };
            if crate::flock::try_exclusive(&users).unwrap_or(false) {
                if let Some(s) = read_state(&id) {
                    kill_ssh(s.pid);
                }
                let _ = fs::remove_file(&path);
                let _ = crate::flock::unlock(&users);
            }
        });
    }
}

// ---------------------------------------------------------------- транспорт через интерфейс

/// Режим ProxyCommand: TCP до host:port строго через указанный интерфейс,
/// данные — между stdin/stdout и сокетом.
pub fn run_transport(host: &str, port: &str, iface: &str) -> ! {
    let fail = |msg: String| -> ! {
        eprintln!("minibrowser transport: {msg}");
        std::process::exit(1)
    };
    let port: u16 = port.parse().unwrap_or_else(|_| fail(format!("неверный порт {port}")));
    let stream = connect_bound(host, port, iface).unwrap_or_else(|e| fail(e));
    let mut up = stream.try_clone().unwrap_or_else(|e| fail(e.to_string()));
    let mut down = stream;
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut up);
        let _ = up.shutdown(std::net::Shutdown::Write);
    });
    // stdout в Rust буферизуется по строкам. В SSH после приветствия идут
    // двоичные пакеты, и сервер не пришлёт следующий, пока клиент не ответит.
    let mut out = std::io::stdout().lock();
    let mut buf = [0; 32 * 1024];
    loop {
        let n = match down.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if out.write_all(&buf[..n]).and_then(|_| out.flush()).is_err() {
            break;
        }
    }
    std::process::exit(0)
}

#[cfg(target_os = "macos")]
fn connect_bound(host: &str, port: u16, iface: &str) -> Result<TcpStream, String> {
    use std::net::ToSocketAddrs;
    use std::os::fd::FromRawFd;
    let c_iface = std::ffi::CString::new(iface).map_err(|e| e.to_string())?;
    let index = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
    if index == 0 {
        return Err(format!("интерфейс {iface} не найден"));
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("не удалось разрешить {host}: {e}"))?
        .collect();
    let mut last = format!("нет адресов для {host}");
    for addr in addrs {
        let (domain, level, opt) = match addr {
            SocketAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_IP, 25), // IP_BOUND_IF
            SocketAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_IPV6, 125), // IPV6_BOUND_IF
        };
        let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            last = std::io::Error::last_os_error().to_string();
            continue;
        }
        let idx = index as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(fd, level, opt, &idx as *const _ as *const libc::c_void, size_of::<libc::c_int>() as libc::socklen_t)
        };
        if rc != 0 {
            last = format!("привязка к {iface}: {}", std::io::Error::last_os_error());
            unsafe { libc::close(fd) };
            continue;
        }
        // Сокет уже привязан к интерфейсу; дальше — обычный std::net с таймаутом.
        let sock = unsafe { std::net::TcpStream::from_raw_fd(fd) };
        match connect_with_timeout(&sock, &addr) {
            Ok(()) => return Ok(sock),
            Err(e) => last = format!("{addr} через {iface}: {e}"),
        }
    }
    Err(last)
}

#[cfg(target_os = "macos")]
fn connect_with_timeout(sock: &TcpStream, addr: &SocketAddr) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    let (storage, len) = sockaddr_of(addr);
    let rc = unsafe { libc::connect(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(target_os = "macos")]
fn sockaddr_of(addr: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            let sin = libc::sockaddr_in {
                sin_len: size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: a.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) },
                sin_zero: [0; 8],
            };
            unsafe { std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in, sin) };
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_len: size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: a.flowinfo(),
                sin6_addr: libc::in6_addr { s6_addr: a.ip().octets() },
                sin6_scope_id: a.scope_id(),
            };
            unsafe { std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in6, sin6) };
            size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

#[cfg(not(target_os = "macos"))]
fn connect_bound(_host: &str, _port: u16, _iface: &str) -> Result<TcpStream, String> {
    Err("привязка к интерфейсу доступна только в macOS".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overrides_for_bare_ip_default_to_root() {
        let p = ProxySettings::parse("ssh://203.0.113.7").unwrap();
        assert_eq!(connect_overrides(&p, false, "203.0.113.7", &[]), ["-l", "root", "203.0.113.7"]);
        assert_eq!(connect_overrides(&p, true, "alias", &[]), ["alias"]);
        let p = ProxySettings::parse("ssh://admin@203.0.113.7:2222").unwrap();
        assert_eq!(connect_overrides(&p, false, "203.0.113.7", &[]), ["-l", "admin", "-p", "2222", "203.0.113.7"]);
    }

    #[test]
    fn tunnel_id_depends_on_settings() {
        let a = ProxySettings::parse("ssh://h:22").unwrap();
        let b = ProxySettings::parse("ssh://h:2222").unwrap();
        assert_ne!(tunnel_id(&a), tunnel_id(&b));
        assert_eq!(tunnel_id(&a), tunnel_id(&a.clone()));
    }

    /// Локальная проверка подбора Host/ключа по ~/.ssh/config: `cargo test -- --ignored resolve_local`.
    #[test]
    #[ignore]
    fn resolve_local() {
        let host = std::env::var("MB_RESOLVE").unwrap_or_else(|_| "localhost".into());
        let r = resolve(&ProxySettings::parse(&format!("ssh://{host}")).unwrap()).unwrap();
        println!("alias={:?} dest={} {}@{}:{} keys={}", r.alias, r.dest, r.user, r.hostname, r.port, r.keys.len());
    }
}

#[cfg(test)]
mod live {
    /// Живой туннель: `MB_SSH=ssh://сервер cargo test -- --ignored live_tunnel`.
    #[test]
    #[ignore]
    fn live_tunnel() {
        let url = std::env::var("MB_SSH").expect("MB_SSH");
        let mut p = crate::proxy::ProxySettings::parse(&url).unwrap();
        p.interface = std::env::var("MB_VIA").ok();
        let dir = std::env::temp_dir().join(format!("mb-live-{}", std::process::id()));
        unsafe { std::env::set_var("MINIBROWSER_HOME", &dir) };
        let t = super::Tunnel::acquire(&p).unwrap_or_else(|e| panic!("acquire: {e}"));
        println!("туннель на 127.0.0.1:{}", t.port);
        let info = crate::geoip::lookup(&crate::proxy::ProxySettings::local_socks(t.port)).unwrap();
        println!("внешний IP {} страна {}", info.ip, info.country);
        let pid = super::read_state(&super::tunnel_id(&p.clone().normalized())).unwrap().pid;
        t.release();
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(!super::is_ssh_process(pid), "ssh должен быть остановлен после release");
        println!("после release ssh остановлен");
        let _ = std::fs::remove_dir_all(dir);
    }
}
