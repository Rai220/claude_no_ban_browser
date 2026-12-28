//! minibrowser for macOS. The same signed program handles the browser, terminal
//! and graphical client. Claude Code runs natively, Desktop uses a Linux guest.

#[cfg(not(target_os = "macos"))]
compile_error!("minibrowser requires macOS 14 or newer");

mod apps;
mod guest;
mod mac_audio;
mod mac_build;
mod mac_companion;
mod mac_viewer;
mod mac_cli;
mod mac_desktop;
mod mac_session;
mod mac_setup;
mod mac_view;
mod mac_tools;
mod browser;
mod desktop;
mod desktop_tunnel;
mod flock;
mod geoip;
mod macos;
mod identity;
mod key_picker;
mod launcher;
mod menu;
mod passwords;
mod profile;
mod proxy;
mod ssh_keygen;
mod tunnel;
mod vault;

use identity::Identity;
use profile::Profile;
use proxy::ProxySettings;

/// Маркер того, что процесс уже перезапущен с языковыми настройками профиля.
pub const ENV_IDENTITY: &str = "MINIBROWSER_IDENTITY_APPLIED";

pub fn js(v: impl serde::Serialize) -> String {
    serde_json::to_string(&v).unwrap_or_else(|_| "null".into())
}

fn self_command() -> Result<std::process::Command, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(exe);
    if std::env::var_os(ENV_IDENTITY).is_some() {
        // Языки и пояс текущего профиля не должны достаться другому процессу.
        cmd.env_remove(ENV_IDENTITY).env_remove("TZ");
    }
    Ok(cmd)
}

/// Открывает профиль в отдельном процессе.
pub fn spawn_profile(name: &str) -> Result<(), String> {
    self_command()?
        .arg("--profile")
        .arg(name)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("не удалось запустить профиль: {e}"))
}

/// Открывает экран выбора профилей.
pub fn spawn_launcher() -> Result<(), String> {
    self_command()?
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("не удалось открыть список профилей: {e}"))
}

struct Args {
    profile: Option<String>,
    proxy: Option<String>,
    preset: Option<String>,
    ssh_key: Option<String>,
    via: Option<String>,
    url: Option<String>,
}

const HELP: &str = "\
minibrowser                       экран выбора профиля
minibrowser --profile ИМЯ [URL]   сразу открыть профиль
minibrowser --profile ИМЯ --proxy URL [--preset КОД]
                                  создать профиль (или сменить его прокси/страну)
minibrowser --list-profiles | --list-presets | --version
minibrowser --cli ИМЯ [--project ПУТЬ] [--] [параметры Claude Code для macOS]
minibrowser --create-command ИМЯ [КОМАНДА]  создать команду в ~/.local/bin
minibrowser --desktop-window       открыть окно выбора SSH-профиля
minibrowser --desktop-install ИМЯ  установить или обновить Desktop через SSH
minibrowser --desktop-check-update ИМЯ   проверить версию Desktop через SSH
minibrowser --desktop-profiles     список SSH-профилей для CLI и Desktop (JSON)
minibrowser --desktop-tunnel ИМЯ STORE_ID
                                  держать туннель до закрытия stdin (статус в stdout)

  --proxy   ssh://[user@]сервер[:порт] — браузер сам поднимет SSH-туннель
            (ключ — из ~/.ssh/config/ssh-agent), или socks5://хост:порт, http://хост:порт
  --ssh-key путь к ключу SSH (иначе подбирается автоматически)
  --via     интерфейс для соединения с SSH-сервером (только macOS, напр. en0)
  --preset  страна/языки/пояс/гео из пресета: US, AE, GB, DE, …";

fn parse_args() -> Result<Args, String> {
    let mut args = Args { profile: None, proxy: None, preset: None, ssh_key: None, via: None, url: None };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--profile" | "-p" => args.profile = Some(it.next().ok_or("--profile: нужно имя")?),
            "--proxy" => args.proxy = Some(it.next().ok_or("--proxy: нужен адрес")?),
            "--preset" => args.preset = Some(it.next().ok_or("--preset: нужен код страны")?),
            "--ssh-key" => args.ssh_key = Some(it.next().ok_or("--ssh-key: нужен путь")?),
            "--via" => args.via = Some(it.next().ok_or("--via: нужен интерфейс, напр. en0")?),
            "--list-profiles" => {
                for (name, p) in Profile::list() {
                    match p {
                        Ok(p) => {
                            let id = p.identity.map(|i| i.summary()).unwrap_or_else(|| "без подмены".into());
                            println!("{name:<16} {:<28} {id}", p.proxy.display());
                        }
                        Err(e) => println!("{name:<16} ошибка: {e}"),
                    }
                }
                std::process::exit(0);
            }
            "--list-presets" => {
                for (name, p) in identity::presets() {
                    println!("{:<4} {name:<28} {}", p.country, p.summary());
                }
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("minibrowser {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "-h" | "--help" => {
                println!("{HELP}");
                std::process::exit(0);
            }
            // Аргументы NSUserDefaults, которые мы сами добавляем при перезапуске.
            _ if a.starts_with("-Apple") || a.starts_with("-NS") => {
                it.next();
            }
            _ if a.starts_with('-') => return Err(format!("неизвестный параметр {a}\n\n{HELP}")),
            _ => args.url = Some(browser::normalize_input(&a)),
        }
    }
    Ok(args)
}

fn preset_by_code(code: &str) -> Result<Identity, String> {
    identity::presets()
        .into_iter()
        .find(|(_, p)| p.country.eq_ignore_ascii_case(code))
        .map(|(_, p)| p)
        .ok_or_else(|| format!("нет пресета «{code}», см. --list-presets"))
}

fn load_profile(name: &str, args: &Args) -> Result<Profile, String> {
    profile::validate_name(name)?;
    let proxy = args
        .proxy
        .as_deref()
        .map(ProxySettings::parse)
        .transpose()?
        .map(|mut p| {
            if p.is_ssh() {
                p.key = args.ssh_key.clone().or(p.key);
                p.interface = args.via.clone().or(p.interface);
            }
            p.normalized()
        });
    let preset = args.preset.as_deref().map(preset_by_code).transpose()?;
    if !Profile::exists(name) {
        let proxy = proxy.ok_or_else(|| {
            format!("профиль «{name}» не найден; создайте его: --profile {name} --proxy socks5://хост:порт [--preset US]")
        })?;
        return Profile::create(name, proxy, preset);
    }
    let mut prof = Profile::load(name)?;
    if proxy.is_some() || preset.is_some() {
        prof.check_storage()?;
        if let Some(p) = proxy {
            prof.proxy = p;
        }
        if preset.is_some() {
            prof.identity = preset;
        }
        prof.save()?;
    }
    Ok(prof)
}

fn main() {
    let raw: Vec<String> = std::env::args().collect();
    if let Some(result) = apps::handle(&raw[1..]) {
        match result {
            Ok(code) => std::process::exit(code),
            Err(message) => {
                eprintln!("{message}");
                std::process::exit(1);
            }
        }
    }
    let fail = |code: i32| {
        move |e: String| -> ! {
            eprintln!("ошибка: {e}");
            std::process::exit(code)
        }
    };
    if desktop_tunnel::handle(&raw[1..]) {
        return;
    }
    // Режим ProxyCommand для ssh: соединение с сервером через заданный интерфейс.
    if raw.get(1).map(String::as_str) == Some("--ssh-transport") && raw.len() == 5 {
        tunnel::run_transport(&raw[2], &raw[3], &raw[4]);
    }
    let args = parse_args().unwrap_or_else(|e| fail(2)(e));
    let Some(name) = args.profile.clone() else {
        if args.proxy.is_some() || args.preset.is_some() || args.url.is_some() {
            fail(2)("укажите профиль: --profile ИМЯ".into());
        }
        launcher::run();
    };
    let profile = load_profile(&name, &args).unwrap_or_else(|e| fail(1)(e));
    profile.validate().unwrap_or_else(|e| fail(1)(e));
    browser::reexec_with_identity(&profile, &args.url);
    if let Err(e) = browser::run(profile, args.url) {
        fail(1)(e);
    }
}
