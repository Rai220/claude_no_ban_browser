//! Only fixed templates, numbers and recognized fragments may leave this
//! module. Even the last line of an OCI error can contain a signed blob URL.
use crate::apps::Context;
use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Output};

pub(crate) struct Diagnostic(String);
impl Diagnostic {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Step {
    Packages,
    Init,
    Start,
}

impl Step {
    fn code(self) -> &'static str {
        match self {
            Self::Init => "podman-init",
            Self::Start => "podman-start",
            Self::Packages => "brew-install",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Init => "Подготовка образа машины Podman через SSH…",
            Self::Start => "Запускаю машину Podman…",
            Self::Packages => "Загрузка пакетов Homebrew через SSH…",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Self::Init => "Не удалось создать машину Podman",
            Self::Start => "Не удалось запустить машину Podman",
            Self::Packages => "Не удалось установить пакеты Homebrew",
        }
    }

    pub fn done(self, ctx: &Context, bytes: u64) {
        let label = if self == Self::Init {
            "Машина Podman создана."
        } else {
            "Пакеты Homebrew установлены."
        };
        ctx.setup_report(
            label,
            &Diagnostic(format!("stage={} exit=0 received_bytes={bytes}", self.code())),
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Cause {
    Ssh,
    Timeout,
    Disk,
    Virtualization,
    Access,
    Registry,
    Tls,
    Proxy,
    Sandbox,
    Conflict,
    Version,
    Other,
}

impl Cause {
    fn description(self) -> (&'static str, &'static str) {
        match self {
            Self::Ssh => (
                "ssh-unavailable",
                "Потеряно подтверждённое соединение SSH. Проверьте профиль и повторите установку.",
            ),
            Self::Timeout => (
                "network-timeout",
                "Истекло время ожидания данных. Проверьте стабильность SSH и повторите установку.",
            ),
            Self::Disk => (
                "disk-space",
                "Недостаточно места или исчерпана дисковая квота. Проверьте свободное место на Mac.",
            ),
            Self::Virtualization => (
                "virtualization",
                "Ошибка виртуализации. Проверьте доступность гипервизора и ограничения macOS.",
            ),
            Self::Access => (
                "access",
                "Система отказала в доступе. Проверьте разрешения и ограничения macOS.",
            ),
            Self::Registry => (
                "registry",
                "Не удалось получить образ из реестра. Проверьте доступность реестра через SSH.",
            ),
            Self::Tls => (
                "tls",
                "Не удалось проверить защищённое соединение. Проверьте дату и сертификаты Mac.",
            ),
            Self::Proxy => (
                "proxy",
                "Не удалось подключиться к серверу через прокси SSH-профиля.",
            ),
            Self::Sandbox => (
                "sandbox",
                "Не удалось запустить установку в сетевой песочнице macOS. Прямой запуск запрещён.",
            ),
            Self::Conflict => (
                "conflict",
                "Podman сообщает о существующей машине или файле. Проверьте список машин, не удаляя их.",
            ),
            Self::Version => (
                "unsupported-option",
                "Установленная версия не поддерживает параметр команды. Проверьте версию Podman.",
            ),
            Self::Other => ("unknown", "Скопируйте диагностику из журнала установки."),
        }
    }
}

// More specific causes take priority over the surrounding transport error.
// Never copy unmatched text, paths, arguments, hostnames or query strings.
const PATTERNS: &[(Cause, &[&str])] = &[
    (
        Cause::Disk,
        &[
            "no space left on device",
            "disk quota exceeded",
            "not enough disk space",
            "insufficient disk space",
            "insufficient free space",
            "enospc",
        ],
    ),
    (
        Cause::Virtualization,
        &[
            "virtualization is not supported",
            "virtualization not supported",
            "virtualization is disabled",
            "virtualization framework",
            "vzerrordomain",
            "hv_error",
            "hypervisor",
            "hv_support",
        ],
    ),
    (
        Cause::Sandbox,
        &["sandbox-exec:", "sandbox_apply", "sandbox_init"],
    ),
    (
        Cause::Timeout,
        &[
            "i/o timeout",
            "timed out",
            "context deadline exceeded",
            "tls handshake timeout",
            "timeout awaiting response headers",
            "client.timeout exceeded",
            "operation timeout",
            "timeout was reached",
        ],
    ),
    (
        Cause::Tls,
        &[
            "certificate signed by unknown authority",
            "certificate has expired",
            "x509:",
            "certificate verify failed",
            "tls: failed to verify certificate",
        ],
    ),
    (
        Cause::Conflict,
        &["already exists", "already in use", "file exists"],
    ),
    (
        Cause::Version,
        &["unknown flag", "unknown shorthand flag", "unrecognized option"],
    ),
    (
        Cause::Access,
        &[
            "permission denied",
            "operation not permitted",
            "read-only file system",
        ],
    ),
    (
        Cause::Proxy,
        &[
            "tunnel unavailable",
            "proxyconnect tcp",
            "connection refused",
            "connection reset by peer",
            "broken pipe",
            "no such host",
            "network is unreachable",
            "unexpected eof",
            "no route to host",
            "could not resolve host",
            "502 bad gateway",
        ],
    ),
    (
        Cause::Registry,
        &[
            "manifest unknown",
            "manifest invalid",
            "fetching manifest",
            "pinging container registry",
            "reading manifest",
            "copying blob",
            "reading blob",
            "pulling image",
            "unauthorized",
            "toomanyrequests",
            "too many requests",
            "403 forbidden",
            "503 service unavailable",
            "504 gateway timeout",
        ],
    ),
    (
        Cause::Other,
        &[
            "decompressing",
            "decompression failed",
            "invalid checksum",
            "checksum mismatch",
            "exit status 1",
            "unable to get free machine port",
            "invalid argument",
            "no such file or directory",
            "failed to start",
            "unsupported format",
            "invalid configuration",
            "cannot allocate memory",
        ],
    ),
];

fn evidence(raw: &[u8]) -> (Cause, String) {
    let lower = String::from_utf8_lossy(raw).to_ascii_lowercase();
    let mut parts = vec![];
    let mut cause = Cause::Other;
    for &(class, phrases) in PATTERNS {
        for &phrase in phrases {
            if let Some(offset) = lower.find(phrase) {
                if parts.is_empty() {
                    cause = class;
                }
                parts.push((offset, phrase));
            }
        }
    }
    parts.sort_unstable();
    let detail = parts
        .iter()
        .map(|(_, s)| *s)
        .take(8)
        .collect::<Vec<_>>()
        .join(" / ");
    (cause, detail)
}

pub(super) fn cause(stderr: &[u8]) -> Cause {
    evidence(stderr).0
}

pub(super) fn report(
    ctx: &Context,
    step: Step,
    status: Option<ExitStatus>,
    stderr: &[u8],
    forced: Option<Cause>,
    bytes: u64,
) -> String {
    let (observed, detail) = evidence(stderr);
    let cause = forced.unwrap_or(observed);
    let (code, help) = cause.description();
    let exit = match status {
        Some(s) => s
            .code()
            .map(|n| n.to_string())
            .unwrap_or_else(|| format!("signal-{}", s.signal().unwrap_or(0))),
        None => "spawn".into(),
    };
    let mut message = format!("{} ({exit}). {help}", step.action());
    let mut line = format!(
        "stage={} cause={code} exit={exit} received_bytes={bytes}",
        step.code()
    );
    if !detail.is_empty() {
        message.push_str(&format!(" [{detail}]"));
        line.push_str(&format!(" detail={detail}"));
    }
    ctx.setup_report(&message, &Diagnostic(line));
    message
}

pub(crate) fn start_error(ctx: &Context, out: &Output) -> String {
    report(ctx, Step::Start, Some(out.status), &out.stderr, None, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_causes_without_printing_user_data() {
        for (reason, cause) in [
            ("Error: fetching manifest: TLS handshake timeout", Cause::Timeout),
            ("failed to start: VZErrorDomain Code=1", Cause::Virtualization),
            ("copying blob: no space left on device", Cause::Disk),
            ("unknown flag: --something", Cause::Version),
            ("pinging container registry: Tunnel unavailable", Cause::Proxy),
            ("sandbox-exec: operation not permitted", Cause::Sandbox),
            ("Error: x509: certificate has expired", Cause::Tls),
            ("manifest unknown", Cause::Registry),
            ("misc diagnostic", Cause::Other),
        ] {
            let raw = format!(
                "\x1b[31m/Users/private/.ssh/key https://name:pass@example.org/path?signature=secret 192.0.2.4\nAuthorization: Bearer token123\r\n{reason}"
            );
            let (kind, detail) = evidence(raw.as_bytes());
            assert_eq!(kind, cause);
            assert_eq!(detail, evidence(reason.as_bytes()).1);
            assert!(!detail.contains(['\n', '\r', '\x1b']));
            assert_eq!(detail.is_empty(), cause == Cause::Other);
        }
    }
}
