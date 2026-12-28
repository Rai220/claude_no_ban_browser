//! Блокировки файлов через flock(2).
//!
//! Блокировка принадлежит открытому файлу (а не процессу), конфликтует даже между
//! двумя открытиями в одном процессе и снимается ОС при закрытии файла или падении
//! процесса. Свой тонкий слой вместо File::lock из std — чтобы семантика не зависела
//! от версии Rust.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

fn flock(f: &File, op: libc::c_int) -> io::Result<()> {
    loop {
        if unsafe { libc::flock(f.as_raw_fd(), op) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Попытка захвата без ожидания: Ok(false) — занято другим.
fn try_op(f: &File, op: libc::c_int) -> io::Result<bool> {
    match flock(f, op | libc::LOCK_NB) {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::EWOULDBLOCK) => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn try_exclusive(f: &File) -> io::Result<bool> {
    try_op(f, libc::LOCK_EX)
}

pub fn exclusive(f: &File) -> io::Result<()> {
    flock(f, libc::LOCK_EX)
}

pub fn shared(f: &File) -> io::Result<()> {
    flock(f, libc::LOCK_SH)
}

pub fn unlock(f: &File) -> io::Result<()> {
    flock(f, libc::LOCK_UN)
}

/// Для тестов: условие станет истинным в течение секунды. Нужен потому, что
/// параллельные тесты запускают процессы (sw_vers и т.п.): между fork и exec
/// дочерний процесс кратко держит копии дескрипторов, а с ними и блокировки.
#[cfg(test)]
pub fn eventually(mut cond: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        if cond() {
            return true;
        }
        if std::time::Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicts_within_one_process_and_releases_on_close() {
        let path = std::env::temp_dir().join(format!("mb-flock-{}", std::process::id()));
        let a = File::create(&path).unwrap();
        let b = File::open(&path).unwrap();
        assert!(eventually(|| try_exclusive(&a).unwrap()));
        assert!(
            !try_exclusive(&b).unwrap(),
            "второе открытие должно конфликтовать"
        );
        drop(a);
        assert!(
            eventually(|| try_exclusive(&b).unwrap()),
            "закрытие файла снимает блокировку"
        );
        unlock(&b).unwrap();
        let _ = std::fs::remove_file(path);
    }
}
