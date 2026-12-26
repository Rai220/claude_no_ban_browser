//! Поддержка Windows для файлов профиля и системного клиента OpenSSH.
use std::fs::{File, Metadata};
use std::io;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};

use windows_sys::Win32::{
    Foundation::{LocalFree, STILL_ACTIVE},
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::Threading::*,
};

#[cfg(not(debug_assertions))]
pub fn attach_console() {
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::Console::{ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_OUTPUT_HANDLE},
    };
    // GUI-процесс без консоли всё равно получает каналы, переданные родителем
    // через STARTF_USESTDHANDLES. Не заменяем их при работе в режиме помощника.
    // SAFETY: заимствуем стандартный дескриптор только для проверки наличия.
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        if out.is_null() || out == INVALID_HANDLE_VALUE {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

pub fn is_linked(path: &Path, meta: &Metadata) -> io::Result<bool> {
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(true);
    }
    if !meta.is_file() {
        return Ok(false);
    }
    let f = File::open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: f жив до конца вызова, info доступен для записи.
    if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.nNumberOfLinks > 1)
}

/// Только владелец. Устанавливаем ACL на пустой файл до записи содержимого.
/// При ошибке NTFS не записываем секреты в файл с унаследованными правами.
pub fn restrict_to_owner(f: &File) -> io::Result<()> {
    let handle = f.as_raw_handle();
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    let mut acl = null_mut();
    // SAFETY: SID принадлежит descriptor. Оба буфера от Win32 освобождаем
    // после того, как SetSecurityInfo скопирует ACL в дескриптор файла.
    unsafe {
        let mut status = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if status == 0 {
            let entry = EXPLICIT_ACCESS_W {
                grfAccessPermissions: FILE_ALL_ACCESS,
                grfAccessMode: SET_ACCESS,
                Trustee: TRUSTEE_W {
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_USER,
                    ptstrName: owner.cast(),
                    ..Default::default()
                },
                ..Default::default()
            };
            status = SetEntriesInAclW(1, &entry, null(), &mut acl);
            if status == 0 {
                status = SetSecurityInfo(
                    handle,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    acl,
                    null(),
                );
                LocalFree(acl.cast());
            }
            LocalFree(descriptor);
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
    }
    Ok(())
}

pub fn ssh_path() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
        .join(r"System32\OpenSSH\ssh.exe")
}

pub fn ssh_command() -> Command {
    let mut cmd = Command::new(ssh_path());
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

fn ssh_process(pid: i32, access: u32) -> Option<OwnedHandle> {
    if pid <= 0 {
        return None;
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let mut code = 0;
    // SAFETY: используем один дескриптор для проверки и остановки процесса.
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | access, 0, pid as u32);
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle::from_raw_handle(raw);
        if GetExitCodeProcess(raw, &mut code) == 0
            || code != STILL_ACTIVE as u32
            || QueryFullProcessImageNameW(raw, 0, buf.as_mut_ptr(), &mut len) == 0
        {
            return None;
        }
        let path = String::from_utf16(&buf[..len as usize]).ok()?;
        path.eq_ignore_ascii_case(&ssh_path().to_string_lossy())
            .then_some(handle)
    }
}

pub fn is_ssh_process(pid: i32) -> bool {
    ssh_process(pid, 0).is_some()
}

pub fn kill_ssh(pid: i32) {
    if let Some(handle) = ssh_process(pid, PROCESS_TERMINATE) {
        unsafe { TerminateProcess(handle.as_raw_handle(), 0) };
    }
}

/// WebView2 получает сочетания клавиш раньше родительского HWND.
pub fn shortcuts(view: &wry::WebView, send: impl Fn(&'static str) + 'static) -> Result<(), String> {
    use webview2_com::{AcceleratorKeyPressedEventHandler, Microsoft::Web::WebView2::Win32::*};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
    use wry::WebViewExtWindows;
    let down = |key: u16| unsafe { GetKeyState(key.into()) < 0 };
    let handler = AcceleratorKeyPressedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else { return Ok(()) };
        if !down(VK_CONTROL) || down(VK_MENU) {
            return Ok(());
        }
        let mut kind = COREWEBVIEW2_KEY_EVENT_KIND::default();
        let mut key = 0;
        unsafe {
            args.KeyEventKind(&mut kind)?;
            args.VirtualKey(&mut key)?;
        }
        if kind != COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN {
            return Ok(());
        }
        let cmd = match (down(VK_SHIFT), key as u16) {
            (false, VK_T) => "tab_new",
            (false, VK_W) => "tab_close",
            (false, VK_L) => "focus_addr",
            (false, VK_R) => "reload",
            (false, VK_D) => "bookmark",
            (true, VK_B) => "bookmarks",
            (true, VK_P) => "profiles",
            (true, VK_OEM_4) => "tab_prev",
            (true, VK_OEM_6) => "tab_next",
            (false, VK_OEM_4) => "back",
            (false, VK_OEM_6) => "forward",
            _ => return Ok(()),
        };
        unsafe { args.SetHandled(true)? };
        send(cmd);
        Ok(())
    }));
    let mut token = 0;
    unsafe {
        view.controller()
            .add_AcceleratorKeyPressed(&handler, &mut token)
    }
    .map_err(|e| e.to_string())
}
