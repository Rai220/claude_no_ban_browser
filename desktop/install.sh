#!/bin/sh
# Local installation and one-to-one profile binding. Keep user data outside the checkout.
set -eu
umask 077
cd "$(dirname "$0")"
exec /usr/bin/python3 -IB - "$@" <<'PY'
import ctypes
import fcntl
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

sys.path.insert(0, os.getcwd())
from pair_config import resolve_pair

work = Path.cwd() / ".work"
candidate = work / "Claude US.app"
target = Path.home() / "Applications" / candidate.name
data = Path.home() / "Library/Application Support/Claude US"
config = data / "pair.json"


def check_idle():
    status = subprocess.run(["/usr/bin/pgrep", "-x", "-u", str(os.getuid()), "ClaudeUS"],
                            stdout=subprocess.DEVNULL).returncode
    if status != 1:
        raise SystemExit("Закройте Claude US перед установкой. Данные не заменены.")


def check_bundle(path):
    if path.is_symlink() or not path.is_dir():
        raise SystemExit("Сначала выполните ./rebuild.sh с локальным пакетом Claude Desktop.")
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", path], check=True)
    info = plistlib.loads((path / "Contents/Info.plist").read_bytes())
    expected = plistlib.loads(Path("Info.plist").read_bytes())
    if (info.get("CFBundleIdentifier") != expected["CFBundleIdentifier"]
            or info.get("CFBundleExecutable") != "ClaudeUS"
            or not (path / "Contents/Resources/companion.py").is_file()):
        raise SystemExit("Ожидалась локальная сборка Claude US с поддержкой minibrowser.")


def swap(first, second):
    # Both directories reside in ~/Applications. APFS swaps their names atomically.
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    if rename(os.fsencode(first), os.fsencode(second), 0x00000002) != 0:  # RENAME_SWAP
        raise OSError(ctypes.get_errno(), "Не удалось атомарно заменить приложение.")


def install(pair):
    if config.is_symlink() or work.is_symlink() or data.is_symlink() or target.is_symlink():
        raise SystemExit("Установка по символической ссылке запрещена.")
    if config.exists():
        old = json.loads(config.read_text(encoding="utf-8"))
        if not isinstance(old, dict) or any(old.get(k) != pair[k] for k in ("profile", "store_id")):
            raise SystemExit("Claude US уже связан с другим профилем. Привязка сохранена.")
    update = candidate.exists()
    check_bundle(candidate if update else target)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".claude-us-") as tmp, \
         tempfile.TemporaryDirectory(dir=data, prefix=".pair-") as settings:
        pending = Path(settings) / "pair.json"
        pending.write_text(json.dumps(pair, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        pending.chmod(0o600)
        staged = Path(tmp) / candidate.name
        replacing = target.exists()
        if update:
            subprocess.run(["/usr/bin/ditto", candidate, staged], check=True)
            check_bundle(staged)
            if replacing:
                backup = Path(tempfile.mkdtemp(dir=work, prefix="backup-")) / candidate.name
                subprocess.run(["/usr/bin/ditto", target, backup], check=True)
                print("Резервная копия", backup)
            check_idle()
            if replacing:
                swap(staged, target)
            else:
                staged.rename(target)
        try:
            pending.replace(config)
        except BaseException:
            if update:
                if replacing:
                    swap(staged, target)
                else:
                    target.rename(staged)
            raise
    print("Приложение", target)
    print("Настройки", config)


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit("Usage: ./install.sh PROFILE [ssh-config-alias]")
    pair = resolve_pair(*sys.argv[1:], interface=os.getenv("MB_INTERFACE"))
    check_idle()
    if data.is_symlink():
        raise SystemExit("Неверный каталог настроек.")
    data.mkdir(mode=0o700, parents=True, exist_ok=True)
    data.chmod(0o700)
    with (data / "claude-us-desktop.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Сначала завершите Claude US.")
        install(pair)


try:
    main()
except (OSError, ValueError, subprocess.SubprocessError, plistlib.InvalidFileException) as exc:
    sys.exit(f"Ошибка установки Claude US — {exc}")
PY
