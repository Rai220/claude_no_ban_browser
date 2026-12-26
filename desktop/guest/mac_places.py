"""Expose the verified Mac bind mount in the guest's GTK file selectors."""
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile

GUEST = Path('/home/claude')
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
PLACES = (
    ('Desktop', 'Рабочий стол'),
    ('Documents', 'Документы'),
    ('Downloads', 'Загрузки'),
    ('giga', 'giga'),
)
SCHEMAS = ('org.gtk.Settings.FileChooser', 'org.gtk.gtk4.Settings.FileChooser')


def mac_path(value):
    # Also used as a quoted XDG value. Do not accept shell metacharacters.
    if not re.fullmatch(r'/Users/[A-Za-z0-9_][A-Za-z0-9._@ -]*', value):
        raise ValueError('Invalid Mac home')
    return Path(value)


@contextlib.contextmanager
def directory(parent, name):
    with contextlib.suppress(FileExistsError):
        os.mkdir(name, 0o700, dir_fd=parent)
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def update(fd, name, change):
    """Only write regular guest files, retaining their existing contents."""
    def metadata():
        try:
            return os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    meta = metadata()
    old = b''
    if meta is not None:
        if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1
                or meta.st_uid != os.geteuid() or meta.st_size > 1024 * 1024):
            raise ValueError('Unexpected guest settings file')
        source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(source, 'rb') as f:
            if not os.path.samestat(meta, os.fstat(source)):
                raise ValueError('Guest settings changed')
            old = f.read()
    new = change(old)
    if new == old:
        return
    tmp = '.places-' + secrets.token_hex(12)
    child = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    try:
        with os.fdopen(child, 'wb') as f:
            f.write(new)
            f.flush()
            os.fsync(child)
        current = metadata()
        if ((meta is None) != (current is None)
                or (meta and (not os.path.samestat(meta, current)
                              or meta.st_ctime_ns != current.st_ctime_ns))):
            raise ValueError('Guest settings changed')
        os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=fd)


def bookmarks(old, mac, paths):
    # Preserve user labels, order, blank lines and unknown entries.
    first = f'{mac.as_uri()} Mac\n'.encode()
    keep = [line for line in old.splitlines(keepends=True) if line != first]
    existing = {line.split()[0] for line in keep if line.strip()}
    added = [f'{path.as_uri()} {label}\n'.encode() for path, label in paths
             if path.as_uri().encode() not in existing]
    return first + b''.join(added + keep)


def user_dirs(old, paths):
    existing = set(re.findall(rb'(?m)^[ \t]*(XDG_[A-Z_]+_DIR)[ \t]*=', old))
    added = []
    for path, _ in paths:
        if path.name not in ('Desktop', 'Documents', 'Downloads'):
            continue
        key = 'XDG_DOWNLOAD_DIR' if path.name == 'Downloads' else 'XDG_' + path.name.upper() + '_DIR'
        if key.encode() not in existing:
            added.append(f'{key}="{path}"\n'.encode())
    if not added:
        return old
    return old + (b'\n' if old and not old.endswith(b'\n') else b'') + b''.join(added)


def configure(home, mac, names=None):
    if not stat.S_ISDIR(mac.lstat().st_mode) or mac == home:
        raise ValueError('Mac mount unavailable')
    paths = []
    for name, label in PLACES:
        path = mac / name
        if names is not None:
            # Do not stat privacy-protected folders merely to start Claude.
            if name in names:
                paths.append((path, 'Mac · ' + label))
        else:
            with contextlib.suppress(FileNotFoundError, PermissionError):
                if stat.S_ISDIR(path.lstat().st_mode):
                    paths.append((path, 'Mac · ' + label))

    base = os.open(home, DIR_FLAGS)
    try:
        with directory(base, '.config') as config:
            for gtk in ('gtk-3.0', 'gtk-4.0'):
                with directory(config, gtk) as folder:
                    update(folder, 'bookmarks', lambda old: bookmarks(old, mac, paths))
            update(config, 'user-dirs.dirs', lambda old: user_dirs(old, paths))
        # A user-created file or an earlier link is never removed.
        with contextlib.suppress(FileExistsError):
            os.symlink(mac, 'Mac', dir_fd=base)
    finally:
        os.close(base)


def schema_dir():
    # Override the default, not the user's dconf preferences. /tmp belongs
    # to this container and is discarded with the session.
    dest = Path(tempfile.mkdtemp(prefix='mac-places-', dir='/tmp'))
    overrides = []
    for name in SCHEMAS:
        xml = name + '.gschema.xml'
        (dest / xml).write_bytes((Path('/usr/share/glib-2.0/schemas') / xml).read_bytes())
        overrides.append(f"[{name}]\nstartup-mode='cwd'\n")
    (dest / '99-mac.gschema.override').write_text(''.join(overrides), encoding='utf-8')
    subprocess.run(['/usr/bin/glib-compile-schemas', '--strict', str(dest)],
                   check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    return dest


def preferences(raw):
    # Chromium preferences in Electron are stored per session. Preserve all
    # fields except the geolocation setting and explicit origin exceptions.
    obj = json.loads(raw) if raw else {}
    if not isinstance(obj, dict):
        raise ValueError('Invalid Electron preferences')
    profile = obj.setdefault('profile', {})
    profile.setdefault('default_content_setting_values', {})['geolocation'] = 2
    exceptions = profile.get('content_settings', {}).get('exceptions', {})
    exceptions.pop('geolocation', None)
    return json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def deny_geolocation(home):
    base = os.open(home, DIR_FLAGS)
    try:
        with directory(base, '.config') as config, directory(config, 'Claude') as app:
            update(app, 'Preferences', preferences)
            try:
                partitions = os.open('Partitions', DIR_FLAGS, dir_fd=app)
            except FileNotFoundError:
                return
            try:
                for name in os.listdir(partitions):
                    if stat.S_ISDIR(os.stat(name, dir_fd=partitions, follow_symlinks=False).st_mode):
                        with directory(partitions, name) as child:
                            update(child, 'Preferences', preferences)
            finally:
                os.close(partitions)
    finally:
        os.close(base)


def main():
    raw = os.environ.get('MAC_HOME')
    if (sys.platform != 'linux' or not Path('/run/.containerenv').is_file()
            or os.geteuid() != 1000 or Path.home() != GUEST):
        raise SystemExit('Expected an isolated guest')
    os.umask(0o077)
    deny_geolocation(GUEST)
    if not raw:
        return
    mac = mac_path(raw)
    names = {name for name, _ in PLACES}
    configure(GUEST, mac, names)
    print(schema_dir())


if __name__ == '__main__':
    main()
