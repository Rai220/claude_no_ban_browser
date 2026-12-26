"""Session-only text file operations on one user-selected local Mac folder."""
import ctypes
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import stat
import sys
import threading
import unicodedata

LIMIT = 1024 * 1024
MAX_ITEMS = 200
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_DENIED = 'Нет доступа к этому файлу или папке.'
_WRITABLE = {'.txt', '.md', '.csv', '.tsv'}
_PRIVATE = {
    'library', 'applications', 'keychains', 'ssh', 'gnupg', 'vault', 'private',
    'cloudstorage', 'mobile documents', 'icloud drive', 'onedrive', 'dropbox',
    'agents.md', 'claude.md', 'gemini.md', 'skill.md', 'instructions.md',
    'copilot-instructions.md', 'mcp.json', 'id_rsa', 'id_dsa', 'id_ed25519',
    'id_ecdsa', 'known_hosts', 'authorized_keys', 'netrc', 'env', 'config',
    'settings', 'profiles', 'cookies', 'login data', 'wallet', 'secrets',
    'auth', 'config.json', 'settings.json', 'access.json', 'vault.bin', 'vault.json',
    'claude_desktop_config.json', 'claude.local.md', 'agents.local.md', 'soul.md',
}
_SUFFIXES = (
    '.app', '.bundle', '.framework', '.plugin', '.kext', '.workflow', '.action',
    '.keychain', '.keychain-db', '.pem', '.key', '.p12', '.pfx', '.ppk', '.jks',
    '.env', '.gpg', '.kdbx', '.ssh', '.mobileconfig', '.config', '.plist',
    '.command', '.desktop', '.alias', '.webloc', '.icloud', '.photoslibrary',
)
_SENSITIVE = ('password', 'credential', 'secret', 'token', 'private_key', 'private-key',
              'api_key', 'api-key', 'apikey', 'keyring', 'keychain', 'cookie', 'auth.json',
              'id_rsa', 'id_ecdsa', 'id_ed25519', 'seed_phrase', 'keyfile', '.env.',
              'парол', 'секрет', 'токен')


def _require(ok):
    if not ok:
        raise ValueError(_DENIED)


def _fold(text):
    return unicodedata.normalize('NFKC', text).casefold()


def _name(name):
    s = _fold(name)
    _require(s and not s.startswith('.') and s == s.strip() and not s.endswith('.'))
    _require(not any(c in '/:\\' or unicodedata.category(c).startswith('C') for c in s))
    _require(s not in _PRIVATE and not s.endswith(_SUFFIXES))
    _require(not any(word in s for word in _SENSITIVE))


def _parts(path, listing):
    _require(isinstance(path, str) and 0 < len(path) <= 1024)
    if listing and path == '.':
        return []
    parts = path.split('/')
    _require(len(parts) <= 48)
    for item in parts:
        _name(item)
    return parts


class _StatFS(ctypes.Structure):
    # Darwin statfs64, including the two MAXPATHLEN fields. Never query the
    # contents of a remote filesystem to determine whether a path is local.
    _fields_ = [('prefix', ctypes.c_uint32 * 16), ('flags', ctypes.c_uint32),
                ('subtype', ctypes.c_uint32), ('fstype', ctypes.c_char * 16),
                ('mount', ctypes.c_char * 1024), ('source', ctypes.c_char * 1024),
                ('reserved', ctypes.c_uint32 * 8)]


def _excluded_mounts():
    _require(sys.platform == 'darwin')
    get = ctypes.CDLL(None).getfsstat64
    nowait = 2  # MNT_NOWAIT uses the cached mount table.
    count = get(None, 0, nowait)
    _require(0 < count < 8192)
    entries = (_StatFS * (count + 16))()
    used = get(entries, ctypes.sizeof(entries), nowait)
    _require(0 < used < len(entries))
    excluded = set()
    for i in range(used):
        e = entries[i]
        _require(e.mount.startswith(b'/'))
        if not (e.flags & 0x1000) or e.fstype not in (b'apfs', b'hfs'):  # MNT_LOCAL
            excluded.add(_fold(os.fsdecode(e.mount).rstrip('/')))
    return excluded


def _check_stat(meta, dev):
    _require(meta.st_dev == dev and meta.st_uid == os.geteuid())
    _require(not (getattr(meta, 'st_flags', 0) & 0x40000000))  # UF/SF_DATALESS
    if not stat.S_ISDIR(meta.st_mode):
        _require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and not meta.st_mode & 0o111)
        _require(meta.st_size <= LIMIT)


def _text(data):
    text = data.decode('utf-8')
    _require(not any(ord(c) < 32 and c not in '\r\n\t' for c in text))
    return text


class Folder:
    """Hold an open directory, not an untrusted absolute path supplied by a tool."""

    def __init__(self, path, writable=False):
        self._lock = threading.Lock()
        self._fd = None
        self.writable = writable is True
        try:
            self._open(path)
        except (OSError, TypeError, ValueError, AttributeError):
            raise ValueError(_DENIED) from None

    def _open(self, path):
        raw = os.fspath(path)
        _require(isinstance(raw, str) and raw.startswith('/') and '..' not in raw.split('/'))
        root = Path(raw)
        home = Path.home()
        _require(len(home.parts) >= 3 and root != home)
        for item in root.relative_to(home).parts:
            _name(item)
        self._root = str(root)
        excluded = _excluded_mounts()
        _require(not any(_fold(self._root).startswith(m + '/') or _fold(self._root) == m
                         for m in excluded))
        fd = os.open('/', _DIR)
        try:
            for item in root.parts[1:]:
                info = os.stat(item, dir_fd=fd, follow_symlinks=False)
                _require(stat.S_ISDIR(info.st_mode) and not (getattr(info, 'st_flags', 0) & 0x40000000))
                child = os.open(item, _DIR, dir_fd=fd)
                os.close(fd)
                fd = child
                _require(os.path.samestat(info, os.fstat(fd)))
            fs = _StatFS()
            _require(ctypes.CDLL(None).fstatfs64(fd, ctypes.byref(fs)) == 0)
            _require(fs.flags & 0x1000 and fs.fstype in (b'apfs', b'hfs'))
            meta = os.fstat(fd)
            self._dev = meta.st_dev
            _check_stat(meta, self._dev)
            self._fd = fd
        except BaseException:
            os.close(fd)
            raise

    def close(self):
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None

    def _stat(self, fd, name, prefix, mounts):
        _require(_fold(prefix + '/' + name) not in mounts)
        meta = os.stat(name, dir_fd=fd, follow_symlinks=False)
        _check_stat(meta, self._dev)
        return meta

    @contextmanager
    def _walk(self, parts, mounts):
        _require(self._fd is not None)
        prefix = self._root
        fd = os.open('.', _DIR, dir_fd=self._fd)
        try:
            for item in parts:
                previous = self._stat(fd, item, prefix, mounts)
                _require(stat.S_ISDIR(previous.st_mode))
                child = os.open(item, _DIR, dir_fd=fd)
                os.close(fd)
                fd = child
                _require(os.path.samestat(previous, os.fstat(fd)))
                prefix += '/' + item
            yield fd, prefix
        finally:
            os.close(fd)

    def _list(self, fd, prefix, mounts):
        entries = []
        truncated = False
        with os.scandir(fd) as scan:
            for i, entry in enumerate(scan):
                if i >= MAX_ITEMS * 10 or len(entries) >= MAX_ITEMS:
                    truncated = True
                    break
                try:
                    _name(entry.name)
                    meta = self._stat(fd, entry.name, prefix, mounts)
                except (ValueError, OSError):
                    continue
                directory = stat.S_ISDIR(meta.st_mode)
                entries.append({'name': entry.name, 'kind': 'directory' if directory else 'file',
                                'bytes': None if directory else meta.st_size})
        entries.sort(key=lambda entry: _fold(entry['name']))
        return {'entries': entries, 'truncated': truncated, 'writable': self.writable}

    def _read(self, fd, name, meta):
        _require(stat.S_ISREG(meta.st_mode))
        child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=fd)
        with os.fdopen(child, 'rb') as stream:
            current = os.fstat(child)
            _check_stat(current, self._dev)
            _require(os.path.samestat(meta, current))
            data = stream.read(LIMIT + 1)
            _require(len(data) <= LIMIT)
            return _text(data)

    def _write(self, fd, name, prefix, mounts, text):
        _require(self.writable and isinstance(text, str) and len(text) <= LIMIT)
        _require(Path(_fold(name)).suffix in _WRITABLE)
        data = text.encode('utf-8')
        _require(len(data) <= LIMIT and not data.startswith(b'#!'))
        _text(data)
        try:
            previous = self._stat(fd, name, prefix, mounts)
        except FileNotFoundError:
            previous = None
        if previous:
            _require(previous.st_mode & stat.S_IWUSR)
            _require(not self._read(fd, name, previous).startswith('#!'))
        tmp = '.claude-edit-' + secrets.token_hex(16)
        child = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            with os.fdopen(child, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(child)
            if previous:
                current = self._stat(fd, name, prefix, mounts)
                _require(os.path.samestat(previous, current) and previous.st_ctime_ns == current.st_ctime_ns)
                os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
            else:
                # Publish a new file only if the destination is still absent.
                os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            try:
                os.unlink(tmp, dir_fd=fd)
            except FileNotFoundError:
                pass
        return {'bytes': len(data)}

    def call(self, name, args):
        with self._lock:
            try:
                _require(isinstance(args, dict) and name in ('folder_list', 'folder_read', 'folder_write'))
                fields = {'path', 'text'} if name == 'folder_write' else {'path'}
                _require(args.keys() == fields or (not args and name == 'folder_list'))
                listing = name == 'folder_list'
                parts = _parts(args.get('path', '.'), listing)
                mounts = _excluded_mounts()
                with self._walk(parts if listing else parts[:-1], mounts) as (fd, prefix):
                    if listing:
                        return self._list(fd, prefix, mounts)
                    leaf = parts[-1]
                    if name == 'folder_read':
                        meta = self._stat(fd, leaf, prefix, mounts)
                        return {'text': self._read(fd, leaf, meta)}
                    return self._write(fd, leaf, prefix, mounts, args['text'])
            except (OSError, TypeError, ValueError, AttributeError):
                raise ValueError(_DENIED) from None
