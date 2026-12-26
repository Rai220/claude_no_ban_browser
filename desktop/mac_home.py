"""Podman mount policy for the local Mac user's Finder folders."""
import os
from pathlib import Path
import re
import stat
import tempfile

from transport import DATA, identity

MODES = ('off', 'ro', 'rw')
# Never expose app launchers, the host tunnel, or the profile/key stores to the guest.
PROTECTED = ('Applications', 'Library', '.ssh', '.config', '.local', '.codex',
             '.claude', '.aws', '.gnupg', '.kube', '.docker', '.netrc', '.git-credentials',
             '.zshrc', '.zprofile', '.zshenv', '.bash_profile', '.bashrc', '.profile')


def mode_file(pair):
    return DATA / ('home-' + identity(pair) + '.mode')


def mode_for(pair):
    file = mode_file(pair)
    try:
        st = file.lstat()
    except FileNotFoundError:
        return 'off'
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid()
            or st.st_mode & 0o077 or st.st_size > 8):
        raise RuntimeError('Проверьте права на настройку доступа к Mac.')
    mode = file.read_text().strip()
    if mode not in MODES:
        raise RuntimeError('Некорректный режим доступа к Mac.')
    return mode


def save_mode(pair, mode):
    if mode not in MODES:
        raise ValueError('Unknown home mode')
    with tempfile.NamedTemporaryFile(dir=DATA, delete=False) as f:
        f.write((mode + '\n').encode())
    os.replace(f.name, mode_file(pair))


def zone(pair):
    name = pair['timezone']
    if (not isinstance(name, str) or len(name) > 128
            or any(not re.fullmatch('[A-Za-z0-9_+][A-Za-z0-9_+-]*', part) for part in name.split('/'))):
        raise ValueError('Invalid timezone')
    return name


def protections(root):
    # Never follow a host alias to identify a mask. Symlinks resolve against the
    # guest's own root. Do not pass a wildcard or an arbitrary new mount source.
    result = []
    for name in PROTECTED:
        path = root / name
        try:
            meta = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(meta.st_mode) or stat.S_ISREG(meta.st_mode):
            result.append(name)
    return result


class MacHome:
    def __init__(self, pair, test=False):
        self.mode = 'off' if test else mode_for(pair)
        self.zone = zone(pair)
        self.root = None
        self.masks = []
        if self.mode != 'off':
            root = Path.home()
            if (root.parent != Path('/Users') or not re.fullmatch('[a-zA-Z0-9._-]+', root.name)
                    or root.is_symlink() or root.stat().st_uid != os.getuid()):
                raise RuntimeError('Подключение доступно для локальной домашней папки /Users.')
            self.root = root
            self.masks = protections(root)

    def args(self):
        args = ['--tz=' + self.zone, '--env=TZ=' + self.zone, '--env=GOOGLE_API_KEY=']
        if self.root is not None:
            # :U, :z and :Z must never be used for a Mac bind mount. Only the
            # existing private Podman volume uses :U for its mapped Linux UID.
            base = str(self.root)
            args += ['--userns=keep-id:uid=1000,gid=1000',
                     f'--mount=type=bind,src={base},dst={base},{self.mode},bind-nonrecursive',
                     '--env=MAC_HOME=' + base, '--env=MAC_HOME_MODE=' + self.mode,
                     '--env=MAC_MASKS=' + ':'.join(self.masks)]
            if self.masks:
                args.append('--security-opt=mask=' + ':'.join(str(self.root / n) for n in self.masks))
        return args

    def check(self, meta, volume, test=False):
        seen = set()
        for mount in meta['Mounts']:
            dest = mount['Destination']
            if dest in seen:
                return False
            if mount['Type'] == 'tmpfs':
                if dest not in ('/run', '/tmp', '/var/tmp', '/dev/shm') and not (test and dest == '/home/claude'):
                    return False
                continue
            if dest == '/home/claude' and not test:
                if mount['Type'] != 'volume' or mount.get('Name') != volume:
                    return False
            elif self.root is not None and dest == str(self.root) and not test:
                if (mount['Type'] != 'bind' or mount.get('Source') != dest or
                        mount.get('RW') is not (self.mode == 'rw') or
                        mount.get('Propagation') not in ('private', 'rprivate')):
                    return False
            else:
                return False
            seen.add(dest)
        expected = set() if test else {'/home/claude'}
        if self.root is not None:
            expected.add(str(self.root))
        return seen == expected
