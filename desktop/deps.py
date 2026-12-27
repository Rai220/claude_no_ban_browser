"""Build a Debian dependency layer entirely offline after fetching over profile SSH."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
import hashlib
import json
import lzma
from pathlib import Path
import re
import secrets
import subprocess as sp
import sys
import tempfile
import threading
from urllib.parse import unquote

import runtime
import transport

# Official Debian trixie-slim OCI layers, 2026-12-18. See docker.debian.net.
ROOTS = {
    'arm64': ('c6456e3451089a15330de6fa33c75d47fa1ef247',
              '9ecb652be573c707bd41b8b97f2597c2edd52a5ca421b966f5c8fc8a118ba6ed'),
    'amd64': ('487d9833dca11a746bb161bf9c7d7277a17c41b3',
              '95e67d9a68c49a4851abf3fb57c4ce47e2062edebb16dd0a4bd711b40f37a13b'),
}
MIRROR = 'https://deb.debian.org/'
SUITES = ('debian/dists/trixie', 'debian/dists/trixie-updates',
          'debian-security/dists/trixie-security')
# apt verifies each InRelease with the keyring in the pinned rootfs. Never
# run apt with external networking, including in a temporary planning image.
PLAN = """FROM scratch
ADD rootfs.tar.gz /
COPY --chmod=755 repo /repo
RUN sed -i 's#http://deb.debian.org/#file:/repo/#g' /etc/apt/sources.list.d/debian.sources && \
    apt-get -o Acquire::By-Hash=no -o Acquire::Languages=none -o APT::Update::Error-Mode=any update
"""
LABEL = 'local.minibrowser.offline-base'
POOL_FILE = re.compile(r'(?:debian/pool|debian-security/pool/updates)/main/(?:[a-zA-Z0-9_.+~-]+/)+[a-zA-Z0-9_.+~-]+\.deb')


def architecture(vm):
    arch = sp.check_output(vm + ['info', '--format', '{{.Host.Arch}}'], timeout=15).decode().strip()
    if arch not in ROOTS:
        raise RuntimeError('Нужна машина Podman amd64 или arm64.')
    return arch


def recipe(text):
    start = 'apt-get install -y --no-install-recommends '
    _, marker, rest = text.replace('\\\n', ' ').partition(start)
    packages, conjunction, cleanup = rest.partition('&&')
    names = packages.split()
    if not marker or not names or not conjunction or not all(re.fullmatch('[a-z0-9][a-z0-9+.-]*', n) for n in names):
        raise ValueError('Не удалось прочитать список пакетов Debian.')
    return names, cleanup.strip()


def package_paths(output):
    found = set()
    for line in output.splitlines():
        if not line.startswith("'"):
            continue
        uri = line.split("'")[1]
        path = unquote(uri.removeprefix('file:/repo/'))
        if (not uri.startswith('file:/repo/') or not POOL_FILE.fullmatch(path)
                or any(p.startswith('.') for p in path.split('/'))):
            raise ValueError('Неожиданный путь в списке пакетов Debian.')
        found.add(path)
    if not found:
        raise ValueError('APT не вернул список пакетов.')
    return found


def hashes(cache, paths, *, sizes=None):
    # --print-uris may show MD5. Instead use SHA-256 from the exact index
    # that passed apt verification, and apt verifies packages again on install.
    result = {}
    for index in cache.glob('*/dists/*/main/*/Packages.xz'):
        prefix = index.relative_to(cache).parts[0] + '/'
        with lzma.open(index, 'rt', encoding='utf-8', errors='replace') as stream:
            name = checksum = size = None
            for line in stream:
                if line.startswith('Filename: '):
                    name = prefix + line[10:].strip()
                elif line.startswith('SHA256: '):
                    checksum = line[8:].strip()
                elif line.startswith('Size: '):
                    value = line[6:].strip()
                    size = int(value) if re.fullmatch('[1-9][0-9]{0,15}', value) else None
                elif line == '\n':
                    if name in paths and checksum and re.fullmatch('[a-f0-9]{64}', checksum):
                        result[name] = checksum
                        if sizes is not None:
                            sizes[name] = size
                    name = checksum = size = None
    if result.keys() != paths:
        raise RuntimeError('Не все пакеты найдены в проверенных индексах Debian.')
    return result


def _fetch(tunnel, url, local, checksum=None, *, size=None, progress=None, label='Загрузка…'):
    from download import download_file
    local.parent.mkdir(exist_ok=True, parents=True)
    for attempt in range(3):
        if tunnel.quit.is_set():
            raise RuntimeError("Загрузка отменена.")
        try:
            download_file(tunnel, url, local, sha256=checksum, size=size, progress=progress, label=label)
            local.chmod(0o644)
            return
        except (RuntimeError, OSError):
            if attempt == 2 or not tunnel.online.is_set():
                raise
            if progress:
                progress(label, 0, size)


def _fetch_packages(tunnel, final, checks, sizes, progress):
    # Use the signed compressed package sizes, never Installed-Size. One unknown
    # size makes the entire batch indeterminate, while bytes remain observable.
    total = sum(sizes[path] for path in checks) if all(sizes.get(path) for path in checks) else None
    offsets = {}
    lock = threading.Lock()

    def report(path, downloaded, _size):
        # Absolute offsets allow retries to replace earlier partial downloads.
        # Serialize notifications so two workers cannot publish stale counts.
        with lock:
            if offsets.get(path, 0) == downloaded:
                return
            offsets[path] = downloaded
            progress('Пакеты Debian', sum(offsets.values()), total)

    def fetch_one(path):
        _fetch(tunnel, MIRROR + path, final/path, checks[path], size=sizes.get(path),
               progress=report if progress else None, label=path)

    if progress:
        progress('Пакеты Debian', 0, total)
    with ThreadPoolExecutor(max_workers=8) as pool:
        pending = [pool.submit(fetch_one, path) for path in sorted(checks)]
        try:
            for job in as_completed(pending):
                job.result()
        finally:
            for job in pending:
                job.cancel()


def build_base(vm, profile, tag, context, arch=None, *, cancel=None, progress=None):
    """Reuse only a verified dependency recipe, otherwise require a live SSH lease."""
    arch = arch or architecture(vm)
    rev, digest = ROOTS[arch]
    text = (Path(context) / 'Containerfile').read_text('utf-8')
    packages, cleanup = recipe(text)
    fingerprint = hashlib.sha256((digest + PLAN + text).encode()).hexdigest()
    inspection = sp.run(vm + ['image', 'inspect', tag], check=False, stdout=sp.PIPE,
                        stderr=sp.DEVNULL, timeout=20)
    if not inspection.returncode:
        image = json.loads(inspection.stdout)[0]
        if (image.get('Labels') or image.get('Config', {}).get('Labels') or {}).get(LABEL) == fingerprint:
            return
    if not profile:
        raise RuntimeError('Для загрузки зависимостей требуется SSH-профиль minibrowser.')
    tunnel = transport.Tunnel(profile, cancel or threading.Event(), threading.Event())
    plan_tag = 'localhost/mb-apt-plan:' + secrets.token_hex(8)
    try:
        tunnel.start()
        # Keep the hundreds of Debian paths away from deeply nested Windows
        # release directories. Only generated contexts are placed here.
        parent = None if sys.platform == 'win32' else Path(context).parent
        with tempfile.TemporaryDirectory(prefix='mb-', dir=parent) as tmp:
            plan, final = Path(tmp)/'plan', Path(tmp)/'final'
            plan.mkdir()
            final.mkdir()
            (plan/'Containerfile').write_bytes(PLAN.encode('utf8'))
            url = f'https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts/{rev}/trixie/slim/oci/blobs/rootfs.tar.gz'
            _fetch(tunnel, url, plan/'rootfs.tar.gz', digest, progress=progress, label='Базовая система Debian')
            repo = plan/'repo'
            for suite in SUITES:
                for file in ('InRelease', f'main/binary-{arch}/Packages.xz'):
                    path = suite + '/' + file
                    title = 'Индекс Debian' if file.endswith('.xz') else 'Подпись Debian'
                    _fetch(tunnel, MIRROR + path, repo/path, progress=progress,
                           label=title + ' · ' + suite.split('/')[-1])
            if progress:
                progress('Проверка индексов Debian…', 0, None)
            runtime.build_image(vm, plan_tag, plan, progress=progress)
            cmd = vm + ['run', '--rm', '--network=none', '--pull=never', plan_tag,
                        'apt-get', '--print-uris', '--no-install-recommends', '-y', 'install', *packages]
            paths = package_paths(sp.check_output(cmd, timeout=120, stderr=sp.PIPE).decode())
            sizes = {}
            checks = hashes(repo, paths, sizes=sizes)
            print(f'Загрузка пакетов Debian через SSH: {len(paths)}', file=sys.stderr, flush=True)
            _fetch_packages(tunnel, final, checks, sizes, progress)
            if progress:
                progress('Сборка образа…', 0, None)
            for directory in final.rglob('*'):
                if directory.is_dir():
                    directory.chmod(0o755)
            mounts = []
            for folder in ('debian', 'debian-security'):
                if (final / folder).is_dir():
                    mounts.append(f'--mount=type=bind,source={folder}/pool,target=/repo/{folder}/pool')
            lines = [f'FROM {plan_tag}', 'ENV DEBIAN_FRONTEND=noninteractive',
                     'RUN ' + ' '.join(mounts) + ' apt-get install -y --no-install-recommends '
                     + ' '.join(packages) + ' && ' + cleanup,
                     f'LABEL {LABEL}="{fingerprint}"', '']
            (final/'Containerfile').write_bytes('\n'.join(lines).encode())
            runtime.build_image(vm, tag, final, progress=progress)
    finally:
        tunnel.stop()
        with contextlib.suppress(OSError, sp.SubprocessError):
            sp.run(vm + ['untag', plan_tag, plan_tag], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
