"""Validate a minibrowser SSH profile without touching any site or vault data."""
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid


def _require(condition, message="Некорректный профиль minibrowser."):
    if not condition:
        raise ValueError(message)


def _host(value):
    _require(isinstance(value, str) and "%" not in value, "Недопустимый адрес SSH.")
    if ":" in value:
        try:
            return str(ipaddress.IPv6Address(value))
        except ValueError:
            raise ValueError("Недопустимый адрес SSH.") from None
    _require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,252}", value),
             "Укажите имя Host из ~/.ssh/config или адрес без пользователя и порта.")
    return value


def ssh_endpoint(host):
    """Resolve using OpenSSH without opening a session. Keep only the destination."""
    try:
        result = subprocess.run(
            ["/usr/bin/ssh", "-G", _host(host)], check=True, timeout=10,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, errors="replace")
        options = {}
        for line in result.stdout.splitlines():
            key, _, value = line.partition(" ")
            if key in ("hostname", "port"):
                options[key] = value
        port = int(options["port"])
        _require(1 <= port <= 65535)
        return _host(options["hostname"]).lower(), port
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        raise ValueError("Не удалось определить SSH-сервер и порт через ssh -G.") from None


def _store_id(profile):
    raw = profile["store_id"]
    _require(isinstance(raw, str) and re.fullmatch(
        r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})", raw))
    return uuid.UUID(raw)


def _read_profile(directory):
    path = directory / "profile.json"
    meta = path.lstat()
    _require(not directory.is_symlink() and stat.S_ISREG(meta.st_mode)
             and meta.st_nlink == 1 and meta.st_uid == os.getuid() and meta.st_size <= 1_048_576)
    data = json.loads(path.read_text(encoding="utf-8"))
    _require(isinstance(data, dict))
    return data


def _profile(name):
    _require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name),
             "Неверное имя профиля minibrowser.")
    root = Path.home() / "Library/Application Support/minibrowser/profiles"
    entries = list(root.iterdir())
    _require(not root.is_symlink() and any(entry.name == name for entry in entries),
             "Не найден профиль minibrowser. Проверьте регистр имени.")
    try:
        profile = _read_profile(root / name)
        store = _store_id(profile)
    except (KeyError, TypeError, ValueError):
        raise ValueError("Проверьте profile.json и UUID store_id выбранного профиля.") from None
    for entry in entries:
        if entry.name == name or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", entry.name):
            continue
        try:
            other = _store_id(_read_profile(entry))
        except (KeyError, TypeError, ValueError, OSError):
            continue
        _require(store != other, "У нескольких профилей minibrowser одинаковый store_id.")
    return profile


def resolve_pair(name, alias=None, interface=None):
    """Return the four non-secret pairing fields. Fail closed with ValueError."""
    try:
        profile = _profile(name)
        proxy = profile.get("proxy")
        _require(isinstance(proxy, dict) and proxy.get("kind") == "ssh",
                 "Для Claude US нужен существующий SSH-профиль minibrowser.")
        host = _host(proxy.get("host"))
        port = proxy.get("port", 0)
        _require(type(port) is int and 0 <= port <= 65535, "Некорректный порт SSH.")
        alias = host if alias is None else _host(alias)
        original = proxy.get("interface")
        for item in (original, interface):
            _require(item is None or (isinstance(item, str) and re.fullmatch(r"[a-zA-Z0-9]{1,15}", item)),
                     "Укажите сетевой интерфейс, например en0.")
        hostname, default_port = ssh_endpoint(host)
        actual = (hostname, default_port) if alias == host else ssh_endpoint(alias)
        _require(actual == (hostname, port or default_port),
                 "SSH-сервер или порт не совпадает с профилем. Проверьте Host в ~/.ssh/config.")
        return {"profile": name, "store_id": profile["store_id"], "ssh_alias": alias,
                "interface": interface if interface is not None else original}
    except OSError:
        raise ValueError("Не удалось прочитать профиль minibrowser.") from None
