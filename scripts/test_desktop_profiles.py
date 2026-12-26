#!/usr/bin/env python3
"""Проверить протокол CLI и Desktop на временных профилях, не запуская SSH или GUI."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid


def test(binary):
    with tempfile.TemporaryDirectory(prefix="mb profiles ") as tmp:
        home = Path(tmp)
        env = dict(os.environ, MINIBROWSER_HOME=str(home))

        def fixture(name, *, kind="ssh", timezone=None, country=None, ident=None):
            store = ident or uuid.uuid4().hex
            profile = {
                "proxy": {
                    "kind": kind,
                    "host": "synthetic.invalid",
                    "user": "private-test-user",
                    "port": 2222,
                    "vault_keys": ["private-test-id"],
                },
                "store_id": store,
            }
            if country:
                profile["identity"] = {
                    "country": country,
                    "languages": ["en-US"],
                    "locale": "en-US",
                    "timezone": timezone,
                }
            folder = home / "profiles" / name
            folder.mkdir(parents=True)
            (folder / "profile.json").write_text(json.dumps(profile), encoding="utf-8")
            return store

        def query(*args):
            with subprocess.Popen([binary, *args], env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                try:
                    # Вывод должен прийти до закрытия stdin даже у Windows GUI .exe.
                    # Тестовые ответы малы и заведомо помещаются в буфер канала.
                    child.wait(timeout=10)
                finally:
                    if child.poll() is None:
                        child.kill()
                stdout, stderr = child.communicate(timeout=5)
            if child.returncode != 0 or len(stdout.splitlines()) != 1:
                raise AssertionError(f"{args[0]}: expected one line of JSON (exit {child.returncode})")
            for marker in (b"synthetic.invalid", b"private-test-user", b"private-test-id"):
                if marker in stdout + stderr:
                    raise AssertionError("private profile data in helper output")
            return json.loads(stdout)

        assert query("--desktop-profiles") == []
        us = fixture("Demo", timezone="America/New_York", country="US")
        ae = fixture("Emirates", timezone="Asia/Dubai", country="AE")
        utc = fixture("Universal")
        http = fixture("Http", kind="http")
        fixture("Unknown", timezone="Unknown/Invalid", country="US")
        fixture("DuplicateB", ident=fixture("DuplicateA"))
        assert query("--desktop-profiles") == [
            {"profile": "Demo", "store_id": us, "country": "US", "timezone": "America/New_York"},
            {"profile": "Emirates", "store_id": ae, "country": "AE", "timezone": "Asia/Dubai"},
            {"profile": "Universal", "store_id": utc, "country": "", "timezone": "UTC"},
        ]
        for name, ident in [("Demo", ae), ("demo", us), ("Http", http), ("Missing", utc)]:
            assert query("--desktop-tunnel", name, ident) == {"status": "invalid"}
        assert not (home / "tunnels").exists()
        print("PASS: private SSH profile catalog, US/AE timezones, exact selection, inherited pipes")


if __name__ == "__main__":
    test(Path(sys.argv[1]).resolve())
