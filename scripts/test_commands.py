#!/usr/bin/env python3
"""Verify native command creation in a disposable home. No Podman, SSH or vendor program."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import uuid


def check(binary):
    with tempfile.TemporaryDirectory(prefix="mb command's ") as raw:
        base = Path(raw).resolve()
        env = dict(os.environ, MINIBROWSER_HOME=str(base))
        dest = base / "bin"
        dest.mkdir(mode=0o700)
        project = base / "project ' with spaces"
        project.mkdir()
        profiles = {}

        def profile(name, country, kind="ssh"):
            ident = uuid.uuid4().hex
            data = {"proxy": {"kind": kind, "host": "private.invalid", "port": 2222,
                              "user": "private-user", "vault_keys": ["demo-key"] if kind == "ssh" else []},
                    "store_id": ident,
                    "identity": {"country": country, "timezone": "UTC", "languages": ["en"], "locale": "en"}}
            folder = base / "profiles" / name
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "profile.json").write_text(json.dumps(data))
            profiles[name] = ident
            return ident

        def create(*args, ok=True):
            r = subprocess.run([binary, "--create-command", *args], env=env, capture_output=True,
                               cwd=project, text=True, timeout=8)
            assert (r.returncode == 0) == ok, (args, r.returncode, r.stderr)
            return r.stdout

        profile("us_harness", "US")
        profile("uae_harness", "AE")
        profile("shared", "DE", "http")
        original = dest / "claude_us"
        original.symlink_to("existing-launcher")
        (dest / "existing-launcher").write_text("untouched")
        assert "claude_us_mb" in create("us_harness")
        assert "claude_uae" in create("uae_harness")
        assert "claude_custom" in create("us_harness", "claude_custom")
        assert "claude_custom" in create("us_harness", "claude_custom")
        create("uae_harness", "claude_custom", ok=False)
        create("shared", "claude_shared", ok=False)
        for bad in ["../claude_wrong", "git", "claude_bad;exit", "claude_", "claude_us"]:
            create("us_harness", bad, ok=False)
        assert original.is_symlink() and original.read_text() == "untouched"
        assert not (base / "claude_wrong").exists()
        for name, command in [("us_harness", "claude_us_mb"), ("uae_harness", "claude_uae")]:
            path = dest / command
            assert stat.S_IMODE(path.stat().st_mode) == 0o700
            script = path.read_text()
            assert profiles[name] in script and name in script and '"$@"' in script
            for secret in ("private.invalid", "private-user", "demo-key"):
                assert secret not in script
            # Substitute a fixture only in this copy. Check cwd, argv and exit code.
            stub = base / "probe"
            stub.write_text('#!/bin/sh\npwd -P\nprintf "%s\\n" "$@"\nexit 37\n')
            stub.chmod(0o700)
            quote = lambda s: "'" + str(s).replace("'", "'\\''") + "'"
            assert quote(binary) in script
            fixture = dest / "test-stub"
            fixture.write_text(script.replace(quote(binary),quote(stub)))
            fixture.chmod(0o700)
            args = ["--print", "two words", "a'b", '$HOME; echo nope', ""]
            r = subprocess.run([fixture, *args], cwd=project, capture_output=True, text=True, timeout=8)
            assert r.returncode == 37
            assert r.stdout.splitlines() == [str(project),"--cli",name,"--store-id",profiles[name],*args]
        profile("us_harness", "US")
        r = subprocess.run([dest / "claude_us_mb", "--version"], cwd=project, capture_output=True, text=True,
                           env={**env, "MINIBROWSER_HOME": str(project)}, timeout=8)
        assert r.returncode != 0 and "профиль заменён" in r.stderr
        assert not (base / "tunnels").exists()
        print("PASS native commands: exact profile, permissions, no overwrite, cwd, arguments and stale profile")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
