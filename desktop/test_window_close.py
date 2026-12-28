#!/usr/bin/env python3
"""Run the real Linux client on an isolated display with no network, account or Mac files."""
import argparse
from pathlib import Path
import subprocess as sp
import time

BOOT = """
set -eu
umask 077
mkdir -p "$XDG_RUNTIME_DIR" "$HOME/.config"
Xtigervnc :1 -localhost yes -rfbport -1 -rfbunixpath /tmp/test.rfb -SecurityTypes None \
    -nolisten tcp -geometry 1200x820 -depth 24 >/tmp/vnc.log 2>&1 &
for n in $(seq 1 100); do xdpyinfo >/dev/null 2>&1 && break; sleep .1; done
xdpyinfo >/dev/null
openbox --config-file /opt/openbox.xml >/tmp/wm.log 2>&1 &
printf 'test' | gnome-keyring-daemon --unlock --components=secrets >/dev/null
/usr/bin/claude-desktop >/tmp/client.log 2>&1 &
sleep 90
"""


def check(image):
    cid = sp.check_output([
        "podman", "run", "-d", "--rm", "--pull=never", "--network=none", "--http-proxy=false",
        "--read-only", "--init", "--cap-drop=all", "--cap-add=SYS_CHROOT",
        "--security-opt=no-new-privileges", "--tmpfs=/home/claude:rw,mode=1777", "--shm-size=512m",
        "--env=GDK_SCALE=2", "--entrypoint=/usr/bin/dbus-run-session", image, "--", "sh", "-c", BOOT
    ], text=True, timeout=20).strip()

    def run(*args):
        return sp.check_output(["podman", "exec", cid, *args], text=True, timeout=5).strip()

    def monitor():
        script = (Path(__file__).parent / "guest/window_watch.py").read_text()
        return sp.Popen(["podman", "exec", "-i", cid, "python3", "-I", "-c", script], stdin=sp.PIPE)

    try:
        assert not run("ip", "route")
        for _ in range(60):
            listing = run("sh", "-c", "wmctrl -lx 2>/dev/null || :")
            if ".com.anthropic.claude" in listing.lower():
                break
            time.sleep(.2)
        else:
            raise AssertionError("Desktop window did not appear")
        window = listing.split()[0]
        with monitor() as early:
            early.stdin.close()
            assert early.wait(timeout=4) == 0, "EOF must not signal a user close"
        with monitor() as proc:
            try:
                run("xdotool", "windowminimize", window)
                time.sleep(1.1)
                assert "Iconic" in run("xprop", "-id", window, "WM_STATE")
                assert proc.poll() is None, "minimize closed the window"
                run("wmctrl", "-ia", window)
                run("sh", "-ec", 'xdotool windowunmap "$1"; sleep .15; xdotool windowmap "$1"', "test", window)
                time.sleep(.9)
                assert proc.poll() is None and window in run("wmctrl", "-lx")
                print("PASS minimize, restore, brief unmap and observer EOF")
                start = time.monotonic()
                # Real client close button on a 1200 x 820 X display at scale 2.
                run("xdotool", "mousemove", "1156", "44", "click", "1")
                assert proc.wait(timeout=4) == 42
                assert ".com.anthropic.claude" not in run("wmctrl", "-lx").lower()
                print(f"PASS close detected in {time.monotonic() - start:.2f}s")
            finally:
                proc.stdin.close()
                if proc.poll() is None:
                    proc.wait(timeout=4)
    finally:
        sp.run(["podman", "stop", "-t", "1", cid], stdout=sp.DEVNULL, timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="Local Desktop image ID or image-id file")
    value = parser.parse_args().image
    check(Path(value).read_text().strip() if Path(value).is_file() else value)
