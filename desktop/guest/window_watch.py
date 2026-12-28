"""Watch Openbox's managed Claude windows. The parent starts us after the first one appears.

A minimized window remains in _NET_CLIENT_LIST. Closing the last window in
Electron can unmap it without terminating the app. Allow short replacements
during startup/navigation, and never interpret an X11 query failure as close.
"""
import os
import select
import subprocess
import time

CLOSED = 42
GRACE = 0.6


def has_window():
    try:
        listing = subprocess.run(
            ["wmctrl", "-lx"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=2, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    for line in listing.stdout.splitlines():
        fields = line.split(None, 3)
        if len(fields) < 3 or not fields[0].startswith(b"0x"):
            return None
        if fields[2].lower().endswith(b".com.anthropic.claude"):
            return True
    return False


def watch():
    # Only the root window list is observed. Window titles stay in the guest.
    events = subprocess.Popen(
        ["xprop", "-root", "-spy", "_NET_CLIENT_LIST"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    missing = None
    try:
        while True:
            present = has_window()
            now = time.monotonic()
            if present is not False:
                missing = None
            elif missing is None:
                missing = now
            elif now - missing >= GRACE:
                return CLOSED
            delay = 5 if present else GRACE
            if missing is not None:
                delay = max(0, missing + GRACE - now)
            if events.poll() is not None:
                # Fall back to a periodic query if the subscription ends.
                delay = min(delay, GRACE)
                inputs = [0]
            else:
                inputs = [0, events.stdout]
            changed = select.select(inputs, [], [], delay)[0]
            if 0 in changed:
                return 0
            if events.stdout in changed:
                os.read(events.stdout.fileno(), 16384)
    finally:
        if events.poll() is None:
            events.terminate()
        events.wait()


if __name__ == "__main__":
    raise SystemExit(watch())
