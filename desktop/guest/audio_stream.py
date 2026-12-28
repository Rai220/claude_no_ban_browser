"""A local output stream or a microphone demand signal, scoped to the Mac pipe.

Executed with python3 -I -c from the signed host binary. Detaching the Podman
client alone does not stop an exec process in an otherwise live container.
"""
import os
import select
import subprocess
import sys
import time

AUDIO = ["/bin/sh", "/opt/audio.sh"]
os.environ["LC_ALL"] = "C"


def run_speakers():
    # A missing device at launch must not permanently silence the session.
    if subprocess.run(["pactl", "info"], stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL, timeout=2).returncode:
        subprocess.run([*AUDIO, "start"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, check=True, timeout=4)
    return subprocess.Popen([*AUDIO, "speakers"], stdin=subprocess.DEVNULL)


def watch_recorder(process):
    # Pulse subscriptions also report our own short-lived pactl clients.
    # Only source changes should trigger a new query. The heartbeat covers
    # missed events and lets the Mac close the microphone on a stalled pipe.
    deadline = 0
    while process.poll() is None:
        ready = select.select([0, process.stdout], [], [], max(0, deadline - time.monotonic()))[0]
        if 0 in ready:
            break
        if process.stdout in ready:
            events = os.read(process.stdout.fileno(), 4096)
            if not events:
                break
            if b" on source" not in events and time.monotonic() < deadline:
                continue
        rows = subprocess.check_output(["pactl", "list", "short", "sources"],
                                       stdin=subprocess.DEVNULL, timeout=2)
        states = [row.split()[-1] for row in rows.splitlines()
                  if len(row.split()) >= 3 and row.split()[1] == b"desktop_mic"]
        if len(states) != 1:
            break
        os.write(1, b"1\n" if states[0] == b"RUNNING" else b"0\n")
        deadline = time.monotonic() + 1


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


# The PulseAudio null sink otherwise starts with a two-second buffer. Keep
# its clock running at low latency without opening or reading a microphone.
child = clock = None
try:
    if sys.argv[1:] == ["watch"]:
        with open("/dev/zero", "rb") as silence:
            clock = subprocess.Popen(
                ["pacat", "--client-name=DesktopClock", "--stream-name=Silence",
                 "--raw", "--playback", "--device=desktop_in", "--rate=48000",
                 "--channels=1", "--format=s16le", "--latency-msec=20",
                 "--process-time-msec=10"],
                stdin=silence, stdout=subprocess.DEVNULL)
        child = subprocess.Popen(["pactl", "subscribe"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        watch_recorder(child)
    elif sys.argv[1:] == ["speakers"]:
        child = run_speakers()
        while child.poll() is None and not select.select([0], [], [], 0.25)[0]:
            pass
    else:
        raise SystemExit(2)
finally:
    stop(child)
    stop(clock)
