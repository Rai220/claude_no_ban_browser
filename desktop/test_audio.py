#!/usr/bin/env python3
"""Synthetic PCM in both directions. No Mac audio devices, home mounts or network."""
import argparse
import math
import struct
import subprocess as sp
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

RATE = 48000
FREQ = 937
AUDIO = ["/bin/sh", "/opt/audio.sh"]


def signal(channels):
    return b"".join(struct.pack("<h", round(7000 * math.sin(2 * math.pi * FREQ * i / RATE))) * channels
                    for i in range(RATE))


def verify(data, channels):
    # Count 20 ms frames with a strong matching tone, independent of initial latency.
    block = 960
    wave = [complex(math.cos(i * 2 * math.pi * FREQ / RATE), math.sin(i * 2 * math.pi * FREQ / RATE))
            for i in range(block)]
    samples = [s[0] for s in struct.iter_unpack("<h", data[:len(data)//2*2])][::channels]
    hits = 0
    for start in range(0, len(samples) - block, block):
        level = abs(sum(x * y for x, y in zip(samples[start:start+block], wave))) / block
        hits += level > 1600
    if hits < 30:
        raise RuntimeError(f"Only {hits * 20} ms of the test signal received")
    return hits * 20


def check(image):
    cid = sp.check_output([
        "podman", "run", "-d", "--rm", "--pull=never", "--network=none", "--http-proxy=false",
        "--init", "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges",
        "--tmpfs=/home/claude:rw,mode=1777", "--shm-size=512m",
        "--env=PULSE_SERVER=unix:/tmp/runtime-claude/audio.sock",
        "--env=PULSE_COOKIE=/tmp/runtime-claude/audio.cookie",
        "--entrypoint=/usr/bin/sleep", image, "90"
    ], text=True, timeout=20).strip()

    def run(args, data=None, expected=0):
        process = sp.run(["podman", "exec", "-i", cid, *args], input=data or b"",
                         stdout=sp.PIPE, timeout=15)
        if process.returncode != expected:
            raise RuntimeError(f"{args[0]} failed: {process.returncode}")
        return process.stdout

    try:
        run([*AUDIO, "start"])
        assert run(["pactl", "get-default-source"]).strip() == b"desktop_mic"
        assert run(["pactl", "get-default-sink"]).strip() == b"desktop_out"
        interfaces = run(["ip", "-o", "link", "show"]).splitlines()
        assert len(interfaces) == 1 and b": lo:" in interfaces[0]
        assert not run(["ip", "route", "show"])
        pcm = ["--raw", "--rate=48000", "--format=s16le", "--latency-msec=40", "--process-time-msec=10"]
        # The Mac starts these helpers before a recording is requested.
        supervisor = (Path(__file__).parent / "guest" / "audio_stream.py").read_text()

        def stream(role, duration):
            with sp.Popen(["podman", "exec", "-i", cid, "/usr/bin/python3", "-I", "-c",
                           supervisor, role], stdin=sp.PIPE, stdout=sp.PIPE) as bridge:
                with ThreadPoolExecutor(1) as reader:
                    data = reader.submit(bridge.stdout.read)
                    try:
                        time.sleep(duration)
                        assert bridge.poll() is None
                        bridge.stdin.close()
                        assert bridge.wait(timeout=4) == 0
                        return data.result(timeout=3)
                    finally:
                        if bridge.poll() is None:
                            bridge.kill()

        # Use the guest defaults as a regular application would.
        with ThreadPoolExecutor(3) as workers:
            watcher = workers.submit(stream, "watch", 8.5)
            output = workers.submit(stream, "speakers", 4)
            time.sleep(1.2)
            run(["pacat", *pcm, "--channels=2"], signal(2))
            print("PASS speaker PCM", verify(output.result(), 2), "ms", flush=True)
            mic = workers.submit(run, ["timeout", "3", "parec", *pcm, "--channels=1"], None, 124)
            time.sleep(0.55)
            run([*AUDIO, "mic"], signal(1))
            captured = mic.result()
            # A 2 s cold sink delay leaves ~1 s of PCM in this 3 s window.
            assert len(captured) >= 2 * RATE * 2, "microphone startup was too slow"
            print("PASS mic PCM", verify(captured, 1), "ms", flush=True)
            states = watcher.result().splitlines()
            assert states[0] == states[-1] == b"0" and b"1" in states, states
            print("PASS mic demand idle -> recording -> idle")
        assert not {b"parec", b"pacat"}.intersection(run(["ps", "-e", "-o", "comm"]).splitlines())
        print("PASS stream helpers exit on EOF")
    finally:
        sp.run(["podman", "stop", "-t", "1", cid], stdout=sp.DEVNULL, timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="Local Desktop image ID or image-id file")
    value = parser.parse_args().image
    check(Path(value).read_text().strip() if Path(value).is_file() else value)
