#!/bin/sh
# All these processes run as uid 1000 in the same networkless guest.
set -eu
umask 077
export LC_ALL=C
export PULSE_SERVER=unix:/tmp/runtime-claude/audio.sock
export PULSE_COOKIE=/tmp/runtime-claude/audio.cookie
case "$1" in
    start)
        mkdir -p "$XDG_RUNTIME_DIR"
        # Use only the two virtual devices and a private Unix socket.
        env -u PULSE_SERVER pulseaudio --daemonize=yes --exit-idle-time=-1 --use-pid-file=no \
            --realtime=no --high-priority=no --disable-shm=yes --disallow-exit=yes \
            --disallow-module-loading=yes --log-target=file:/tmp/desktop-pulse.log -nF /opt/desktop.pa
        test "$(pactl get-default-sink)" = desktop_out
        test "$(pactl get-default-source)" = desktop_mic
        ;;
    speakers)
        exec parec --raw --format=s16le --rate=48000 --channels=2 --latency-msec=40 \
             --process-time-msec=10 --device=desktop_out.monitor
        ;;
    mic)
        exec pacat --playback --raw --format=s16le --rate=48000 --channels=1 --latency-msec=40 \
             --process-time-msec=10 --device=desktop_in
        ;;
    *) exit 2 ;;
esac
