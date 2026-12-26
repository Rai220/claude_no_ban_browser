#!/bin/sh
set -eu
umask 077
mkdir -p "$XDG_RUNTIME_DIR" "$HOME/.config" "$HOME/Downloads" "$HOME/Documents"
if [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
    GSETTINGS_SCHEMA_DIR=$(/usr/bin/python3 -I /opt/mac_places.py)
    if [ -n "${MAC_HOME:-}" ]; then
        export GSETTINGS_SCHEMA_DIR
        cd -- "$MAC_HOME"
    fi
    if [ "${MB_PORTABLE:-0}" = 1 ] && [ -d /workspace ]; then
        if [ ! -e "$HOME/Workspace" ] && [ ! -L "$HOME/Workspace" ]; then
            ln -s /workspace "$HOME/Workspace"
        fi
        cd /workspace
    fi
    exec dbus-run-session -- /bin/sh /opt/desktop.sh
fi
# All sockets live inside a network namespace containing only lo.
Xtigervnc :1 -localhost yes -rfbport -1 -rfbunixpath /tmp/desktop.rfb -SecurityTypes None -nolisten tcp \
    -geometry 1200x820 -depth 24 -desktop 'Claude US' -SendPrimary=0 -SetPrimary=0 \
    -AlwaysShared=1 -NeverShared=0 > /tmp/vnc.log 2>&1 &
for i in $(seq 1 100); do
    if xdpyinfo >/dev/null 2>&1; then break; fi
    sleep .1
done
xdpyinfo >/dev/null
xsetroot -solid '#f6f5f1'
openbox --config-file /opt/openbox.xml >/tmp/wm.log 2>&1 &
websockify --unix-listen=/tmp/desktop.ws --unix-target=/tmp/desktop.rfb >/tmp/ws.log 2>&1 &
export XDG_CURRENT_DESKTOP=GNOME
export GTK_USE_PORTAL=0
export BROWSER=/opt/browser
xdg-mime default com.anthropic.Claude.desktop x-scheme-handler/claude
xdg-mime default paired-browser.desktop x-scheme-handler/http x-scheme-handler/https
gnome-keyring-daemon --unlock --components=secrets >/dev/null
echo "$$" > /tmp/claude.pid
/usr/bin/python3 -I /opt/check.py --launch </dev/null >/dev/null
exec /usr/bin/claude-desktop > /tmp/app.log 2>&1
