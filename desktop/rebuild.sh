#!/bin/sh
# Assemble the optional macOS companion locally. The vendor package is user-supplied.
set -eu
umask 077
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
if [ "$#" -ne 1 ] || [ ! -f "$1" ] || [ ! -r "$1" ]; then
  echo 'Usage: ./rebuild.sh /path/to/claude-desktop_arm64.deb' >&2
  exit 2
fi
case "$1" in
  /*) deb=$1 ;;
  *) deb=$PWD/$1 ;;
esac
cd "$(dirname "$0")"
test ! -L .work
mkdir -p .work
chmod 700 .work
stage=$(mktemp -d "$PWD/.work/build.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$stage/base" "$stage/package" "$stage/session" "$stage/viewer"
cp "$deb" "$stage/package/claude.deb"
# Check the same pin on the Mac before starting Podman and inside the offline build.
pin=$(awk '/\/tmp\/claude.deb.*sha256sum/ {print substr($2, 2, 64)}' Containerfile.package)
printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{64}$'
if [ "$(shasum -a 256 "$stage/package/claude.deb" | cut -d' ' -f1)" != "$pin" ]; then
  echo 'Unexpected Claude Desktop package. Check the version and ARM64 checksum in Containerfile.package.' >&2
  exit 1
fi

# Only the dependency layer has network access. Its context contains one file.
cp Containerfile.base "$stage/base/Containerfile"
cp Containerfile.package "$stage/package/Containerfile"
cp guest/managed-settings.json guest/chromium.json "$stage/package/"
cp Containerfile guest/check.py guest/desktop.sh guest/browser guest/openbox.xml \
  guest/mac_places.py guest/tools_server.py guest/paired-browser.desktop guest/handoff.py bridge.py "$stage/session/"
# Files imported by COPY are owned by root. UID 1000 must be able to read them.
chmod 644 "$stage/package/managed-settings.json" "$stage/package/chromium.json" "$stage/session/"*
chmod 755 "$stage/session/browser"
machine=podman-machine-default
if [ "$(podman machine inspect "$machine" --format '{{.State}}')" = stopped ]; then
  podman machine start "$machine"
fi
test "$(podman machine inspect "$machine" --format '{{.Rootful}}')" = false
sock=$(podman machine inspect "$machine" --format '{{.ConnectionInfo.PodmanSocket.Path}}')
test -S "$sock"
local_podman() { podman --url "unix://$sock" "$@"; }
test "$(local_podman info --format '{{.Host.Arch}}')" = arm64
test "$(local_podman info --format '{{.Host.Security.Rootless}}')" = true
local_podman build --arch arm64 -t localhost/claude-us-base:1 "$stage/base"
local_podman build --network=none --pull=never -t localhost/claude-us-package:20.3155.1 "$stage/package"
local_podman build --network=none --pull=never -t localhost/claude-us-desktop:20.3155.1 "$stage/session"
local_podman image inspect --format '{{.Id}}' localhost/claude-us-desktop:20.3155.1 > "$stage/image-id"
local_podman run --rm --pull=never --network=none localhost/claude-us-base:1 \
  tar -C /usr/share/novnc -cf - core vendor > "$stage/novnc.tar"
tar -xf "$stage/novnc.tar" -C "$stage/viewer"
local_podman run --rm --pull=never --network=none localhost/claude-us-base:1 \
  cat /usr/share/doc/novnc/copyright > "$stage/viewer/COPYRIGHT"
./package.sh "$stage"
