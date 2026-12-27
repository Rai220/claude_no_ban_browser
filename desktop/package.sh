#!/bin/sh
# Internal build step. Stage a clean application without copying the build context.
set -eu
umask 077
cd "$(dirname "$0")"
test "$#" -eq 1
stage=$1
case "$stage" in "$PWD"/.work/build.????????) ;; *) exit 2 ;; esac
app="$stage/Claude US.app"
mkdir "$app"
r="$app/Contents/Resources"
mkdir -p "$app/Contents/MacOS" "$r/guest" "$r/web"
cp Info.plist "$app/Contents/"
icon=../assets/AppIcon.icns
if [ -f .work/ClaudeUS.icns ]; then icon=.work/ClaudeUS.icns; fi
cp "$icon" "$r/ClaudeUS.icns"
if [ -f "$stage/image-id" ]; then
  grep -Eq '^[0-9a-f]{64}$' "$stage/image-id"
  cp -R "$stage/viewer" "$stage/image-id" "$r/"
fi
cp desktop.py runtime.py mac_home.py mac_tools.py mac_folder.py bridge.py window_server.py \
  companion.py transport.py deps.py download.py updates.py build_portable.py \
  Containerfile Containerfile.base Containerfile.package "$r/"
cp guest/managed-settings.json guest/chromium.json guest/check.py guest/desktop.sh guest/browser \
  guest/openbox.xml guest/mac_places.py guest/tools_server.py guest/paired-browser.desktop \
  guest/handoff.py "$r/guest/"
cp web/index.html web/viewer.js "$r/web/"
cp Viewer.swift "$stage/main.swift"
swiftc -warnings-as-errors -O -target "$(uname -m)-apple-macosx14.0" "$stage/main.swift" MacAccess.swift MacScreen.swift -o "$app/Contents/MacOS/ClaudeUS"
codesign --force --sign - --options runtime --timestamp=none "$app"
codesign --verify --deep --strict --verbose=1 "$app"
target="$PWD/.work/Claude US.app"
if [ -e "$target" ]; then mv "$target" "$stage/previous.app"; fi
if ! mv "$app" "$target"; then
  if [ -e "$stage/previous.app" ]; then mv "$stage/previous.app" "$target"; fi
  exit 1
fi
printf 'Built %s\n' "$target"
