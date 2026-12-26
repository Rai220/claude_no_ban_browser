#!/bin/sh
# Internal build step. Stage a clean application without copying the build context.
set -eu
umask 077
cd "$(dirname "$0")"
test "$#" -eq 1
stage=$1
case "$stage" in "$PWD"/.work/build.????????) ;; *) exit 2 ;; esac
grep -Eq '^[0-9a-f]{64}$' "$stage/image-id"
app="$stage/Claude US.app"
mkdir "$app"
r="$app/Contents/Resources"
mkdir -p "$app/Contents/MacOS" "$r/viewer"
cp Info.plist "$app/Contents/"
icon=../assets/AppIcon.icns
if [ -f .work/ClaudeUS.icns ]; then icon=.work/ClaudeUS.icns; fi
cp "$icon" "$r/ClaudeUS.icns"
cp -R "$stage/viewer/core" "$stage/viewer/vendor" "$stage/viewer/COPYRIGHT" \
  web/index.html web/viewer.js "$r/viewer/"
cp desktop.py runtime.py mac_home.py mac_tools.py mac_folder.py bridge.py window_server.py companion.py transport.py "$stage/image-id" "$r/"
cp Viewer.swift "$stage/main.swift"
swiftc -warnings-as-errors -O -target arm64-apple-macosx14.0 "$stage/main.swift" MacAccess.swift MacScreen.swift -o "$app/Contents/MacOS/ClaudeUS"
codesign --force --sign - --options runtime --timestamp=none "$app"
codesign --verify --deep --strict --verbose=1 "$app"
target="$PWD/.work/Claude US.app"
if [ -e "$target" ]; then mv "$target" "$stage/previous.app"; fi
if ! mv "$app" "$target"; then
  if [ -e "$stage/previous.app" ]; then mv "$stage/previous.app" "$target"; fi
  exit 1
fi
printf 'Built %s\n' "$target"
