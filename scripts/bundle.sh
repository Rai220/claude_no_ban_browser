#!/bin/sh
# Package the same Rust executable for the browser and the native Desktop window.
# SKIP_BUILD=1 uses the prebuilt binary, including the universal binary from CI.
set -eu
cd "$(dirname "$0")/.."
if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != "--install" ]; }; then
  echo "Usage: ./scripts/bundle.sh [--install]" >&2
  exit 2
fi
if [ -z "${SKIP_BUILD:-}" ]; then
  cargo build --locked --release
fi

VERSION=$(sed -nE 's/^version = "([0-9]+\.[0-9]+\.[0-9]+)"$/\1/p' Cargo.toml | head -1)
test -n "$VERSION"
BIN=target/release/minibrowser
test -f "$BIN" && test -x "$BIN" || { echo "Нужен готовый бинарник $BIN" >&2; exit 1; }
APP="$PWD/target/release/minibrowser.app"
DEST=/Applications/minibrowser.app
HELPER='Contents/Helpers/Claude Desktop.app'

verify() {
  /usr/bin/codesign --verify --all-architectures --deep --strict "$1/$HELPER"
  /usr/bin/codesign --verify --all-architectures --deep --strict "$1"
}

# Stage on the destination filesystem. Keep the previous directory in place
# until the replacement has been signed and checked. Restore on a failed move.
cleanup() {
  if [ -n "$stage" ] && [ -d "$stage" ]; then
    if [ -d "$stage/previous.app" ] && [ ! -e "$destination" ]; then
      /bin/mv "$stage/previous.app" "$destination" || {
        echo "Сохранена предыдущая версия в $stage/previous.app" >&2
        return 1
      }
    fi
    /usr/bin/find "$stage" -depth -delete
  fi
}
stage=
destination="$APP"
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

publish() {
  if [ -L "$destination" ]; then
    echo "Нельзя заменять символическую ссылку $destination" >&2
    exit 1
  fi
  if [ -e "$destination" ]; then
    plist="$destination/Contents/Info.plist"
    if [ ! -f "$destination/Contents/MacOS/minibrowser" ] ||
       [ "$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$plist")" != local.minibrowser ]; then
      echo "Каталог $destination занят другим приложением." >&2
      exit 1
    fi
    if [ "$destination" = "$DEST" ]; then
      if /usr/bin/pgrep -f '^/Applications/minibrowser\.app/Contents/' >/dev/null; then
        echo "Закройте окна minibrowser перед обновлением." >&2
        exit 1
      elif [ "$?" -ne 1 ]; then
        echo "Не удалось проверить, закрыт ли minibrowser." >&2
        exit 1
      fi
      backup=$(mktemp -d "$PWD/target/minibrowser-backup.XXXXXXXX")
      /usr/bin/ditto "$destination" "$backup/minibrowser.app"
      echo "Резервная копия — $backup/minibrowser.app"
    fi
    /bin/mv "$destination" "$stage/previous.app"
  fi
  /bin/mv "$stage/minibrowser.app" "$destination"
  cleanup
  stage=
}

stage=$(mktemp -d "$PWD/target/release/.bundle.XXXXXXXX")
browser="$stage/minibrowser.app"
helper="$browser/$HELPER"
mkdir -p "$browser/Contents/MacOS" "$browser/Contents/Resources" \
         "$helper/Contents/MacOS" "$helper/Contents/Resources"
/bin/cp -X "$BIN" "$browser/Contents/MacOS/minibrowser"
/bin/cp -X "$BIN" "$helper/Contents/MacOS/ClaudeUS"
# Generate all Finder and Retina sizes from the same PNG used by the running browser.
iconset="$stage/BrowserIcon.iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
  /usr/bin/sips -z "$size" "$size" assets/browser-icon.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
  pixels=$((size * 2))
  /usr/bin/sips -z "$pixels" "$pixels" assets/browser-icon.png --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
/usr/bin/iconutil -c icns "$iconset" -o "$browser/Contents/Resources/BrowserIcon.icns"
/bin/cp -X assets/AppIcon.icns "$helper/Contents/Resources/ClaudeUS.icns"
sed "s/@VERSION@/$VERSION/g" desktop/Info.plist > "$helper/Contents/Info.plist"
cat > "$browser/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>minibrowser</string>
  <key>CFBundleDisplayName</key><string>minibrowser</string>
  <key>CFBundleIdentifier</key><string>local.minibrowser</string>
  <key>CFBundleExecutable</key><string>minibrowser</string>
  <key>CFBundleIconFile</key><string>BrowserIcon.icns</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.productivity</string>
</dict>
</plist>
PLIST

# Sign nested code first. Never publish a partially signed bundle.
for bundle in "$helper" "$browser"; do
  /usr/bin/plutil -lint "$bundle/Contents/Info.plist"
  /usr/bin/codesign --force --sign - --timestamp=none "$bundle"
done
verify "$browser"
publish
echo "Готово — $APP"

if [ "${1:-}" = "--install" ]; then
  destination="$DEST"
  stage=$(mktemp -d /Applications/.minibrowser.XXXXXXXX)
  /usr/bin/ditto "$APP" "$stage/minibrowser.app"
  verify "$stage/minibrowser.app"
  publish
  echo "Установлено — $DEST"
fi
