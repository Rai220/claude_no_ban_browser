#!/bin/sh
# Собирает minibrowser.app с иконкой: target/release/minibrowser.app
#   --install  ещё и установить/обновить /Applications/minibrowser.app
#   SKIP_BUILD=1  не собирать, а упаковать готовый target/release/minibrowser
#                 (CI кладёт туда универсальный arm64+x86_64 бинарник)
set -eu
cd "$(dirname "$0")/.."
if [ -z "${SKIP_BUILD:-}" ]; then
  cargo build --release
fi

APP=target/release/minibrowser.app
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/release/minibrowser "$APP/Contents/MacOS/minibrowser"
cp assets/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>minibrowser</string>
  <key>CFBundleDisplayName</key><string>minibrowser</string>
  <key>CFBundleIdentifier</key><string>local.minibrowser</string>
  <key>CFBundleExecutable</key><string>minibrowser</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.productivity</string>
</dict>
</plist>
PLIST
# Подпись ad-hoc, чтобы macOS не ругалась на повреждённый бандл.
codesign --force --sign - "$APP" >/dev/null 2>&1 || echo "codesign не выполнен (не критично)"
echo "Готово: $APP"

if [ "${1:-}" = "--install" ]; then
  DEST=/Applications/minibrowser.app
  if pgrep -f "$DEST/Contents/MacOS/minibrowser" >/dev/null 2>&1; then
    echo "minibrowser запущен из $DEST — закройте его окна и повторите" >&2
    exit 1
  fi
  rm -rf "$DEST"
  ditto "$APP" "$DEST"
  echo "Установлено: $DEST"
fi
