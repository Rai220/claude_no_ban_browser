#!/bin/sh
set -eu
app="$HOME/Applications/Claude US.app"
/usr/bin/codesign --verify --deep --strict "$app"
exec /usr/bin/python3 -IB "$app/Contents/Resources/desktop.py" --network-test "$@"
