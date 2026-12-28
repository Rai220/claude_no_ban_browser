#!/bin/sh
set -eu
bin="${MINIBROWSER_BIN:-/Applications/minibrowser.app/Contents/MacOS/minibrowser}"
exec "$bin" --desktop-backend --network-test "$@"
