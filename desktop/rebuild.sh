#!/bin/sh
# Without a package, build only the signed launcher. It will ask before installing.
set -eu
umask 077
export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
if [ "$#" -gt 2 ]; then
  echo 'Usage: ./rebuild.sh [local-claude-desktop.deb [SSH_PROFILE]]' >&2
  exit 2
fi
if [ "$#" -gt 0 ]; then
  case "$1" in
    /*) deb=$1 ;;
    *) deb=$PWD/$1 ;;
  esac
fi
cd "$(dirname "$0")"
test ! -L .work
mkdir -p .work
chmod 700 .work
stage=$(mktemp -d "$PWD/.work/build.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
if [ "$#" -gt 0 ]; then
  if [ "$#" -eq 2 ]; then set -- --profile "$2"; else set --; fi
  /usr/bin/python3 -IB build_portable.py "$deb" --out "$stage" "$@"
fi
./package.sh "$stage"
