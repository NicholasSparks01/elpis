#!/usr/bin/env bash
# Tests storing keys and sign-ins in a real keyring (Linux), in a D-Bus session and home folder made for it, so that the
# keyring of whoever runs it is left alone. Needs gnome-keyring and dbus.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" != --inside ]; then
  cargo test --release --locked -p elpis --test keyring --no-run
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  mkdir -m 700 "$dir/run" "$dir/data"
  # No display: nothing may wait for someone to answer a dialog
  env -u DISPLAY -u WAYLAND_DISPLAY -u ELPIS_SECRETS -u GNOME_KEYRING_CONTROL XDG_RUNTIME_DIR="$dir/run" XDG_DATA_HOME="$dir/data" ELPIS_HOME="$dir/elpis" \
    ELPIS_KEYRING_TEST=1 dbus-run-session -- "$0" --inside
  exit
fi

echo -n test | gnome-keyring-daemon --foreground --unlock --components=secrets --control-directory="$XDG_RUNTIME_DIR/keyring" >/dev/null &
keyring=$!
trap 'kill $keyring' EXIT
for _ in $(seq 50); do
  dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets | grep -q true && break
  sleep 0.1
done
cargo test --release --locked -p elpis --test keyring -- --ignored
