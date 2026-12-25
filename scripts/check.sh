#!/bin/sh
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
(cd "$HERE" && swift build)
"$HERE/.build/debug/OddjobChecks"
sh "$HERE/scripts/build-app.sh"

DEV="$HERE/dist/Oddjob Dev.app"
if [ "$(plutil -extract CFBundleIdentifier raw "$DEV/Contents/Info.plist")" != dev.openadam.oddjob.dev ] ||
   [ "$(plutil -extract CFBundleExecutable raw "$DEV/Contents/Info.plist")" != OddjobDev ] ||
   [ ! -x "$DEV/Contents/MacOS/OddjobDev" ] || [ ! -s "$DEV/Contents/Resources/AppIcon.icns" ]; then
    echo "Invalid development app identity, executable or icon" >&2
    exit 1
fi
codesign --verify --deep --strict "$DEV"
python3 "$HERE/Tests/dispatch_checks.py" "$DEV/Contents/Helpers/oddjob"

SHOT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/oddjob-shots.XXXXXX")
trap 'rm -rf "$SHOT_DIR"' EXIT
"$DEV/Contents/MacOS/OddjobDev" --render-screenshots "$SHOT_DIR"
python3 - "$SHOT_DIR" <<'PY'
import pathlib, struct, sys
root = pathlib.Path(sys.argv[1])
expected = {
    "monitor-active-light.png": 1360,
    "monitor-expanded-light.png": 1360,
    "monitor-history-light.png": 1360,
    "monitor-active-dark.png": 1360,
    "monitor-empty-light.png": 1360,
    "menubar-dropdown-light.png": 624,
    "menubar-preview.png": 720,
}
for name, min_w in expected.items():
    data = (root / name).read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", name
    w, h = struct.unpack(">II", data[16:24])
    assert w >= min_w and h > 0, (name, w, h)
print("Screenshot smoke checks PASS (7 Retina 2x PNGs)")
PY
