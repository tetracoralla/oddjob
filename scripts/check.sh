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
python3 "$HERE/Tests/portable_cross_checks.py" "$DEV/Contents/Helpers/oddjob"
NODE_BIN=$(command -v node 2>/dev/null || true)
[ -n "$NODE_BIN" ] || NODE_BIN="$HOME/.local/bin/node"
"$NODE_BIN" "$HERE/Tests/deliverables_checks.mjs" "$DEV/Contents/Helpers/oddjob"

for manifest in \
    "$HERE/plugin.json" \
    "$HERE/package.json" \
    "$HERE/screenshots.json" \
    "$HERE/.claude-plugin/plugin.json" \
    "$HERE/.claude-plugin/marketplace.json" \
    "$HERE/.codex-plugin/plugin.json" \
    "$HERE/.agents/plugins/marketplace.json"
do
    python3 -m json.tool "$manifest" >/dev/null
done
python3 - "$HERE" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
shots = json.loads((root / "screenshots.json").read_text())
pkg_files = json.loads((root / "package.json").read_text()).get("files", [])
assert isinstance(shots, list) and 1 <= len(shots) <= 8, shots
for rel in shots:
    assert isinstance(rel, str) and not rel.startswith("/") and ".." not in pathlib.PurePosixPath(rel).parts, rel
    assert (root / rel).is_file(), rel
    covered = any(
        entry == rel or rel.startswith(entry.rstrip("/") + "/")
        for entry in pkg_files
    )
    assert covered, f"Screenshot {rel} is missing from package.json files allowlist"
PY
if command -v node >/dev/null 2>&1; then
    node --input-type=module -e '
      import { name, inject, apply } from "'"$HERE"'/lib/dsh-plugin.mjs";
      let factory = null;
      apply({ skills: { registerProvider: (fn) => { factory = fn; } } });
      if (name !== "oddjob" || inject[0] !== "skills" || !factory) process.exit(1);
      const prov = factory();
      const list = await prov.list();
      if (list.length !== 1 || list[0].name !== "oddjob" || list[0].rank !== 600) process.exit(1);
      const def = await prov.get(list[0]);
      if (!def.content.startsWith("# Oddjob") || def.content.includes("---\nname:")) process.exit(1);
      console.log("Plugin manifests & DSH skill provider checks PASS");
    '
fi

SHOT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/oddjob-shots.XXXXXX")
trap 'rm -rf "$SHOT_DIR"' EXIT
"$DEV/Contents/MacOS/OddjobDev" --render-screenshots "$SHOT_DIR"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -u "$DEV" >/dev/null 2>&1 || true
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
