#!/bin/sh
# A regular build only ever produces the development app.
set -eu

cd "$(dirname "$0")/.."
INSTALL=0
FAIL_IF_BUSY=0
PACKAGE_OUT=""
case "$#:${1:-}:${2:-}" in
    0::)
        DIR="$PWD/dist"
        NAME="Oddjob Dev"
        EXE=OddjobDev
        ID=dev.openadam.oddjob.dev
        ;;
    1:--install:)
        INSTALL=1
        DIR="$HOME/Applications"
        LINK="$HOME/.local/bin/oddjob"
        NAME="Oddjob"
        EXE=Oddjob
        ID=dev.openadam.oddjob
        ;;
    2:--install:--fail-if-busy)
        INSTALL=1
        FAIL_IF_BUSY=1
        DIR="$HOME/Applications"
        LINK="$HOME/.local/bin/oddjob"
        NAME="Oddjob"
        EXE=Oddjob
        ID=dev.openadam.oddjob
        ;;
    2:--package:*)
        PACKAGE_OUT="$2"
        DIR="$(mktemp -d "${TMPDIR:-/tmp}/oddjob-pkg.XXXXXX")"
        NAME="Oddjob"
        EXE=Oddjob
        ID=dev.openadam.oddjob
        ;;
    *) echo "usage: $0 [--install [--fail-if-busy] | --package OUT.zip]" >&2; exit 2 ;;
esac

TARGET="$DIR/$NAME.app"

if [ "$INSTALL" -eq 1 ]; then
    CLI="$TARGET/Contents/Helpers/oddjob"
    if { [ -e "$LINK" ] || [ -L "$LINK" ]; } && [ "$(readlink "$LINK" 2>/dev/null || true)" != "$CLI" ]; then
        if ! { [ -f "$LINK" ] && [ ! -L "$LINK" ] && file -b "$LINK" 2>/dev/null | grep -q "Mach-O" && "$LINK" --help 2>/dev/null | grep -q "^oddjob launch --job-id "; }; then
            echo "Refusing to replace unrelated CLI at $LINK" >&2
            exit 1
        fi
    fi
    mkdir -p "$(dirname "$LINK")"
fi
if [ -L "$TARGET" ] || { [ -e "$TARGET" ] &&
    [ "$(plutil -extract CFBundleIdentifier raw "$TARGET/Contents/Info.plist")" != "$ID" ]; }; then
    echo "Refusing to replace unrelated app or symlink at $TARGET" >&2
    exit 1
fi

swift build -c release --arch arm64 --product OddjobApp
swift build -c release --arch arm64 --product oddjob
BIN="$(swift build -c release --arch arm64 --show-bin-path)"
mkdir -p "$DIR"
STAGE=$(mktemp -d "$DIR/.oddjob.XXXXXX")
if [ -n "$PACKAGE_OUT" ]; then
    trap 'rm -rf "$STAGE" "$DIR"' EXIT
else
    trap 'rm -rf "$STAGE"' EXIT
fi
APP="$STAGE/$NAME.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Helpers"
install -m 755 "$BIN/OddjobApp" "$APP/Contents/MacOS/$EXE"
install -m 755 "$BIN/oddjob" "$APP/Contents/Helpers/oddjob"
codesign --force --sign - --identifier "$ID.cli" "$APP/Contents/Helpers/oddjob"

ICONS="$STAGE/AppIcon.iconset"
mkdir "$ICONS"
for size in 16 32 128 256 512; do
    sips -s format png -z "$size" "$size" Resources/AppIcon.svg --out "$ICONS/icon_${size}x${size}.png" >/dev/null
    double=$((size * 2))
    sips -s format png -z "$double" "$double" Resources/AppIcon.svg --out "$ICONS/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$ICONS" -o "$APP/Contents/Resources/AppIcon.icns"

cat >"$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>zh_CN</string>
    <key>CFBundleExecutable</key><string>$EXE</string>
    <key>CFBundleIdentifier</key><string>$ID</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>$NAME</string>
    <key>CFBundleDisplayName</key><string>$NAME</string>
    <key>CFBundleIconFile</key><string>AppIcon.icns</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>0.8.0</string>
    <key>CFBundleVersion</key><string>15</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSPrincipalClass</key><string>NSApplication</string>
</dict>
</plist>
EOF

codesign --force --sign - "$APP"
codesign --verify --deep --strict "$APP"

# Wait until zero dispatched Oddjob tasks are running or notifying before swapping the installed app.
RUNNING_INFO=""
if [ "$INSTALL" -eq 1 ]; then
    if [ "$FAIL_IF_BUSY" -eq 1 ]; then
        "$APP/Contents/Helpers/oddjob" wait-idle --fail-if-busy
    else
        "$APP/Contents/Helpers/oddjob" wait-idle
    fi

    RUNNING_INFO=$(swift - "$ID" "$TARGET" <<'SWIFT'
import AppKit
import CoreGraphics
import Foundation

let args = Array(CommandLine.arguments.dropFirst())
let bundleId = args[0]
let targetPath = URL(fileURLWithPath: args[1]).standardizedFileURL.resolvingSymlinksInPath().path
let windows = (CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]]) ?? []

for app in NSRunningApplication.runningApplications(withBundleIdentifier: bundleId) {
    guard let url = app.bundleURL?.standardizedFileURL.resolvingSymlinksInPath().path, url == targetPath else {
        continue
    }
    let pid = app.processIdentifier
    let visible = windows.contains { info in
        guard let owner = info[kCGWindowOwnerPID as String] as? Int32, owner == pid,
              let layer = info[kCGWindowLayer as String] as? Int, layer == 0,
              let bounds = info[kCGWindowBounds as String] as? [String: Any],
              let height = bounds["Height"] as? Double else {
            return false
        }
        return height >= 120
    }
    print("\(pid) \(visible ? 1 : 0)")
}
SWIFT
    )
fi

# Keep the previous bundle in place until the complete new bundle has passed verification.
if [ -e "$TARGET" ]; then
    swift - "$TARGET" "$APP" <<'SWIFT'
import Foundation
let urls = CommandLine.arguments.dropFirst().map { URL(fileURLWithPath: $0) }
_ = try FileManager.default.replaceItemAt(urls[0], withItemAt: urls[1])
SWIFT
else
    mv "$APP" "$TARGET"
fi

if [ -n "$PACKAGE_OUT" ]; then
    mkdir -p "$(dirname "$PACKAGE_OUT")"
    rm -f "$PACKAGE_OUT"
    /usr/bin/ditto -c -k --sequesterRsrc --keepParent "$TARGET" "$PACKAGE_OUT"
    rm -rf "$DIR"
    echo "Packaged: $PACKAGE_OUT"
    exit 0
fi

if [ "$INSTALL" -eq 1 ]; then
    ln -sfn "$CLI" "$LINK"
    "$LINK" --help >/dev/null
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$TARGET"
    mdimport -i "$TARGET"
    if [ -n "$RUNNING_INFO" ]; then
        HAD_WINDOW=0
        printf '%s\n' "$RUNNING_INFO" | while read -r OLD_PID WIN_FLAG; do
            [ -n "$OLD_PID" ] || continue
            kill -TERM "$OLD_PID" 2>/dev/null || true
            i=0
            while kill -0 "$OLD_PID" 2>/dev/null && [ "$i" -lt 30 ]; do
                sleep 0.1
                i=$((i + 1))
            done
        done
        if printf '%s\n' "$RUNNING_INFO" | awk '$2 == 1 { found = 1 } END { exit(found ? 0 : 1) }'; then
            HAD_WINDOW=1
        fi
        if [ "$HAD_WINDOW" -eq 1 ]; then
            /usr/bin/open -g "$TARGET"
        else
            /usr/bin/open -g "$TARGET" --args --background
        fi
    fi
    if launchctl print "gui/$(id -u)/dev.openadam.oddjob.worker" >/dev/null 2>&1; then
        launchctl kickstart -k "gui/$(id -u)/dev.openadam.oddjob.worker" >/dev/null 2>&1 || true
    fi
else
    : > "$DIR/.metadata_never_index"
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -u "$TARGET" >/dev/null 2>&1 || true
fi
echo "Built: $TARGET"
