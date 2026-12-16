#!/bin/sh
# Build on macOS with Xcode Command Line Tools. No package manager is required.
set -eu
cd "$(dirname "$0")/.."
build=$(mktemp -d "${TMPDIR:-/tmp}/strata-build.XXXXXXXX")
app=STRATA.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
compile() {
    xcrun clang -isysroot "$(xcrun --sdk macosx --show-sdk-path)" -fobjc-arc \
        -mmacosx-version-min=11.0 -Wall -Wextra -O2 "$@"
}
compile macos/Icon.m -framework Foundation -framework CoreGraphics -framework ImageIO -o "$build/icon"
"$build/icon" "$build/STRATA.icns"
compile macos/STRATA.m -arch arm64 -arch x86_64 -framework AppKit -framework WebKit -o "$build/STRATA"
install -m 644 macos/Info.plist "$app/Contents/Info.plist"
install -m 644 "$build/STRATA.icns" "$app/Contents/Resources/STRATA.icns"
install -m 755 "$build/STRATA" "$app/Contents/MacOS/STRATA"
codesign --force --sign - --timestamp=none "$app"
codesign --verify --strict "$app"
printf 'Built %s/%s\n' "$PWD" "$app"
