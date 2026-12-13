#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname -- "$HERE")"
DEST="${1:-$ROOT/dist-liquid-macos}"
ARCH="$(uname -m)"
case "$ARCH" in
    arm64) TARGET=aarch64-apple-darwin;;
    x86_64) TARGET=x86_64-apple-darwin;;
    *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1;;
esac
SDK="$(xcrun --sdk macosx --show-sdk-path)"
SDK_VER="$(xcrun --sdk macosx --show-sdk-version)"
if [[ "${SDK_VER%%.*}" -lt 26 ]]; then
    echo "Install Xcode with the macOS 26 SDK (found $SDK_VER)." >&2; exit 1
fi
TOOLCHAIN="${RUST_TOOLCHAIN:-1.95.0}"
APP="$DEST/FireTunnel.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
export MACOSX_DEPLOYMENT_TARGET=15.0
export CARGO_TARGET_DIR="$ROOT/openflux-rust/target"
cargo "+$TOOLCHAIN" build --manifest-path "$ROOT/openflux-rust/Cargo.toml" --locked --target "$TARGET" --release --lib
xcrun swiftc -swift-version 5 -parse-as-library -O -sdk "$SDK" -target "${ARCH}-apple-macos15.0" \
    -import-objc-header "$ROOT/openflux-rust/include/firetunnel.h" \
    "$HERE/Sources/FireTunnel.swift" "$CARGO_TARGET_DIR/$TARGET/release/libopenflux_rust.a" \
    -framework SwiftUI -framework AppKit -framework Security -framework CoreFoundation -lSystem \
    -o "$APP/Contents/MacOS/FireTunnel"
cp "$HERE/Info.plist" "$APP/Contents/Info.plist"
cp "$ROOT/openflux-rust/LICENSE" "$APP/Contents/Resources/LICENSE.txt"
xcrun swift "$HERE/make_icon.swift" "$DEST/FireTunnel.iconset"
iconutil -c icns "$DEST/FireTunnel.iconset" -o "$APP/Contents/Resources/AppIcon.icns"
codesign --force --sign - "$APP"
codesign --verify --strict --verbose=2 "$APP"
echo "$APP"
