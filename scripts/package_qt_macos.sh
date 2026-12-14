#!/usr/bin/env bash
# Package with the same Qt distribution that built the app.
set -euo pipefail
src=${1:?Usage: package_qt_macos.sh path/to/trusttunnel-qt.app dist}
dest=${2:?Missing output directory}
qt=${QT_ROOT_DIR:?Set QT_ROOT_DIR to the Qt installation used for this build}
test -x "$qt/bin/macdeployqt"
test -x "$src/Contents/MacOS/trusttunnel-qt"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
app="$tmp/trusttunnel-qt.app"
ditto "$src" "$app"
# macOS treats Contents/MacOS children as executable code when signing.
mkdir -p "$app/Contents/Resources"
if [[ -d "$app/Contents/MacOS/assets" ]]; then
  mv "$app/Contents/MacOS/assets" "$app/Contents/Resources/"
fi
"$qt/bin/macdeployqt" "$app" -codesign=- -no-strip -verbose=2

for name in QtCore QtGui QtWidgets QtNetwork QtSvg; do
  test -f "$app/Contents/Frameworks/$name.framework/$name"
done
test -f "$app/Contents/PlugIns/platforms/libqcocoa.dylib"
codesign --verify --deep --strict "$app"
mkdir -p "$dest"
archive="$dest/TrustTunnel-Qt-macOS-arm64.zip"
# Nested archive: Actions artifact transport doesn't preserve .app symlinks.
ditto -c -k --sequesterRsrc --keepParent "$app" "$archive"
mkdir "$tmp/relocated"
ditto -x -k "$archive" "$tmp/relocated"
app="$tmp/relocated/trusttunnel-qt.app"
codesign --verify --deep --strict "$app"
bin="$app/Contents/MacOS/trusttunnel-qt"
lipo -verify_arch arm64 "$bin"

while IFS= read -r -d '' f; do
  if ! file -b "$f" | grep -q 'Mach-O'; then continue; fi
  otool -arch arm64 -L "$f" | awk '/^[[:space:]]/{print $1}' | while IFS= read -r dep; do
    case "$dep" in
      @rpath/*|@loader_path/*|@executable_path/*|/System/Library/*|/usr/lib/*) ;;
      *) echo "Unexpected dependency in $f: $dep" >&2; exit 1 ;;
    esac
  done
done < <(find "$app/Contents" -type f -print0)

# Launch from the unpacked ZIP with no Qt/Homebrew search paths.
mkdir "$tmp/home"
env -i HOME="$tmp/home" PATH=/usr/bin:/bin:/usr/sbin:/sbin \
  DYLD_PRINT_LIBRARIES=1 "$bin" --smoke-test >"$tmp/start.log" 2>&1 ||
  { cat "$tmp/start.log"; exit 1; }
grep -F '/Contents/Frameworks/QtGui.framework/' "$tmp/start.log"
grep -F '/Contents/PlugIns/platforms/libqcocoa.dylib' "$tmp/start.log"
if grep -E '(/opt/homebrew/|/Cellar/).*(Qt[^/]*\.framework|libqcocoa)' "$tmp/start.log"; then
  echo 'Loaded external Qt at runtime' >&2
  exit 1
fi
shasum -a 256 "$archive"
