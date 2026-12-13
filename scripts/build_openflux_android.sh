#!/usr/bin/env bash
# Build the pinned upstream gomobile library. No APK keys or remote services required.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
rev=ae3a824a53e97df871e6b495644b0b1d50644f32
mobile_rev=v0.0.0-20260908204917-8b95e45f8d3e
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
ndk=${ANDROID_NDK_HOME:-$sdk/ndk/28.1.13356709}
[[ -d $sdk && -d $ndk ]] || { echo "Android SDK/NDK not found" >&2; exit 1; }
export ANDROID_HOME="$sdk" ANDROID_SDK_ROOT="$sdk" ANDROID_NDK_HOME="$ndk"
export JAVA_TOOL_OPTIONS="-Dfile.encoding=UTF-8 ${JAVA_TOOL_OPTIONS:-}"
export GOTOOLCHAIN=go1.26.6
export GOFLAGS="${GOFLAGS:-} -buildvcs=false"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git init -q "$tmp/core"
git -C "$tmp/core" fetch -q --depth=1 https://github.com/OpenFluxTeam/OpenFlux.git refs/tags/v0.18.0
git -C "$tmp/core" checkout -q --detach FETCH_HEAD
[[ "$(git -C "$tmp/core" rev-parse HEAD)" == "$rev" ]] || { echo "Unexpected OpenFlux revision" >&2; exit 1; }

# A direct profile always requires the modern authenticated Session handshake.
python3 - "$tmp/core/mobile/mobile.go" <<'PYCODE'
import sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.read_text()
old = 'return buildSession(specsJSON, encryptionSecret, false)'
new = 't, _, err := buildSessionWith(specsJSON, encryptionSecret, false, sessionOptions{strict: true})\n\t\treturn t, err'
if s.count(old) != 1:
    raise SystemExit("OpenFlux mobile handshake code changed")
p.write_text(s.replace(old, new))
PYCODE
gofmt -w "$tmp/core/mobile/mobile.go"

export GOBIN="$tmp/bin"
export PATH="$GOBIN:$PATH"
go install "golang.org/x/mobile/cmd/gomobile@$mobile_rev" "golang.org/x/mobile/cmd/gobind@$mobile_rev"
(
  cd "$tmp/core/mobile"
  gomobile bind -target=android/arm64,android/amd64 -androidapi=26 -javapkg=io.openflux.bridge \
    -ldflags="-checklinkname=0 -s -w -extldflags=-Wl,-z,max-page-size=16384" \
    -o "$tmp/openflux.aar" .
)
dir="$root/trusttunnel-android/app/libs"
mkdir -p "$dir"
mv "$tmp/openflux.aar" "$dir/openflux.aar"
printf 'OpenFlux v0.18.0 (%s) -> %s\n' "$rev" "$dir/openflux.aar"
