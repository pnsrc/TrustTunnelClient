#!/usr/bin/env python3
"""Stage pinned Windows x64 runtime components into the FireTunnel package."""
import argparse
import hashlib
import io
from pathlib import Path
import urllib.request
from zipfile import ZipFile

TAG = "v0.18.0"
COMMIT = "ae3a824a53e97df871e6b495644b0b1d50644f32"
BASE = "https://github.com/OpenFluxTeam/OpenFlux"
OPENFLUX = (
    f"{BASE}/releases/download/{TAG}/openflux-windows-amd64.exe",
    "f498bb3a81cd371c5808e4519a092d1e659f24a5f9bbbe7be4962b2ab3d8328b",
    40 * 1024 * 1024,
)
SOURCE = (
    f"https://codeload.github.com/OpenFluxTeam/OpenFlux/tar.gz/{COMMIT}",
    "03f7801dceeb01196316c5175ac62c5faded3200866aaa71e88fdf21bebce6ef",
    20 * 1024 * 1024,
)
WINTUN = (
    "https://www.wintun.net/builds/wintun-0.14.1.zip",
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
    2 * 1024 * 1024,
)
RAW = f"https://raw.githubusercontent.com/OpenFluxTeam/OpenFlux/{COMMIT}"


def download(url, limit):
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "FireTunnel-build"})
            with urllib.request.urlopen(request, timeout=60) as response:
                data = response.read(limit + 1)
            break
        except OSError:
            if attempt == 2:
                raise
    if not data or len(data) > limit:
        raise ValueError(f"Unexpected download size: {url}")
    return data


def pinned(spec, local=None):
    url, digest, limit = spec
    if local is None:
        data = download(url, limit)
    else:
        with local.open("rb") as file:
            data = file.read(limit + 1)
    if len(data) > limit or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"SHA-256 mismatch: {local or url}")
    return data


def stage(destination, openflux=None, wintun=None):
    engine = pinned(OPENFLUX, openflux)
    with ZipFile(io.BytesIO(pinned(WINTUN, wintun))) as archive:
        dll = archive.read("wintun/bin/amd64/wintun.dll")
        wintun_license = archive.read("wintun/LICENSE.txt")
    notices = {name: download(f"{RAW}/{name}", 128 * 1024) for name in ("LICENSE", "NOTICE")}
    source = (
        f"OpenFlux {TAG} (unmodified upstream executable, GPL-3.0-or-later)\n"
        f"Corresponding source: {BASE}/archive/{COMMIT}.tar.gz\n"
        f"Upstream build workflow: {BASE}/blob/{COMMIT}/.github/workflows/release.yml\n"
    )
    folder = destination / "openflux"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "openflux.exe").write_bytes(engine)
    (folder / "SOURCE.txt").write_text(source, encoding="utf-8")
    for name, data in notices.items():
        (folder / name).write_bytes(data)
    (destination / "wintun.dll").write_bytes(dll)
    (destination / "WINTUN_LICENSE.txt").write_bytes(wintun_license)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--openflux", type=Path, help="Reuse a SHA-256 verified local vendor binary")
    parser.add_argument("--wintun", type=Path, help="Reuse a SHA-256 verified local vendor archive")
    parser.add_argument("--source-out", type=Path, help="Stage corresponding OpenFlux source alongside releases")
    args = parser.parse_args()
    stage(args.destination, args.openflux, args.wintun)
    if args.source_out:
        args.source_out.write_bytes(pinned(SOURCE))
