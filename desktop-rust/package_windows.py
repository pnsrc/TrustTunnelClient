"""Bundle only the two pinned console engines alongside the native Windows UI."""
import hashlib
import io
from pathlib import Path
import shutil
import sys
import zipfile

src = Path(__file__).resolve().parent
sys.path.insert(0, str(src.parent / "scripts"))
from stage_windows_runtime import OPENFLUX, RAW, SOURCE, download, pinned

TRUST = (
    "https://github.com/TrustTunnel/TrustTunnelClient/releases/download/v1.3.0/"
    "trusttunnel_client-v1.3.0-windows-x86_64.zip",
    "3c149e575fc3614cc184030b6a5188dc57f3d9c5cb91a264de6206d4416e5338",
    10 * 1024 * 1024,
)

exe, dist = map(Path, sys.argv[1:])
dist.mkdir(exist_ok=True, parents=True)
root = dist / "FireTunnel-Rust"
engines = root / "engines"
engines.mkdir(parents=True, exist_ok=True)
shutil.copyfile(exe, root / "FireTunnel-Rust.exe")
shutil.copyfile(src / "README.md", root / "README.md")
shutil.copyfile(src.parent / "LICENSE", root / "LICENSE.txt")
with zipfile.ZipFile(io.BytesIO(pinned(TRUST))) as vendor:
    for name in ("trusttunnel_client.exe", "LICENSE.txt"):
        (engines / (name if name.endswith(".exe") else "TrustTunnel-LICENSE.txt")).write_bytes(vendor.read(name))
(engines / "openflux.exe").write_bytes(pinned(OPENFLUX))
for name in ("LICENSE", "NOTICE"):
    (engines / f"OpenFlux-{name}.txt").write_bytes(download(f"{RAW}/{name}", 128 * 1024))
source = dist / "OpenFlux-v0.18.0-source.tar.gz"
source.write_bytes(pinned(SOURCE))
archive = Path(shutil.make_archive(str(dist / "FireTunnel-Rust-0.1.0-Windows-x64"), "zip", dist, root.name))
checks = dist / "SHA256SUMS.txt"
checks.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in (archive,source)), encoding="ascii")
for p in (root / "FireTunnel-Rust.exe", archive, source):
    print(f"{p.name}: {p.stat().st_size:,} bytes")
