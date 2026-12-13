"""Cross-platform ABI lifecycle test; the supplied OpenFlux exit is local only."""
import ctypes
import os
from pathlib import Path
import socket
import socketserver
import subprocess as sp
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"integrations/openflux/tests"))
from direct_smoke import HttpFixture, SocksFixture, TARGET, DATA, free_port, stop


def wait_state(lib, expected, busy, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end and lib.ft_status() in busy:
        time.sleep(.035)
    assert lib.ft_status() == expected, f"Unexpected Rust session status: {lib.ft_status()}"


def main():
    library, upstream = [Path(p).resolve() for p in sys.argv[1:]]
    lib = ctypes.CDLL(str(library))
    lib.ft_start.argtypes = [ctypes.c_char_p] * 3 + [ctypes.c_uint16]
    lib.ft_start.restype = lib.ft_status.restype = ctypes.c_int32
    lib.ft_stop.restype = None
    with ThreadingHTTPServer(("127.0.0.1",0),HttpFixture) as http, \
            socketserver.ThreadingTCPServer(("127.0.0.1",0),SocksFixture) as socks, \
            tempfile.TemporaryDirectory() as td0:
        td = Path(td0)
        socks.http_port = http.server_port
        for fixture in (http,socks):
            threading.Thread(target=fixture.serve_forever,daemon=True).start()
        secret = os.urandom(32).hex()
        key = td / "key"
        key.write_text(secret)
        address = f"127.0.0.1:{free_port()}"
        port = free_port()
        node = sp.Popen([str(upstream),"--transports=direct:100","--negotiate","--role=exit",
                        "--mode=l4",f"--direct-listen={address}",f"--encryption-key-file={key}",
                        f"--upstream-proxy=127.0.0.1:{socks.server_address[1]}"],
                        stdout=sp.DEVNULL,stderr=sp.DEVNULL,cwd=td)
        try:
            time.sleep(.5)
            for _ in range(2):
                start_args = (address.encode(), secret.encode(), b"", port)
                assert lib.ft_start(*start_args) == 0
                assert lib.ft_start(*start_args) == -5
                wait_state(lib,2,{1},11)
                response = sp.check_output(["curl.exe" if os.name == "nt" else "curl",
                   "-fsS","--noproxy","","--socks5",f"127.0.0.1:{port}","--max-time","5",
                   f"http://{TARGET}:{http.server_port}/"])
                assert response == DATA
                lib.ft_stop()
                wait_state(lib,0,{2,3},4)
                with socket.socket() as verify:
                    assert verify.connect_ex(("127.0.0.1",port)) != 0
                time.sleep(.3)
            print("RUST_FFI_HTTP_OK: requests delivered; disconnect and reconnect verified")
        finally:
            lib.ft_stop()
            wait_state(lib,0,{1,2,3},12)
            stop(node)
            http.shutdown()
            socks.shutdown()


if __name__ == "__main__":
    main()
