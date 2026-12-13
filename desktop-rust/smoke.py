"""Run both pinned engines through Rust, with no traffic to external hosts."""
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/openflux/tests"))
from direct_smoke import HttpFixture, SocksFixture, TARGET, DATA, free_port, stop


def launch(probe, engines, mode, endpoint, port, key, cert=None):
    args = [str(probe), mode, str(engines), endpoint, str(port)]
    if cert is not None:
        args.append(str(cert))
    proc = sp.Popen(args, stdin=sp.PIPE,
                    stdout=sp.PIPE, stderr=sp.PIPE, text=True)
    proc.stdin.write(key + "\n")
    proc.stdin.flush()
    return proc


def ready(proc, accepted):
    result = []
    t = threading.Thread(target=lambda: result.append(proc.stdout.readline().strip()), daemon=True)
    t.start()
    t.join(31)
    if t.is_alive() or not result or (result[0] == "READY") != accepted:
        raise RuntimeError(f"Unexpected Rust proxy readiness: {result!r}")


def closed(port):
    for _ in range(25):
        try:
            via = socket.create_connection(("127.0.0.1", port), timeout=.2)
            via.close()
        except OSError:
            return
        time.sleep(.08)
    raise RuntimeError(f"Proxy port {port} did not close")


def main():
    probe, engines = map(lambda arg: Path(arg).resolve(), sys.argv[1:])
    flux = engines / ("openflux.exe" if os.name == "nt" else "openflux")
    curl = "curl.exe" if os.name == "nt" else "curl"
    trust = engines / ("trusttunnel_client.exe" if os.name == "nt" else "trusttunnel_client")
    assert b"1.3.0" in sp.check_output([str(trust), "--version"], stderr=sp.STDOUT, timeout=10)
    with ThreadingHTTPServer(("127.0.0.1", 0), HttpFixture) as http, \
            socketserver.ThreadingTCPServer(("127.0.0.1", 0), SocksFixture) as socks, \
            tempfile.TemporaryDirectory() as td:
        socks.http_port = http.server_port
        for server in (http, socks):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        key, wrong = [os.urandom(32).hex() for _ in range(2)]
        key_file = Path(td) / "key"
        key_file.write_text(key)
        remote = f"127.0.0.1:{free_port()}"
        exit_node = sp.Popen([str(flux), "--transports=direct:100", "--negotiate", "--role=exit",
                             "--mode=l4", f"--direct-listen={remote}", f"--encryption-key-file={key_file}",
                             f"--upstream-proxy=127.0.0.1:{socks.server_address[1]}"],
                             stdout=sp.DEVNULL, stderr=sp.DEVNULL, cwd=td)
        try:
            time.sleep(.5)
            if exit_node.poll() is not None:
                raise RuntimeError("OpenFlux local exit failed to start")
            port = free_port()
            proc = launch(probe, engines, "flux", remote, port, key)
            try:
                ready(proc, True)
                response = sp.check_output([curl,"-fsS","--noproxy","","--socks5-hostname",
                                           f"127.0.0.1:{port}","--max-time","4",
                                           f"http://{TARGET}:{http.server_port}/"])
                assert response == DATA
                proc.stdin.close()
                assert proc.wait(5) == 0
                closed(port)
                print("RUST_OPENFLUX_OK: HTTP through encrypted tunnel, proxy closed")
            finally:
                stop(proc)
            port = free_port()
            proc = launch(probe, engines, "flux", remote, port, wrong)
            try:
                ready(proc, False)
                assert proc.wait(5) != 0
                closed(port)
                print("RUST_OPENFLUX_WRONG_KEY_REJECTED")
            finally:
                stop(proc)
        finally:
            stop(exit_node)
        # The upstream engine deliberately bypasses loopback destinations; use the
        # reserved benchmark address to exercise the tunnel path rather than loopback.
        with socket.socket() as vacant:
            vacant.bind(("127.0.0.1", 0))
            endpoint = f"127.0.0.1:{vacant.getsockname()[1]}"
            port = free_port()
            proc = launch(probe, engines, "trust", endpoint, port, "test-password")
            try:
                result = sp.run([curl,"-fsS","--noproxy","","--socks5-hostname",
                                 f"127.0.0.1:{port}","--max-time","4",
                                 f"http://{TARGET}:{http.server_port}/"],capture_output=True)
                assert result.returncode != 0, "TrustTunnel must not connect directly"
                if proc.poll() is None:
                    try:
                        proc.stdin.close()
                    except BrokenPipeError:
                        pass
                proc.wait(31)
                closed(port)
                print("RUST_TRUST_UNAVAILABLE_ENDPOINT: remote request failed")
            finally:
                stop(proc)


if __name__ == "__main__":
    main()
