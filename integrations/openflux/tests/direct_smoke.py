"""Loopback-only real OpenFlux E2E; uses a fixed local SOCKS5 fixture for exit egress."""
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = b"OPENFLUX_TCP_OK"
TARGET = "198.18.0.2"  # Reserved benchmark address, never contacted externally.


class HttpFixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(DATA)

    def log_message(self, *_):
        pass


class SocksFixture(socketserver.StreamRequestHandler):
    """Allow only this test's benchmark address and map it to the HTTP fixture."""

    def handle(self):
        if self.rfile.read(3) != b"\x05\x01\x00":
            return
        self.wfile.write(b"\x05\x00")
        if self.rfile.read(4) != b"\x05\x01\x00\x01":
            return
        if socket.inet_ntoa(self.rfile.read(4)) != TARGET:
            return
        port = int.from_bytes(self.rfile.read(2), "big")
        if port != self.server.http_port:
            return
        self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        with socket.create_connection(("127.0.0.1", port), timeout=3) as service:
            while line := self.rfile.readline():
                service.sendall(line)
                if line == b"\r\n":
                    break
            while chunk := service.recv(4096):
                self.wfile.write(chunk)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(3)


def main(binary, dialog=None):
    http = ThreadingHTTPServer(("127.0.0.1", 0), HttpFixture)
    socks = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SocksFixture)
    socks.http_port = http.server_port
    for fixture in (http, socks):
        threading.Thread(target=fixture.serve_forever, daemon=True).start()

    ep, sp, bp = [free_port() for _ in range(3)]
    if dialog:
        sp = 1081
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        key, bad = tmp / "key", tmp / "bad"
        for path in (key, bad):
            path.write_text(os.urandom(32).hex())
            path.chmod(0o600)
        base = [binary, "--transports=direct:100", "--negotiate"]
        remote = f"127.0.0.1:{ep}"
        processes = []

        def start(secret, name, *args):
            log = tmp / f"{name}.log"
            with log.open("wb") as file:
                proc = subprocess.Popen(base + [f"--encryption-key-file={secret}", *args],
                                        stdout=file, stderr=file, cwd=tmp)
            processes.append(proc)
            return proc, log

        def query(port):
            return subprocess.run(
                ["curl.exe" if os.name == "nt" else "curl", "-fsS", "--noproxy", "", "--socks5-hostname", f"127.0.0.1:{port}",
                 "--max-time", "2", f"http://{TARGET}:{http.server_port}/"],
                capture_output=True,
            )

        try:
            exit_node, exit_log = start(
                key, "exit", "--role=exit", "--mode=l4", f"--direct-listen={remote}",
                f"--upstream-proxy=127.0.0.1:{socks.server_address[1]}",
            )
            time.sleep(0.35)
            wrong, wrong_log = start(bad, "wrong", "--role=client", "--inbound=socks5",
                                     f"--socks5=127.0.0.1:{bp}", f"--direct-dial={remote}")
            for _ in range(50):
                if "failed authentication" in exit_log.read_text(errors="replace"):
                    break
                time.sleep(0.2)
            else:
                raise AssertionError("Wrong key did not reach the exit authentication check")
            assert query(bp).returncode != 0
            assert "Authenticated peer:" not in wrong_log.read_text()
            stop(wrong)

            # This is the same INI form the desktop adapter generates.
            config = tmp / "client.conf"
            config.write_text(
                f'[Interface]\nRole = client\nInbound = socks5\nSocks5 = 127.0.0.1:{sp}\n'
                f'EncryptionKeyFile = key\n\n[Transport "direct"]\nPriority = 100\nDial = {remote}\n'
            )
            client_log = tmp / "client.log"
            with client_log.open("wb") as file:
                launch = [dialog, binary, remote, str(key)] if dialog else [
                    binary, "--negotiate", f"--config={config}"]
                processes.append(subprocess.Popen(launch, stdout=file, stderr=file, cwd=tmp))
            for _ in range(12):
                result = query(sp)
                if result.returncode == 0:
                    break
                time.sleep(0.2)
            assert result.stdout == DATA, result.stderr.decode(errors="replace")
            expected = "DIALOG_CONNECTED" if dialog else "Authenticated peer:"
            for _ in range(30):
                if expected in client_log.read_text(errors="replace"):
                    break
                time.sleep(0.2)
            else:
                raise AssertionError("The client did not report an authenticated connection")
            stop(exit_node)
            assert query(sp).returncode != 0
            if dialog:
                (tmp / "stop-dialog").touch()
                assert processes[-1].wait(10) == 0
                with socket.socket() as sock:
                    sock.settimeout(1)
                    assert sock.connect_ex(("127.0.0.1", sp)) != 0  # No listener after close.
            print("PASS: real OpenFlux TCP/HTTP round trip; wrong key rejected; exit stopped without bypass.")
        except Exception:
            for log in sorted(tmp.glob("*.log")):
                print(f"{log.name}:\n{log.read_text()}", file=sys.stderr)
            raise
        finally:
            for proc in reversed(processes):
                stop(proc)
            http.shutdown()
            socks.shutdown()


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()), str(Path(sys.argv[2]).resolve()) if len(sys.argv) > 2 else None)
