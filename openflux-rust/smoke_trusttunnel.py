"""Local integration test of the Rust TrustTunnel FFI against the released endpoint."""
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

src = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(src/"integrations/openflux/tests"))
from direct_smoke import HttpFixture, TARGET, DATA, free_port, stop

LARGE = bytes(range(251)) * 1200

class FullHttpFixture(HttpFixture):
    def do_GET(self):
        if self.path == "/large":
            self.send_response(200)
            self.send_header("Content-Length", str(len(LARGE)))
            self.end_headers()
            self.wfile.write(LARGE)
        else:
            super().do_GET()

    def do_POST(self):
        remaining = int(self.headers["Content-Length"])
        assert remaining == len(LARGE)
        payload = self.rfile.read(remaining)
        self.send_response(200)
        self.end_headers()
        if payload == LARGE:
            self.wfile.write(DATA)


class EndpointSocks(socketserver.StreamRequestHandler):
    def handle(self):
        head=self.rfile.read(2)
        assert len(head)==2 and head[0]==5
        methods=self.rfile.read(head[1])
        assert 0 in methods,methods
        self.wfile.write(bytes([5,0]))
        head=self.rfile.read(4)
        assert head[:3]==bytes([5,1,0]),head
        if head[3]==1:
            requested=socket.inet_ntoa(self.rfile.read(4))
        elif head[3]==3:
            requested=self.rfile.read(self.rfile.read(1)[0]).decode()
        else:
            raise AssertionError(head)
        port=int.from_bytes(self.rfile.read(2),"big")
        assert requested in (TARGET,"http-fixture.example.org") and port==self.server.http_port,(requested,port)
        self.wfile.write(bytes([5,0,0,1,127,0,0,1,0,0]))
        with socket.create_connection(("127.0.0.1",port),timeout=4) as upstream:
            remaining = 0
            while line:=self.rfile.readline():
                upstream.sendall(line)
                if line.lower().startswith(b"content-length:"):
                    remaining = int(line.split(b":", 1)[1])
                if line==b"\r\n":break
            while remaining:
                chunk=self.rfile.read(min(remaining, 4096))
                if not chunk:break
                upstream.sendall(chunk)
                remaining-=len(chunk)
            while chunk:=upstream.recv(4096):self.wfile.write(chunk)


def wait(lib):
    for _ in range(260):
        state=lib.ft_status()
        if state not in (1,3):return state
        time.sleep(.045)
    return lib.ft_status()

def main():
    library, engine = [Path(p).resolve() for p in sys.argv[1:]]
    lib=ctypes.CDLL(str(library))
    lib.ft_start_trusttunnel.argtypes=[ctypes.c_char_p]*6+[ctypes.c_uint16]
    lib.ft_start_trusttunnel.restype=lib.ft_status.restype=ctypes.c_int32
    lib.ft_stop.restype=None
    with tempfile.TemporaryDirectory() as td0, ThreadingHTTPServer(("127.0.0.1",0),FullHttpFixture) as http, socketserver.ThreadingTCPServer(("127.0.0.1",0),EndpointSocks) as socks:
        td=Path(td0)
        socks.http_port=http.server_port
        for worker in (http,socks): threading.Thread(target=worker.serve_forever,daemon=True).start()
        def openssl(*args):
            sp.run(["openssl",*args],cwd=td,stderr=sp.DEVNULL,check=True)
        openssl("req","-new","-x509","-sha256","-newkey","rsa:2048","-nodes","-days","1","-keyout","ca.key","-out","ca.pem","-subj","/CN=Fixture CA","-addext","basicConstraints=critical,CA:TRUE")
        openssl("req","-new","-newkey","rsa:2048","-nodes","-keyout","key.pem","-out","cert.csr","-subj","/CN=cert.example.org")
        (td/"leaf.ext").write_text("subjectAltName=DNS:cert.example.org\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("x509","-req","-in","cert.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-out","cert.pem","-days","1","-extfile","leaf.ext")
        port=free_port()
        (td/"vpn.conf").write_text(f'listen_address = "127.0.0.1:{port}"\nallow_private_network_connections = true\ncredentials_file = "creds.conf"\nrules_file = "rules.conf"\n[listen_protocols.http2]\n[forward_protocol.socks5]\naddress = "127.0.0.1:{socks.server_address[1]}"\n')
        (td/"creds.conf").write_text('[[client]]\nusername = "test"\npassword = "test-password"\n')
        (td/"rules.conf").write_text('[[rule]]\naction = "allow"\n')
        (td/"tls.conf").write_text('[[main_hosts]]\nhostname = "cert.example.org"\ncert_chain_path = "cert.pem"\nprivate_key_path = "key.pem"\n[[main_hosts]]\nhostname = "sni.example.org"\ncert_chain_path = "cert.pem"\nprivate_key_path = "key.pem"\n')
        with (td/"server.log").open("wb") as file:
            node=sp.Popen([str(engine),"-l","debug","vpn.conf","tls.conf"],stdout=file,stderr=sp.STDOUT,cwd=td)
            try:
                time.sleep(.5)
                addr=f"127.0.0.1:{port}".encode()
                pem=(td/"ca.pem").read_bytes()
                proxy=free_port()
                for cert_name,sni_name,key,trust,expected in [
                    (b"cert.example.org",b"",b"test-password",b"", -7),
                    (b"wrong.example.org",b"cert.example.org",b"test-password",pem,-7),
                    (b"cert.example.org",b"sni.example.org",b"bad-password",pem,-6),
                    (b"cert.example.org",b"sni.example.org",b"test-password",pem,2),
                ]:
                    assert lib.ft_start_trusttunnel(addr,cert_name,sni_name,b"test",key,trust,proxy)==0
                    state=wait(lib)
                    assert state==expected,(state,expected,(td/"server.log").read_text()[-8000:])
                    if state==2:
                        args=["curl","-fsS","--noproxy","","--socks5-hostname",f"127.0.0.1:{proxy}","--max-time","6",f"http://{TARGET}:{http.server_port}/"]
                        data=[]
                        threads=[threading.Thread(target=lambda host=h: data.append(sp.check_output(args[:-1]+[f"http://{host}:{http.server_port}/"]))) for h in (TARGET,"http-fixture.example.org",TARGET)]
                        for t in threads:t.start()
                        for t in threads:t.join()
                        assert data==[DATA]*3, (data,(td/"server.log").read_text()[-8000:])
                        prefix = args[:-1]
                        fixture = f"http://{TARGET}:{http.server_port}"
                        assert sp.check_output(prefix + [fixture + "/large"]) == LARGE
                        assert sp.check_output(prefix + ["--data-binary", "@-", fixture], input=LARGE) == DATA
                        print("RUST_TRUSTTUNNEL_TCP_OK: multiplex, remote names and flow control verified")
                    elif expected==-6: print("RUST_TRUSTTUNNEL_BAD_PASSWORD_REJECTED")
                    else: print("RUST_TRUSTTUNNEL_CERT_REJECTED")
                    lib.ft_stop();assert wait(lib)==0
                    with socket.socket() as verify: assert verify.connect_ex(("127.0.0.1",proxy))!=0
                    time.sleep(.1)
            finally:
                lib.ft_stop()
                stop(node)
                http.shutdown()
                socks.shutdown()

if __name__=="__main__":main()
