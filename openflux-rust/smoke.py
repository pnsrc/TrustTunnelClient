"""Interop regression against the released Go OpenFlux v0.18.0 exit; local-only."""
from pathlib import Path
import os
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


def main():
    client, upstream = [str(Path(p).resolve()) for p in sys.argv[1:]]
    win = os.name == "nt"
    curl = "curl.exe" if win else "curl"
    with ThreadingHTTPServer(("127.0.0.1",0),HttpFixture) as http, \
            socketserver.ThreadingTCPServer(("127.0.0.1",0),SocksFixture) as socks, \
            tempfile.TemporaryDirectory() as td0:
        td=Path(td0)
        socks.http_port=http.server_port
        for server in (http,socks):
            threading.Thread(target=server.serve_forever,daemon=True).start()
        secret=os.urandom(32).hex()
        key=td/"key"
        key.write_text(secret)
        address=f"127.0.0.1:{free_port()}"
        with (td/"exit.log").open("wb") as file:
            exit_node=sp.Popen([upstream,"--transports=direct:100","--negotiate","--role=exit",
                "--mode=l4",f"--direct-listen={address}",f"--encryption-key-file={key}",
                f"--upstream-proxy=127.0.0.1:{socks.server_address[1]}"],stdout=file,stderr=sp.STDOUT,cwd=td)
            try:
                time.sleep(.5)
                for valid in (True,False):
                    port=free_port()
                    p=sp.Popen([client,address,str(port)],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE,text=True)
                    try:
                        p.stdin.write((secret if valid else os.urandom(32).hex())+"\n")
                        p.stdin.close()
                        lines=[]
                        t=threading.Thread(target=lambda:lines.append(p.stdout.readline()),daemon=True)
                        t.start();t.join(11)
                        if valid:
                            assert not t.is_alive() and lines[0].startswith("NATIVE_OPENFLUX_READY"), (lines,(td/"exit.log").read_text()[-6000:])
                            def request():
                                return sp.check_output([curl,"-fsS","--noproxy","","--socks5",
                                    f"127.0.0.1:{port}","--max-time","8", f"http://{TARGET}:{http.server_port}/"])
                            assert request()==DATA
                            data=[]
                            calls=[threading.Thread(target=lambda:data.append(request())) for _ in range(3)]
                            for run in calls: run.start()
                            for run in calls: run.join()
                            assert data==[DATA]*3
                            print("NATIVE_OPENFLUX_INTEROP_OK: four HTTP requests through the pinned upstream exit")
                        else:
                            assert not t.is_alive() and lines==[""] and p.wait(2)!=0
                            try:
                                via=socket.create_connection(("127.0.0.1",port),timeout=.2)
                            except OSError:
                                pass
                            else:
                                via.close()
                                raise AssertionError("Wrong-key client kept its proxy open")
                            print("NATIVE_OPENFLUX_WRONG_KEY_REJECTED")
                    finally:
                        stop(p)
                    if valid:
                        # Give the Go exit time to close the previous direct transport socket.
                        time.sleep(.4)
            finally:
                stop(exit_node)
                http.shutdown()
                socks.shutdown()


if __name__=="__main__":
    main()
