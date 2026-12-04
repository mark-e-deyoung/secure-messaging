"""Run the same independent Java framing oracle against native .NET.

No changes to the previously qualified Java source or oracle. Fixed loopback
endpoint, synthetic byte frames and bounded child execution only.
"""
import json
import pathlib
import subprocess
import sys
import threading
import time
import java_boundary_probe as oracle

def main():
    if len(sys.argv)!=2:
        raise SystemExit("usage: dotnet_boundary_probe.py FIXTURE_DLL")
    dll=pathlib.Path(sys.argv[1]).resolve()
    if dll.name!="FixtureClient.dll" or not dll.is_file():
        raise SystemExit("invalid fixture executable")
    def run_one(_classes,case,raw):
        start=time.monotonic()
        try:
            p=subprocess.run(["dotnet",str(dll)],input=raw,capture_output=True,timeout=14,check=False)
            return {"case":case,"exit":p.returncode,"elapsed":time.monotonic()-start,"stdout":p.stdout,"timeout":False}
        except subprocess.TimeoutExpired as e:
            return {"case":case,"exit":None,"elapsed":time.monotonic()-start,"stdout":e.stdout or b"","timeout":True}
    oracle.run_one=run_one
    server=oracle.ThreadingHTTPServer(("127.0.0.1",8765),oracle.Handler)
    server.daemon_threads=True
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        cases=oracle.suite(dll,True)
        print(json.dumps({"profile":"dotnet-candidate","cases":cases},ensure_ascii=False))
    finally:
        server.shutdown();server.server_close();thread.join(timeout=3)
if __name__=="__main__":
    main()
