"""Exercise three independently launched clients against one synthetic Go service."""
import concurrent.futures
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "interop"
FIXTURE = json.loads((ROOT / "protocol/lifecycle-v1.json").read_text())
PS = "powershell.exe" if os.name == "nt" else "pwsh"
CLIENTS = [
    ["java", "-cp", str(OUT / "java"), "FixtureClient"],
    ["dotnet", str(OUT / "dotnet" / "FixtureClient.dll")],
    [PS, "-NoProfile", "-NonInteractive", "-File", str(ROOT / "clients/powershell/FixtureClient.ps1")],
]
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def state():
    with OPENER.open("http://127.0.0.1:8765/state", timeout=2) as r:
        return json.load(r)


def apply(client, req, status=200):
    p = subprocess.run(client, input=json.dumps(req), encoding="utf-8",
                       capture_output=True, timeout=30, check=True)
    code, _, body = p.stdout.partition("\n")
    assert int(code.strip()) == status, (client, code, body, p.stderr)
    return json.loads(body)


def main():
    demo = pathlib.Path(sys.argv[1]).resolve()
    OUT.mkdir(parents=True, exist_ok=True)
    log = (OUT / "server.log").open("w")
    proc = subprocess.Popen([str(demo), "-mode", "serve"], stdout=log, stderr=log)
    evidence = []
    try:
        for _ in range(50):
            if proc.poll() is not None:
                raise RuntimeError("demo exited")
            try:
                assert state()["version"] == 0
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("demo startup timeout")
        for i, step in enumerate(FIXTURE["steps"]):
            req = {"audience": step["audience"], "command": step["command"]}
            if i == 0:
                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                    receipts = list(pool.map(lambda c: apply(c, req), CLIENTS))
                assert receipts[0] == receipts[1] == receipts[2], receipts
                observed = receipts[0]
                conflict = dict(req, command=dict(req["command"], expected=1))
                assert apply(CLIENTS[1], conflict, 409)["error"] == "idempotency_conflict"
            else:
                observed = apply(CLIENTS[i % len(CLIENTS)], req)
            assert all(observed[k] == v for k, v in step["result"].items()), (step, observed)
            evidence.append(observed)
        assert state()["version"] == 7 and state()["state"] == "completed"
        old = FIXTURE["steps"][0]
        assert apply(CLIENTS[2], {"audience":old["audience"], "command":old["command"]}) == evidence[0]
        (OUT / "lifecycle.json").write_text(json.dumps(evidence, indent=2))
        print("Java/.NET/PowerShell shared service concurrency, replay and lifecycle PASS")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


if __name__ == "__main__":
    main()
