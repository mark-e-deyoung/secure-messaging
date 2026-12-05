"""Independent raw-byte refusal probe on synthetic malformed input only."""
import json
import pathlib
import subprocess
import sys

def observe(dll):
    if not dll.is_file() or dll.name!="FixtureClient.dll":
        raise RuntimeError("invalid bounded fixture executable")
    r=subprocess.run(["dotnet",str(dll)],input=b"invalid\xfffixture",
                     capture_output=True,timeout=15,check=False)
    return r.returncode,r.stdout,r.stderr

def main():
    if len(sys.argv)!=3 or sys.platform!="win32":
        raise SystemExit("Windows historical and corrected fixture DLLs required")
    old=observe(pathlib.Path(sys.argv[1]).resolve())
    new=observe(pathlib.Path(sys.argv[2]).resolve())
    result={"historical":{"exit":old[0],"stdout_bytes":len(old[1]),"stderr_hex":old[2].hex()},
            "candidate":{"exit":new[0],"stdout_bytes":len(new[1]),"stderr_hex":new[2].hex()},
            "historical_expected":old==(2,b"",b"fixture_refused\r\n"),
            "candidate_expected":new==(2,b"",b"fixture_refused\n")}
    print(json.dumps(result,sort_keys=True))
    assert result["historical_expected"] and result["candidate_expected"], "exact refusal framing mismatch"
if __name__=="__main__":
    main()
