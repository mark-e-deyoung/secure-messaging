import json
import pathlib
import subprocess

root = pathlib.Path(__file__).resolve().parents[2]
manifest = json.loads((root / "RELEASE-MANIFEST.json").read_text(encoding="utf-8"))
allowed = {x["path"]: x["git_blob"] for x in manifest["source_files"]}
tracked = subprocess.check_output(["git", "ls-files", "v2"], cwd=root, text=True).splitlines()
if set(tracked) != set(allowed):
    raise SystemExit("V2 release allowlist mismatch")
for p, expected in allowed.items():
    got = subprocess.check_output(["git", "rev-parse", "HEAD:" + p], cwd=root, text=True).strip()
    if got != expected:
        raise SystemExit("release blob mismatch: " + p)
    actual = subprocess.check_output(["git", "hash-object", "--no-filters", "--", p], cwd=root, text=True).strip()
    if actual != expected:
        raise SystemExit("release checkout byte mismatch: " + p)
print("release allowlist and checkout verified:", len(allowed))
