"""Verify the alternate combined module lock without treating local source
replacements as downloaded ZIPs. Local modules are admitted by exact Git
blob manifest; external modules are checksum-verified and cache-verified
in a scratch external-only module. No dependency or checksum exceptions.
"""
import json
import os
import pathlib
import subprocess
import tempfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
MODULE=ROOT/"rdte"/"artifact-integration"
EXPECTED_LOCAL={
    "github.com/mark-e-deyoung/secure-messaging/v2":ROOT,
    "secure-messaging-matrix-e2ee-rdte":ROOT/"rdte"/"matrix-e2ee-integration",
}

def go(args,cwd=MODULE):
    return subprocess.check_output(["go",*args],cwd=cwd,text=True)

def objects(raw):
    decoder=json.JSONDecoder()
    while raw.strip():
        raw=raw.lstrip()
        obj,n=decoder.raw_decode(raw)
        yield obj
        raw=raw[n:]

def main():
    if go(["env","GOSUMDB"]).strip()!="sum.golang.org":
        raise RuntimeError("public checksum database required")
    if go(["env","GOPRIVATE"]).strip() or go(["env","GONOSUMDB"]).strip():
        raise RuntimeError("checksum exceptions forbidden")
    modules=list(objects(go(["list","-modfile=combined.mod","-m","-json","all"])))
    local=set()
    external={}
    for m in modules:
        if m.get("Main"):
            continue
        path,version=m["Path"],m["Version"]
        replacement=m.get("Replace")
        if replacement is not None:
            if path not in EXPECTED_LOCAL or replacement.get("Version") or pathlib.Path(replacement["Dir"]).resolve()!=EXPECTED_LOCAL[path].resolve():
                raise RuntimeError("unexpected module replacement")
            local.add(path)
        else:
            if path in EXPECTED_LOCAL or not version.startswith("v"):
                raise RuntimeError("unexpected module graph entry")
            external[path]=version
    if local!=set(EXPECTED_LOCAL) or not external:
        raise RuntimeError("local/external module graph mismatch")
    # Verify exact local source inputs, not ZIP hashes that do not exist.
    manifest=json.loads((ROOT.parent/"RELEASE-MANIFEST.json").read_text())
    import hashlib
    for entry in manifest["source_files"]:
        path=ROOT.parent/entry["path"]
        if path==MODULE/"combined.mod":
            continue # generated lock; original source verified before tidy
        raw=path.read_bytes()
        blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        if blob!=entry["git_blob"]:
            raise RuntimeError("admitted source changed: "+entry["path"])
    # Download each external module with the original lock and public sumdb.
    # Record ZIP and go.mod h1 checksums; require every graph entry.
    specs=[path+"@"+version for path,version in sorted(external.items())]
    downloaded=list(objects(go(["mod","download","-modfile=combined.mod","-json",*specs])))
    observed={}
    for m in downloaded:
        if m.get("Error") or not m.get("Sum","").startswith("h1:") or not m.get("GoModSum","").startswith("h1:"):
            raise RuntimeError("external dependency failed checksum verification")
        observed[(m["Path"],m["Version"])]=(m["Sum"],m["GoModSum"])
    if set(observed)!={(p,v) for p,v in external.items()}:
        raise RuntimeError("external module download incomplete")
    # Explicit graph-wide downloads may not persist checksums for modules
    # outside the package import closure. Every observed h1 is from Go's
    # public-sumdb-verified download, not calculated from untrusted input.
    # Preserve all existing checksums and refuse any contradictory value.
    lock=MODULE/"combined.sum"
    known={}
    for line in lock.read_text().splitlines():
        p,v,h=line.split()
        if (p,v) in known and known[p,v]!=h:
            raise RuntimeError("contradictory existing module checksums")
        known[p,v]=h
    added=0
    for (p,v),(s,g) in sorted(observed.items()):
        for key,h in (((p,v),s),((p,v+"/go.mod"),g)):
            if key in known:
                if known[key]!=h:
                    raise RuntimeError("external checksum contradicts retained lock")
            else:
                known[key]=h
                added+=1
    lock.write_text("".join(f"{p} {v} {h}\n" for (p,v),h in sorted(known.items())))
    print(f"retained {added} additional checksum-verified graph entries")
    # Verify extracted directories and cached ZIPs for the exact external
    # graph using Go's standard verifier, excluding only the known local
    # modules which were checked against the Git blob manifest above.
    with tempfile.TemporaryDirectory(prefix="sm-external-verify-") as tmp:
        tmp=pathlib.Path(tmp)
        # Preserve the tidied root requirements and their indirect status.
        # Promoting all transitive modules to roots expands the graph and
        # invalidates the comparison. Remove only verified local modules.
        (tmp/"go.mod").write_text((MODULE/"combined.mod").read_text())
        (tmp/"go.sum").write_text((MODULE/"combined.sum").read_text())
        edits=[]
        for path in sorted(EXPECTED_LOCAL):
            edits.extend(["-droprequire="+path,"-dropreplace="+path])
        go(["mod","edit",*edits],tmp)
        graph={m["Path"]:m["Version"] for m in objects(go(["list","-m","-json","all"],tmp)) if not m.get("Main")}
        if graph!=external:
            raise RuntimeError("external verification graph differs")
        print(go(["mod","verify"],tmp).strip())
    print(f"verified {len(external)} external modules and {len(local)} manifest-bound local modules")

if __name__=="__main__":
    main()
