"""Bounded provider-owned cleanup experiment; no operational server support.

Only a fresh, network-disabled pinned Synapse, synthetic accounts, exact IDs
created by this test, and a read-only DB oracle. No bulk deletion or SQL writes.
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ORIGIN = "http://127.0.0.1:18008"
SERVER = "fixture.invalid"
TTL = 8
QUOTA = 2
WAVES = 3

def req(method, path, token="", body=None, binary=False):
    if not path.startswith(("/_matrix/", "/_synapse/admin/v1/media/fixture.invalid/")):
        raise RuntimeError("outside fixed fixture API")
    headers = {"Content-Type": "application/octet-stream" if binary else "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = body if binary or body is None else json.dumps(body).encode()
    request = urllib.request.Request(ORIGIN + path, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=15) as result:
            return result.status, result.read(1024 * 1024)
    except urllib.error.HTTPError as error:
        return error.code, error.read(1024 * 1024)

def expect(status, want, label):
    if status != want:
        raise RuntimeError(label + " status=" + str(status))

def login(name):
    status, raw = req("POST", "/_matrix/client/v3/login", body={
        "type":"m.login.password", "identifier":{"type":"m.id.user","user":name},
        "password":os.environ["SM_CLEANUP_" + name.upper() + "_PASSWORD"],
        "device_id":"FIXTURE-" + name.upper()})
    expect(status,200,"login")
    result=json.loads(raw)
    if result["user_id"] != "@" + name + ":" + SERVER or not result.get("access_token"):
        raise RuntimeError("identity mismatch")
    return result["access_token"]

def create(token):
    status, raw = req("POST", "/_matrix/media/v1/create",token,{})
    expect(status,200,"create")
    w=json.loads(raw)
    uri=w["content_uri"]
    if not re.fullmatch(r"mxc://fixture[.]invalid/[A-Za-z0-9_-]+",uri):
        raise RuntimeError("unexpected fixture locator")
    expiry=w["unused_expires_at"]
    if not isinstance(expiry,int) or not 0 < expiry-int(time.time()*1000) <= (TTL+2)*1000:
        raise RuntimeError("unexpected provider deadline")
    return uri.rsplit("/",1)[1],expiry

def get_path(mid):
    return "/_matrix/client/v1/media/download/" + SERVER + "/" + mid + "?timeout_ms=0"

def put_path(mid):
    return "/_matrix/media/v3/upload/" + SERVER + "/" + mid

def admin_path(mid):
    if not re.fullmatch(r"[A-Za-z0-9_-]+",mid):
        raise RuntimeError("invalid exact fixture ID")
    return "/_synapse/admin/v1/media/" + SERVER + "/" + mid

def read_db():
    import yaml
    with open("/data/homeserver.yaml") as stream:
        cfg=yaml.safe_load(stream)
    if cfg["server_name"] != SERVER:
        raise RuntimeError("not synthetic server")
    path=pathlib.Path(cfg["database"]["args"]["database"])
    if not path.is_absolute():
        path=pathlib.Path("/data")/path
    db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=5)
    db.execute("PRAGMA query_only=ON")
    return db

def inspect_runtime():
    import inspect
    import importlib.metadata
    from synapse.storage.databases.main.media_repository import MediaRepositoryStore
    from synapse.media.media_repository import MediaRepository, MEDIA_RETENTION_CHECK_PERIOD
    select=inspect.getsource(MediaRepositoryStore.get_local_media_ids)
    retention=inspect.getsource(MediaRepository._apply_media_retention_rules)
    delete=inspect.getsource(MediaRepository.delete_old_local_media)
    result={
      "version":importlib.metadata.version("matrix-synapse"),
      "selection_sha256":hashlib.sha256(select.encode()).hexdigest(),
      "retention_sha256":hashlib.sha256(retention.encode()).hexdigest(),
      "delete_old_sha256":hashlib.sha256(delete.encode()).hexdigest(),
      "size_predicate":bool(re.search(r"media_length\s*>\s*\?",select)),
      "retention_calls_delete_old":"delete_old_local_media" in retention,
      "delete_old_calls_selection":"get_local_media_ids" in delete,
      "period":str(MEDIA_RETENTION_CHECK_PERIOD),
      "scheduler_executed":False,
    }
    if not all(result[k] for k in ("size_predicate","retention_calls_delete_old","delete_old_calls_selection")):
        raise RuntimeError("installed retention source differs from hypothesis")
    return result

def inside():
    mode=os.environ["SM_CLEANUP_MODE"]; block=int(os.environ["SM_CLEANUP_BLOCK"])
    source=os.environ["GITHUB_SHA"]
    if mode not in ("expiry-only","exact-id") or block not in (1,2) or not re.fullmatch(r"[a-f0-9]{40}",source):
        raise RuntimeError("invalid experiment cell")
    report={"source_commit":source,"mode":mode,"block":block,"quota":QUOTA,"ttl_seconds":TTL,"waves":[],"passed":False}
    try:
        report["runtime"]=inspect_runtime()
        sender=login("sender"); recipient=login("recipient")
        admin=login("observer") if mode=="exact-id" else None
        uploaded,deadline=create(sender)
        opaque=secrets.token_bytes(128)
        status,_=req("PUT",put_path(uploaded),sender,opaque,True)
        expect(status,200,"control upload")
        all_ids={uploaded}
        for wave in range(1,WAVES+1):
            row={"wave":wave,"creates":0,"quota_denials":0,"expired_put_denials":0,"expired_get_denials":0,"nonadmin_denials":0,"deleted_rows":0}
            report["waves"].append(row)
            targets=[]
            for _ in range(QUOTA):
                mid,expiry=create(sender)
                if mid in all_ids:
                    raise RuntimeError("locator reuse")
                all_ids.add(mid);targets.append((mid,expiry));row["creates"]+=1
            status,raw=req("POST","/_matrix/media/v1/create",sender,{})
            expect(status,429,"quota")
            if json.loads(raw).get("errcode")!="M_LIMIT_EXCEEDED":
                raise RuntimeError("wrong quota code")
            row["quota_denials"]+=1
            delay=max(expiry for _,expiry in targets)/1000-time.time()+0.35
            if delay>TTL+2:
                raise RuntimeError("unbounded wait")
            time.sleep(max(0,delay))
            for mid,expiry in targets:
                status,raw=req("PUT",put_path(mid),sender,opaque,True)
                expect(status,404,"expired upload")
                if json.loads(raw).get("errcode")!="M_NOT_FOUND":
                    raise RuntimeError("wrong expired upload code")
                row["expired_put_denials"]+=1
                status,raw=req("GET",get_path(mid),recipient)
                expect(status,404,"expired download")
                row["expired_get_denials"]+=1
                status,_=req("DELETE",admin_path(mid),sender)
                expect(status,403,"ordinary identity deletion")
                row["nonadmin_denials"]+=1
                # No live or concurrent uploader: exact known test ID only.
                with read_db() as db:
                    record=db.execute("SELECT user_id,media_length,created_ts,media_length > 0 FROM local_media_repository WHERE media_id=?",(mid,)).fetchone()
                    if record is None or record[0]!="@sender:"+SERVER or record[1] is not None or record[3] is not None or record[2]+TTL*1000>=int(time.time()*1000):
                        raise RuntimeError("independent expired-empty precondition failed")
                if admin:
                    status,raw=req("DELETE",admin_path(mid),admin)
                    row["last_delete_status"]=status
                    expect(status,200,"exact-ID native cleanup")
                    result=json.loads(raw)
                    if result.get("deleted_media")!=[mid] or result.get("total")!=1:
                        raise RuntimeError("unexpected native delete receipt")
                    with read_db() as db:
                        if db.execute("SELECT COUNT(*) FROM local_media_repository WHERE media_id=?",(mid,)).fetchone()[0]!=0:
                            raise RuntimeError("native delete did not remove exact row")
                    row["deleted_rows"]+=1
            with read_db() as db:
                row["expired_empty_rows"]=db.execute("SELECT COUNT(*) FROM local_media_repository WHERE media_length IS NULL AND created_ts < ?",(int(time.time()*1000)-TTL*1000,)).fetchone()[0]
                row["empty_rows"]=db.execute("SELECT COUNT(*) FROM local_media_repository WHERE media_length IS NULL").fetchone()[0]
                row["empty_size_eligible"]=db.execute("SELECT COUNT(*) FROM local_media_repository WHERE media_length IS NULL AND media_length > 0").fetchone()[0]
                row["uploaded_rows"]=db.execute("SELECT COUNT(*) FROM local_media_repository WHERE media_length IS NOT NULL").fetchone()[0]
            expected=0 if admin else wave*QUOTA
            if row["expired_empty_rows"]!=expected or row["empty_rows"]!=expected or row["empty_size_eligible"]!=0 or row["uploaded_rows"]!=1:
                raise RuntimeError("provider inventory oracle mismatch")
            status,data=req("GET",get_path(uploaded),recipient)
            expect(status,200,"uploaded control readback")
            if data!=opaque:
                raise RuntimeError("uploaded control changed")
            row["uploaded_survived"]=True
        report["passed"]=True
    except Exception as exc:
        # Fixed test labels only; never export credentials or identifiers.
        report["failure"]=str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__
    print(json.dumps(report,sort_keys=True))
    return 0 if report["passed"] else 1

def outer():
    from run_matrix_fixture import IMAGE, NAME, run, state
    mode=os.environ["SM_CLEANUP_MODE"];block=os.environ["SM_CLEANUP_BLOCK"]
    if mode not in ("expiry-only","exact-id") or block not in ("1","2"):
        raise RuntimeError("invalid experiment factors")
    out=pathlib.Path(os.environ["SM_ARTIFACT_OUT"])
    out.mkdir(parents=True,exist_ok=True)
    env=os.environ.copy(); volume=NAME+"-data"
    patch="""import yaml
p='/data/homeserver.yaml'
with open(p) as f: d=yaml.safe_load(f)
d['listeners']=[{'port':18008,'tls':False,'type':'http','bind_addresses':['127.0.0.1'],'resources':[{'names':['client'],'compress':False}]}]
d.update(enable_registration=False,allow_guest_access=False,url_preview_enabled=False,report_stats=False,
         federation_domain_whitelist=[],max_upload_size='4M',max_pending_media_uploads=2,unused_expiration_time='8s',
         media_retention={'local_media_lifetime':'8s'})
d['rc_login']={k:{'per_second':100,'burst_count':100} for k in ('address','account','failed_attempts')}
with open(p,'w') as f: yaml.safe_dump(d,f)
"""
    try:
        run(["docker","pull",IMAGE])
        run(["docker","volume","create",volume],quiet=True)
        run(["docker","run","--rm","--network","none","-v",volume+":/data","-e","SYNAPSE_SERVER_NAME=fixture.invalid","-e","SYNAPSE_REPORT_STATS=no",IMAGE,"generate"],quiet=True)
        run(["docker","run","--rm","--network","none","--user","0","-v",volume+":/data","--entrypoint","python",IMAGE,"-c",patch],quiet=True)
        run(["docker","run","-d","--name",NAME,"--network","none","-v",volume+":/data",IMAGE],quiet=True)
        probe="import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:18008/_matrix/client/versions',timeout=2).status==200"
        for _ in range(90):
            if not state().startswith("running "):
                raise RuntimeError("fixture exited")
            if run(["docker","exec",NAME,"python","-c",probe],quiet=True,required=False).returncode==0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("fixture not ready")
        names=["sender","recipient"]+(["observer"] if mode=="exact-id" else [])
        flags=[]
        for name in names:
            password=secrets.token_urlsafe(32)
            run(["docker","exec",NAME,"register_new_matrix_user","-c","/data/homeserver.yaml","-u",name,"-p",password,"--admin" if name=="observer" else "--no-admin",ORIGIN],quiet=True)
            key="SM_CLEANUP_"+name.upper()+"_PASSWORD"
            env[key]=password;flags.extend(["-e",key])
        for key in ("SM_CLEANUP_MODE","SM_CLEANUP_BLOCK","GITHUB_SHA"):
            flags.extend(["-e",key])
        run(["docker","cp",str(pathlib.Path(__file__).resolve()),NAME+":/tmp/sm-cleanup.py"],quiet=True)
        result=run(["docker","exec",*flags,NAME,"python","/tmp/sm-cleanup.py","--inside"],env=env,capture_output=True,text=True,required=False)
        try:
            report=json.loads(result.stdout)
        except ValueError:
            report={"mode":mode,"block":int(block),"passed":False,"failure":"no structured provider report"}
        (out/"cleanup-trials.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        if result.returncode or not report.get("passed"):
            raise RuntimeError("provider cleanup cell failed; evidence retained")
        print("provider cleanup cell passed",mode,block)
    finally:
        run(["docker","rm","-f",NAME],quiet=True,required=False)
        run(["docker","volume","rm",volume],quiet=True,required=False)

if __name__=="__main__":
    if sys.argv[1:]==["--inside"]:
        sys.exit(inside())
    if sys.argv[1:]:
        raise SystemExit("fixed fixture only")
    outer()
