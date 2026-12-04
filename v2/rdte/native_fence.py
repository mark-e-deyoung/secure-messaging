"""Synthetic provider-owned native lock composition, not a production module.

Runs only inside a fresh network-disabled fixture. The bounded file channel
is a test driver, not a maintenance API or authorization boundary.
"""
import json
import os
import pathlib
import re
import secrets
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from reservation_overlap import UploadBarrier, ENTERED, RELEASE, PAYLOAD_SIZE

REQUEST=pathlib.Path("/tmp/sm-alpha27-request.json")
RESULT=pathlib.Path("/tmp/sm-alpha27-result.json")
FIXTURE_OWNER="@sender:fixture.invalid"

def atomic_json(path,value):
    temp=path.with_suffix(".pending")
    temp.write_text(json.dumps(value))
    temp.replace(path)

class NativeFence(UploadBarrier):
    def __init__(self,config,api):
        if config or api._hs.hostname!="fixture.invalid":
            raise RuntimeError("synthetic fixture only")
        super().__init__(config,api)
        # Exact pinned internal primitives; not a stable supported module API.
        self.hs=api._hs
        self.last=0
        self.running=False
        api.looping_background_call(self.poll,100,desc="sm_fixture_native_fence")
    async def poll(self):
        if self.running or not REQUEST.exists():
            return
        self.running=True
        try:
            request=json.loads(REQUEST.read_text())
            seq=request.get("seq")
            mid=request.get("media")
            if type(seq) is not int or not self.last<seq<=12 or not isinstance(mid,str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}",mid):
                return
            self.last=seq
            outcome=await self.maintain(mid)
            atomic_json(RESULT,{"seq":seq,"outcome":outcome})
        except Exception:
            atomic_json(RESULT,{"seq":self.last,"outcome":"error"})
        finally:
            self.running=False
    async def maintain(self,mid):
        from synapse.rest.media.upload_resource import _UPLOAD_MEDIA_LOCK_NAME
        store=self.hs.get_datastores().main
        lock=await store.try_acquire_lock(_UPLOAD_MEDIA_LOCK_NAME,mid)
        if not lock:
            return "busy"
        async with lock:
            media=await store.get_local_media(mid)
            if media is None:
                return "missing"
            if media.user_id!=FIXTURE_OWNER:
                return "wrong-owner"
            if media.media_length is not None:
                return "populated"
            if media.created_ts+self.hs.config.media.unused_expiration_time>=self.hs.get_clock().time_msec():
                return "fresh"
            if not await lock.is_still_valid():
                return "lock-lost"
            removed,total=await self.hs.get_media_repository().delete_local_media_ids([mid])
            if removed!=[mid] or total!=1 or await store.get_local_media(mid) is not None:
                return "delete-unverified"
            return "deleted"

def inside():
    import reservation_cleanup as rc
    import importlib.metadata
    from synapse.rest.media.upload_resource import _UPLOAD_MEDIA_LOCK_NAME
    from synapse.media.filepath import MediaFilePaths
    import yaml
    mode=os.environ["SM_FENCE_MODE"];block=int(os.environ["SM_FENCE_BLOCK"])
    source=os.environ["GITHUB_SHA"]
    if mode not in ("active","idle") or block not in (1,2) or not re.fullmatch(r"[a-f0-9]{40}",source):
        raise RuntimeError("invalid bounded cell")
    report={"mode":mode,"block":block,"source_commit":source,"passed":False,"operations":[]}
    seq=0
    def maintain(mid,want):
        nonlocal seq
        seq+=1
        atomic_json(REQUEST,{"seq":seq,"media":mid})
        until=time.monotonic()+3
        while time.monotonic()<until:
            if RESULT.exists():
                result=json.loads(RESULT.read_text())
                if result.get("seq")==seq:
                    actual=result["outcome"]
                    report["operations"].append({"seq":seq,"expected":want,"actual":actual})
                    if actual!=want:
                        raise RuntimeError("native fence outcome mismatch: "+actual)
                    return
            time.sleep(0.025)
        raise RuntimeError("native fence response unavailable")
    try:
        report["provider_version"]=importlib.metadata.version("matrix-synapse")
        report["native_lock_name"]=_UPLOAD_MEDIA_LOCK_NAME
        if _UPLOAD_MEDIA_LOCK_NAME!="upload_media":
            raise RuntimeError("unexpected native lock name")
        sender=rc.login("sender");recipient=rc.login("recipient")
        positive,_=rc.create(sender);control=secrets.token_bytes(128)
        rc.expect(rc.req("PUT",rc.put_path(positive),sender,control,True)[0],200,"positive upload")
        other,_=rc.create(recipient)
        maintain(other,"wrong-owner")
        maintain(positive,"populated")
        mid,expiry=rc.create(sender)
        maintain(mid,"fresh")
        packet=secrets.token_bytes(PAYLOAD_SIZE)
        def wait_expiry():
            delay=expiry/1000-time.time()+0.35
            if delay>rc.TTL+2:
                raise RuntimeError("unbounded expiry wait")
            time.sleep(max(0,delay))
            with rc.read_db() as db:
                row=db.execute("SELECT user_id,media_length,created_ts FROM local_media_repository WHERE media_id=?",(mid,)).fetchone()
            if not row or row[0]!=FIXTURE_OWNER or row[1] is not None or row[2]+rc.TTL*1000>=int(time.time()*1000):
                raise RuntimeError("expired-empty oracle failed")
            report["expired_empty_verified"]=True
            rc.expect(rc.req("DELETE",rc.admin_path(mid),sender)[0],403,"ordinary identity deletion")
            report["ordinary_delete_denied"]=True
        if mode=="active":
            with ThreadPoolExecutor(max_workers=1) as pool:
                future=pool.submit(rc.req,"PUT",rc.put_path(mid),sender,packet,True)
                try:
                    until=time.monotonic()+4
                    while not ENTERED.exists() and not future.done() and time.monotonic()<until:
                        time.sleep(0.025)
                    if not ENTERED.exists() or int(ENTERED.read_text())>=expiry or future.done():
                        raise RuntimeError("post-admission pause absent")
                    wait_expiry()
                    if future.done():
                        raise RuntimeError("upload was no longer active")
                    maintain(mid,"busy")
                    report["native_busy_observed"]=True
                    if future.done():
                        raise RuntimeError("upload completed before native defer")
                finally:
                    RELEASE.touch()
                status,_=future.result(timeout=6)
            report["upload_status"]=status
            rc.expect(status,200,"admitted upload")
            maintain(mid,"populated")
        else:
            wait_expiry()
            maintain(mid,"deleted")
            maintain(mid,"missing")
            # No new upload can be admitted to the deleted expired locator.
            status,_=rc.req("PUT",rc.put_path(mid),sender,packet,True)
            report["upload_status"]=status
            rc.expect(status,404,"late upload")
        with rc.read_db() as db:
            row=db.execute("SELECT media_length FROM local_media_repository WHERE media_id=?",(mid,)).fetchone()
        status,body=rc.req("GET",rc.get_path(mid),recipient)
        report["readback_status"]=status
        report["row_present"]=row is not None
        report["readback_exact"]=status==200 and body==packet
        with open("/data/homeserver.yaml") as stream: cfg=yaml.safe_load(stream)
        store=pathlib.Path(cfg.get("media_store_path","/data/media_store"))
        if not store.is_absolute(): store=pathlib.Path("/data")/store
        media_path=pathlib.Path(MediaFilePaths(str(store)).local_media_filepath(mid))
        report["file_present"]=media_path.is_file()
        if mode=="active":
            if row!=(PAYLOAD_SIZE,) or not report["readback_exact"] or not media_path.is_file() or media_path.read_bytes()!=packet:
                raise RuntimeError("active upload preservation failed")
        else:
            if row is not None or status!=404 or media_path.is_file():
                raise RuntimeError("expired row/file cleanup failed")
        status,data=rc.req("GET",rc.get_path(positive),recipient)
        if status!=200 or data!=control:
            raise RuntimeError("positive object changed")
        report["positive_preserved"]=True
        report["passed"]=True
    except Exception as exc:
        report["failure"]=str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__
    print(json.dumps(report,sort_keys=True))
    return 0 if report["passed"] else 1

def outer():
    from run_matrix_fixture import IMAGE,NAME,run,state,register_fixture_user
    import reservation_cleanup as rc
    import reservation_overlap as overlap
    mode=os.environ["SM_FENCE_MODE"];block=os.environ["SM_FENCE_BLOCK"]
    if mode not in ("active","idle") or block not in ("1","2"):
        raise RuntimeError("invalid cell")
    out=pathlib.Path(os.environ["SM_ARTIFACT_OUT"])
    out.mkdir(parents=True,exist_ok=True)
    env=os.environ.copy();volume=NAME+"-data"
    patch="""import yaml
p='/data/homeserver.yaml'
with open(p) as f: d=yaml.safe_load(f)
d['listeners']=[{'port':18008,'tls':False,'type':'http','bind_addresses':['127.0.0.1'],'resources':[{'names':['client'],'compress':False}]}]
d.update(enable_registration=False,allow_guest_access=False,url_preview_enabled=False,report_stats=False,
         federation_domain_whitelist=[],max_upload_size='4M',max_pending_media_uploads=2,unused_expiration_time='8s',
         modules=[{'module':'sm_native_fence.NativeFence','config':{}}])
d['rc_login']={k:{'per_second':100,'burst_count':100} for k in ('address','account','failed_attempts')}
with open(p,'w') as f: yaml.safe_dump(d,f)
"""
    with tempfile.TemporaryDirectory(prefix="sm-fence-module-") as tmp:
        module_dir=pathlib.Path(tmp);module_dir.chmod(0o755)
        for name,src in (("sm_native_fence.py",__file__),("reservation_overlap.py",overlap.__file__)):
            dst=module_dir/name;dst.write_bytes(pathlib.Path(src).read_bytes());dst.chmod(0o644)
        try:
            run(["docker","pull",IMAGE])
            run(["docker","volume","create",volume],quiet=True)
            run(["docker","run","--rm","--network","none","-v",volume+":/data","-e","SYNAPSE_SERVER_NAME=fixture.invalid","-e","SYNAPSE_REPORT_STATS=no",IMAGE,"generate"],quiet=True)
            run(["docker","run","--rm","--network","none","--user","0","-v",volume+":/data","--entrypoint","python",IMAGE,"-c",patch],quiet=True)
            run(["docker","run","-d","--name",NAME,"--network","none","-v",volume+":/data","-v",str(module_dir)+":/fixture-module:ro","-e","PYTHONPATH=/fixture-module",IMAGE],quiet=True)
            probe="import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:18008/_matrix/client/versions',timeout=2).status==200"
            for _ in range(90):
                if not state().startswith("running "):
                    raise RuntimeError("fixture exited")
                if run(["docker","exec",NAME,"python","-c",probe],quiet=True,required=False).returncode==0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError("fixture not ready")
            flags=[]
            for name in ("sender","recipient"):
                password=register_fixture_user(NAME,name)
                key="SM_CLEANUP_"+name.upper()+"_PASSWORD"
                env[key]=password;flags.extend(["-e",key])
            for key in ("SM_FENCE_MODE","SM_FENCE_BLOCK","GITHUB_SHA"): flags.extend(["-e",key])
            for name,src in (("reservation_cleanup.py",rc.__file__),("reservation_overlap.py",overlap.__file__),("sm-native-fence.py",__file__)):
                run(["docker","cp",str(pathlib.Path(src).resolve()),NAME+":/tmp/"+name],quiet=True)
            result=run(["docker","exec",*flags,NAME,"python","/tmp/sm-native-fence.py","--inside"],env=env,capture_output=True,text=True,required=False)
            try: report=json.loads(result.stdout)
            except ValueError: report={"mode":mode,"block":int(block),"passed":False,"failure":"no structured provider report"}
            (out/"native-fence-trial.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
            if result.returncode or not report.get("passed"):
                raise RuntimeError("native fence experiment failed; evidence retained")
            print("native fence trial passed",mode,block)
        finally:
            run(["docker","rm","-f",NAME],quiet=True,required=False)
            run(["docker","volume","rm",volume],quiet=True,required=False)

if __name__=="__main__":
    if sys.argv[1:]==["--inside"]: sys.exit(inside())
    if sys.argv[1:]: raise SystemExit("fixed fixture only")
    outer()
