"""Bounded synthetic experiment: provider upload admission vs native cleanup.

Only fresh network-disabled Synapse, synthetic accounts, exact fixture IDs.
A documented module callback exposes a deterministic post-admission barrier.
The uncoordinated arm is a diagnostic negative control, not a cleanup policy.
"""
import hashlib
import inspect
import json
import os
import pathlib
import re
import secrets
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

ENTERED=pathlib.Path("/tmp/sm-alpha25-entered")
RELEASE=pathlib.Path("/tmp/sm-alpha25-release")
PAYLOAD_SIZE=521

class UploadBarrier:
    def __init__(self, config, api):
        self.api=api
        api.register_media_repository_callbacks(
            is_user_allowed_to_upload_media_of_size=self.check)
    async def check(self, user_id, size):
        if user_id!="@sender:fixture.invalid" or size!=PAYLOAD_SIZE:
            return True
        if ENTERED.exists():
            return False
        pending=ENTERED.with_suffix(".pending")
        pending.write_text(str(int(time.time()*1000)))
        pending.replace(ENTERED)
        until=time.monotonic()+12
        while not RELEASE.exists() and time.monotonic()<until:
            await self.api.sleep(0.05)
        return RELEASE.exists()

def inside():
    import reservation_cleanup as rc
    import importlib.metadata
    from synapse.rest.media.upload_resource import AsyncUploadServlet
    from synapse.media.media_repository import MediaRepository
    mode=os.environ["SM_OVERLAP_MODE"]
    block=int(os.environ["SM_OVERLAP_BLOCK"])
    source=os.environ["GITHUB_SHA"]
    if mode not in ("guarded-defer","diagnostic-uncoordinated") or block not in (1,2) or not re.fullmatch(r"[a-f0-9]{40}",source):
        raise RuntimeError("invalid bounded cell")
    report={"mode":mode,"block":block,"source_commit":source,"passed":False}
    try:
        handler=inspect.getsource(AsyncUploadServlet.on_PUT)
        deletion=inspect.getsource(MediaRepository._remove_local_media_from_disk)
        report["runtime"]={
            "version":importlib.metadata.version("matrix-synapse"),
            "upload_sha256":hashlib.sha256(handler.encode()).hexdigest(),
            "delete_sha256":hashlib.sha256(deletion.encode()).hexdigest(),
            "upload_lock": "try_acquire_lock" in handler,
            "verify_before_metadata": handler.index("verify_can_upload") < handler.index("_get_file_metadata"),
            "delete_uses_same_lock": "try_acquire_lock" in deletion or "_UPLOAD_MEDIA_LOCK_NAME" in deletion,
        }
        if not report["runtime"]["upload_lock"] or not report["runtime"]["verify_before_metadata"]:
            raise RuntimeError("unexpected upload handler")
        sender=rc.login("sender"); recipient=rc.login("recipient"); admin=rc.login("observer")
        positive,_=rc.create(sender)
        control=secrets.token_bytes(128)
        rc.expect(rc.req("PUT",rc.put_path(positive),sender,control,True)[0],200,"positive upload")
        mid,expiry=rc.create(sender)
        packet=secrets.token_bytes(PAYLOAD_SIZE)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(rc.req,"PUT",rc.put_path(mid),sender,packet,True)
            try:
                until=time.monotonic()+4
                while not ENTERED.exists() and not future.done() and time.monotonic()<until:
                    time.sleep(0.025)
                if not ENTERED.exists():
                    raise RuntimeError("post-verification barrier not reached")
                entered=int(ENTERED.read_text())
                report["entered_before_expiry"]=entered<expiry
                if entered>=expiry or future.done():
                    raise RuntimeError("upload was not paused before expiry")
                delay=expiry/1000-time.time()+0.35
                if delay>rc.TTL+2:
                    raise RuntimeError("unbounded expiry wait")
                time.sleep(max(0,delay))
                with rc.read_db() as db:
                    row=db.execute("SELECT user_id,media_length,created_ts FROM local_media_repository WHERE media_id=?",(mid,)).fetchone()
                if not row or row[0]!="@sender:"+rc.SERVER or row[1] is not None or row[2]+rc.TTL*1000>=int(time.time()*1000) or future.done():
                    raise RuntimeError("expired empty and in-flight precondition failed")
                report["expired_empty_while_upload_active"]=True
                status,_=rc.req("DELETE",rc.admin_path(mid),sender)
                rc.expect(status,403,"ordinary identity deletion")
                report["ordinary_delete_denied"]=True
                if mode=="guarded-defer":
                    # External barrier knowledge models an authoritative active
                    # operation fence; a read-only inventory alone is insufficient.
                    report["maintenance_deferred"]=True
                    report["delete_called"]=False
                else:
                    status,raw=rc.req("DELETE",rc.admin_path(mid),admin)
                    report["delete_called"]=True
                    report["delete_status"]=status
                    rc.expect(status,200,"diagnostic exact-ID delete")
                    receipt=json.loads(raw)
                    if receipt.get("deleted_media")!=[mid] or receipt.get("total")!=1:
                        raise RuntimeError("wrong diagnostic receipt")
                    with rc.read_db() as db:
                        absent=db.execute("SELECT COUNT(*) FROM local_media_repository WHERE media_id=?",(mid,)).fetchone()[0]==0
                    if not absent or future.done():
                        raise RuntimeError("row not removed while admitted upload paused")
                    report["removed_before_release"]=True
            finally:
                RELEASE.touch()
            status,raw=future.result(timeout=6)
        report["upload_status"]=status
        if not 200<=status<300:
            try: report["upload_code"]=json.loads(raw).get("errcode","")
            except ValueError: report["upload_code"]="non-json"
        with rc.read_db() as db:
            row=db.execute("SELECT media_length FROM local_media_repository WHERE media_id=?",(mid,)).fetchone()
        report["final_row_present"]=row is not None
        report["final_media_length"]=row[0] if row else None
        get_status,data=rc.req("GET",rc.get_path(mid),recipient)
        report["readback_status"]=get_status
        report["readback_exact"]=get_status==200 and data==packet
        # Independently observe the exact local file, not just SQL metadata.
        import yaml
        from synapse.media.filepath import MediaFilePaths
        with open("/data/homeserver.yaml") as stream: cfg=yaml.safe_load(stream)
        store=pathlib.Path(cfg.get("media_store_path","/data/media_store"))
        if not store.is_absolute(): store=pathlib.Path("/data")/store
        media_path=pathlib.Path(MediaFilePaths(str(store)).local_media_filepath(mid))
        report["file_present"]=media_path.is_file()
        report["file_exact"]=media_path.is_file() and media_path.read_bytes()==packet
        if mode=="guarded-defer":
            if status!=200 or row!=(PAYLOAD_SIZE,) or not report["readback_exact"] or not report["file_exact"]:
                raise RuntimeError("deferred maintenance did not preserve admitted upload")
            report["fresh_populated_row_refused"]=True
            report["outcome"]="preserved"
        else:
            if 200<=status<300 and not report["readback_exact"]:
                outcome="accepted_without_readback"
            elif status!=200 and row is None and report["file_present"]:
                outcome="orphan_file_after_interference"
            elif status!=200:
                outcome="upload_interrupted"
            elif report["readback_exact"]:
                outcome="completed_despite_overlap"
            else:
                outcome="other_observed"
            report["outcome"]=outcome
            report["production_safe"]=False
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
    from run_matrix_fixture import IMAGE,NAME,run,state
    import reservation_cleanup as rc
    mode=os.environ["SM_OVERLAP_MODE"];block=os.environ["SM_OVERLAP_BLOCK"]
    if mode not in ("guarded-defer","diagnostic-uncoordinated") or block not in ("1","2"):
        raise RuntimeError("invalid cell")
    out=pathlib.Path(os.environ["SM_ARTIFACT_OUT"])
    out.mkdir(parents=True,exist_ok=True)
    env=os.environ.copy(); volume=NAME+"-data"
    patch="""import yaml
p='/data/homeserver.yaml'
with open(p) as f: d=yaml.safe_load(f)
d['listeners']=[{'port':18008,'tls':False,'type':'http','bind_addresses':['127.0.0.1'],'resources':[{'names':['client'],'compress':False}]}]
d.update(enable_registration=False,allow_guest_access=False,url_preview_enabled=False,report_stats=False,
         federation_domain_whitelist=[],max_upload_size='4M',max_pending_media_uploads=2,unused_expiration_time='8s',
         modules=[{'module':'sm_upload_barrier.UploadBarrier','config':{}}])
d['rc_login']={k:{'per_second':100,'burst_count':100} for k in ('address','account','failed_attempts')}
with open(p,'w') as f: yaml.safe_dump(d,f)
"""
    with tempfile.TemporaryDirectory(prefix="sm-overlap-module-") as tmp:
        module_dir=pathlib.Path(tmp)
        module_dir.chmod(0o755)
        (module_dir/"sm_upload_barrier.py").write_bytes(pathlib.Path(__file__).read_bytes())
        (module_dir/"sm_upload_barrier.py").chmod(0o644)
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
            for name in ("sender","recipient","observer"):
                password=secrets.token_urlsafe(32)
                run(["docker","exec",NAME,"register_new_matrix_user","-c","/data/homeserver.yaml","-u",name,"-p",password,"--admin" if name=="observer" else "--no-admin",rc.ORIGIN],quiet=True)
                key="SM_CLEANUP_"+name.upper()+"_PASSWORD"
                env[key]=password;flags.extend(["-e",key])
            for key in ("SM_OVERLAP_MODE","SM_OVERLAP_BLOCK","GITHUB_SHA"):
                flags.extend(["-e",key])
            run(["docker","cp",str(pathlib.Path(rc.__file__).resolve()),NAME+":/tmp/reservation_cleanup.py"],quiet=True)
            run(["docker","cp",str(pathlib.Path(__file__).resolve()),NAME+":/tmp/sm-overlap.py"],quiet=True)
            result=run(["docker","exec",*flags,NAME,"python","/tmp/sm-overlap.py","--inside"],env=env,capture_output=True,text=True,required=False)
            try:
                report=json.loads(result.stdout)
            except ValueError:
                report={"mode":mode,"block":int(block),"passed":False,"failure":"no structured provider report"}
            (out/"overlap-trial.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
            if result.returncode or not report.get("passed"):
                raise RuntimeError("overlap experiment failed; evidence retained")
            print("overlap experiment complete",mode,block,report["outcome"])
        finally:
            run(["docker","rm","-f",NAME],quiet=True,required=False)
            run(["docker","volume","rm",volume],quiet=True,required=False)

if __name__=="__main__":
    if sys.argv[1:]==["--inside"]:
        sys.exit(inside())
    if sys.argv[1:]:
        raise SystemExit("fixed fixture only")
    outer()
