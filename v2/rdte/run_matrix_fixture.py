"""Run a synthetic Matrix artifact qualification in a network-disabled container.

The compiled Linux test binary and disposable Synapse share a loopback-only
network namespace. No host port, federation, public registration, or external
network access is available during the server/test phase.
"""
import os
import sys
import pathlib
import re
import secrets
import subprocess
import tempfile
import time

IMAGE = "matrixdotorg/synapse@sha256:2cdc84f1de4687af89e4b7b1fe7b5f93e0ee7913243b63f79b05319cb6a8f525"
ROOT = pathlib.Path(__file__).resolve().parent
NAME = "sm-matrix-fixture-" + secrets.token_hex(5)
PORT = "18008"
ORIGIN = "http://127.0.0.1:" + PORT
OUTPUT = "/tmp/sm-artifact-output"
EXPECTED_OUTPUTS = {
    "matrix-delivery-summary.json",
    "synthetic-matrix-sealed-packet.json",
    "synthetic-matrix-verified-receipt.json",
}


def run(args, *, quiet=False, required=True, **kwargs):
    if quiet:
        kwargs.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p = subprocess.run(args, timeout=180, **kwargs)
    if required and p.returncode:
        # Never echo subprocess arguments (fixture registration passwords).
        raise RuntimeError("fixture subprocess failed: " + args[0] + " status " + str(p.returncode))
    return p


def register_fixture_user(container, user, admin=False):
    """Native password-file option; fixture credentials never in argv/logs."""
    if user not in ("sender","recipient","outsider","observer") or admin!=(user=="observer"):
        raise RuntimeError("invalid disposable registration profile")
    password=secrets.token_urlsafe(32)
    if os.environ.get("SM_FIXTURE_LEADING_DASH")=="1":
        password="-"+password
    helper="""import os, sys, tempfile
value=sys.stdin.read(256)
if not value or len(value)>128: raise SystemExit(2)
fd,path=tempfile.mkstemp(prefix='sm-register-',dir='/tmp')
with os.fdopen(fd,'w') as stream: stream.write(value)
print(path)
"""
    created=run(["docker","exec","-i",container,"python","-c",helper],input=password,
                capture_output=True,text=True,required=False)
    path=created.stdout.strip()
    if created.returncode or not re.fullmatch(r"/tmp/sm-register-[A-Za-z0-9_]+",path):
        raise RuntimeError("fixture password-file creation failed")
    try:
        result=run(["docker","exec",container,"register_new_matrix_user","-c","/data/homeserver.yaml",
                    "-u",user,"--password-file",path,"--admin" if admin else "--no-admin",ORIGIN],
                    capture_output=True,text=True,required=False)
        if result.returncode:
            # Do not export raw registrar output or secret-bearing argv.
            category="argument-parse" if "usage:" in result.stderr.lower() else "registration"
            raise RuntimeError("fixture "+category+" exit "+str(result.returncode))
    finally:
        removed=run(["docker","exec",container,"rm","-f",path],quiet=True,required=False)
        if removed.returncode:
            raise RuntimeError("fixture password-file cleanup failed")
    return password


def state():
    p = run(["docker", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", NAME],
            capture_output=True, text=True, required=False)
    if p.returncode:
        return "absent"
    value = p.stdout.strip()
    if any(value.startswith(x + " ") for x in ("running", "exited", "created", "dead", "restarting")):
        return value
    return "unknown"


def diagnose():
    # Report only fixed diagnostic categories, never raw homeserver config,
    # account identifiers, passwords, tokens, signing keys or full logs.
    print("fixture container state:", state(), flush=True)
    p = run(["docker","logs","--tail","80",NAME],capture_output=True,text=True,required=False)
    raw = p.stdout + p.stderr
    for marker in ("ConfigError","PermissionError","Address already in use",
                   "Traceback","ModuleNotFoundError","Invalid configuration",
                   "YAML","OperationalError","DatabaseError","Starting Synapse"):
        if marker.lower() in raw.lower():
            print("fixture startup diagnostic category:", marker, flush=True)


def main():
    # Fixed independent profiles; do not accept arbitrary test paths or commands.
    if len(sys.argv)>2 or (len(sys.argv)==2 and sys.argv[1] not in ("artifact","e2ee","combined","custody","crash","media-doe","preallocated","native-preallocated","allocation-fault","reservation-limits","actor-recovery","authenticated-ingress","durable-consumer","publication-recovery","initial-worker","exclusive-custody","native-takeover","media-observer","return-observer")):
        raise SystemExit("usage: run_matrix_fixture.py [artifact|e2ee|combined|custody|crash|media-doe|preallocated|native-preallocated|allocation-fault|reservation-limits|actor-recovery|authenticated-ingress|durable-consumer|publication-recovery|initial-worker|exclusive-custody|native-takeover|media-observer|return-observer]")
    scenario=sys.argv[1] if len(sys.argv)==2 else "artifact"
    module="matrix-e2ee-integration" if scenario=="e2ee" else "artifact-integration"
    test_name={"artifact":"TestMatrixArtifactDelivery","e2ee":"TestNativeMatrixRoomEncryption","combined":"TestCombinedNativeArtifactDelivery","custody":"TestNativeCryptoProcessRecovery","crash":"TestCombinedNativeArtifactCrashRecovery","media-doe":"TestDOE005MediaReservation","preallocated":"TestMatrixPreallocatedArtifactDelivery","native-preallocated":"TestCombinedNativePreallocatedCrashRecovery","allocation-fault":"TestCanonicalAllocationFaults","reservation-limits":"TestProviderReservationLimits","actor-recovery":"TestCombinedIndependentActorRecovery","authenticated-ingress":"TestCombinedAuthenticatedIngress","durable-consumer":"TestCombinedDurableConsumerDispatch","publication-recovery":"TestCombinedPublicationWorkerRecovery","initial-worker":"TestCombinedInitialWorkerRecovery","exclusive-custody":"TestCombinedExclusiveCustodyRecovery","native-takeover":"TestCombinedNativeInitialTakeover","media-observer":"TestCombinedIndependentMediaObservation","return-observer":"TestCombinedIndependentReturnObservation"}[scenario]
    expected=EXPECTED_OUTPUTS if scenario in ("artifact","combined","crash","preallocated","native-preallocated","actor-recovery","authenticated-ingress","durable-consumer","publication-recovery","initial-worker","exclusive-custody","native-takeover","media-observer","return-observer") else ({"matrix-custody-summary.json"} if scenario=="custody" else {"matrix-e2ee-summary.json"})
    if scenario=="media-doe": expected={"media-trials.json"}
    if scenario=="allocation-fault": expected={"allocation-fault-trials.json"}
    if scenario=="reservation-limits": expected={"reservation-limits.json"}
    env = os.environ.copy()
    host_output = pathlib.Path(env["SM_ARTIFACT_OUT"]).resolve()
    volume = NAME + "-data"
    config_patch = """
import yaml
p='/data/homeserver.yaml'
with open(p) as f: d=yaml.safe_load(f)
d['listeners']=[{'port':18008,'tls':False,'type':'http','bind_addresses':['127.0.0.1'],'resources':[{'names':['client'],'compress':False}]}]
d.update(enable_registration=False,allow_guest_access=False,url_preview_enabled=False,report_stats=False,
         federation_domain_whitelist=[],max_upload_size='4M')
for key in ('rc_message','rc_registration'):
    d[key]={'per_second':100,'burst_count':100}
d['rc_login']={k:{'per_second':100,'burst_count':100} for k in ('address','account','failed_attempts')}
d['rc_joins']={k:{'per_second':100,'burst_count':100} for k in ('local','remote')}
d['rc_invites']={k:{'per_second':100,'burst_count':100} for k in ('per_room','per_user','per_issuer')}
with open(p,'w') as f: yaml.safe_dump(d,f)
"""
    if scenario=="reservation-limits":
        # Strictly bounded experiment factors. No arbitrary configuration.
        quota=env.get("SM_RESERVATION_QUOTA")
        ttl=env.get("SM_RESERVATION_TTL")
        block=env.get("SM_RESERVATION_BLOCK")
        if quota not in ("2","4") or ttl not in ("15","25") or block not in ("1","2"):
            raise RuntimeError("invalid reservation experiment factors")
        config_patch=config_patch.replace("with open(p,'w') as f: yaml.safe_dump(d,f)",
            "d['max_pending_media_uploads']="+quota+"\nd['unused_expiration_time']='"+ttl+"s'\nwith open(p,'w') as f: yaml.safe_dump(d,f)")
    with tempfile.TemporaryDirectory(prefix="sm-matrix-test-") as temp:
        binary = pathlib.Path(temp) / "fixture.test"
        # Compile from the admitted module lock on the host. The Debian-based
        # fixture image must support the binary's CGO/race runtime; if not, fail
        # the gate, rather than silently dropping the race detector.
        tags=["-tags=goolm"] if scenario=="e2ee" else (["-tags=goolm,combined","-modfile=combined.mod"] if scenario in ("combined","custody","crash","native-preallocated","actor-recovery","authenticated-ingress","durable-consumer","publication-recovery","initial-worker","exclusive-custody","native-takeover","media-observer","return-observer") else [])
        run(["go","test","-mod=readonly","-race",*tags,"-c","-o",str(binary),"."],
            cwd=ROOT/module,env=env)
        try:
            run(["docker","pull",IMAGE])
            run(["docker","volume","create",volume],quiet=True)
            run(["docker","run","--rm","--network","none","-v",volume+":/data",
                 "-e","SYNAPSE_SERVER_NAME=fixture.invalid","-e","SYNAPSE_REPORT_STATS=no",IMAGE,"generate"],quiet=True)
            run(["docker","run","--rm","--network","none","--user","0","-v",volume+":/data",
                 "--entrypoint","python",IMAGE,"-c",config_patch],quiet=True)
            run(["docker","run","-d","--name",NAME,"--network","none","-v",volume+":/data",IMAGE],quiet=True)
            probe = "import urllib.request; r=urllib.request.urlopen('" + ORIGIN + "/_matrix/client/versions',timeout=2); assert r.status==200"
            for _ in range(90):
                if not state().startswith("running "):
                    diagnose()
                    raise RuntimeError("disposable homeserver process exited")
                if run(["docker","exec",NAME,"python","-c",probe],quiet=True,required=False).returncode == 0:
                    break
                time.sleep(1)
            else:
                diagnose()
                raise RuntimeError("disposable homeserver did not become ready inside its own namespace")
            print("fixture Synapse ready inside network-disabled namespace",flush=True)
            for user in ("sender","recipient","outsider"):
                password=register_fixture_user(NAME,user)
                env["SM_MATRIX_"+user.upper()+"_PASSWORD"]=password
            run(["docker","cp",str(binary),NAME+":/tmp/sm-fixture.test"],quiet=True)
            run(["docker","exec","--user","0",NAME,"chmod","0755","/tmp/sm-fixture.test"],quiet=True)
            env["SM_MATRIX_FIXTURE"]="1"
            env["SM_ARTIFACT_OUT"]=OUTPUT
            # Import ephemeral values by variable name, not command-line value.
            flags=[]
            for key in ("SM_MATRIX_FIXTURE","SM_ARTIFACT_OUT","SM_MATRIX_SENDER_PASSWORD",
                        "SM_MATRIX_RECIPIENT_PASSWORD","SM_MATRIX_OUTSIDER_PASSWORD"):
                flags.extend(["-e",key])
            if scenario=="media-doe":
                flags.extend(["-e","SM_MEDIA_DOE_BLOCK","-e","GITHUB_SHA"])
            if scenario=="allocation-fault":
                flags.extend(["-e","SM_ALLOCATION_BLOCK","-e","GITHUB_SHA"])
            if scenario=="reservation-limits":
                flags.extend(["-e","SM_RESERVATION_QUOTA","-e","SM_RESERVATION_TTL","-e","SM_RESERVATION_BLOCK","-e","GITHUB_SHA"])
            result=run(["docker","exec","--user","65534:65534",*flags,NAME,"/tmp/sm-fixture.test",
                 "-test.v","-test.count=1","-test.timeout=150s","-test.run=^"+test_name+"$"],env=env,required=scenario not in ("media-doe","allocation-fault","reservation-limits"))
            host_output.mkdir(parents=True,exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="sm-matrix-output-") as out:
                run(["docker","cp",NAME+":"+OUTPUT+"/.",out],quiet=True)
                paths=list(pathlib.Path(out).iterdir())
                if {p.name for p in paths} != expected or any(not p.is_file() or p.is_symlink() for p in paths):
                    raise RuntimeError("unexpected synthetic artifact outputs")
                for path in paths:
                    (host_output/path.name).write_bytes(path.read_bytes())
            if scenario=="reservation-limits":
                # Separate read-only provider oracle, aggregate counts only.
                # This is not a cleanup command or a part of client recovery.
                observer = """
import json, sqlite3, time, sys, yaml
with open('/data/homeserver.yaml') as f: cfg=yaml.safe_load(f)
db=cfg['database']['args']['database']
from pathlib import Path
if not Path(db).is_absolute(): db=str(Path('/data')/db)
conn=sqlite3.connect(Path(db).resolve().as_uri()+'?mode=ro', uri=True, timeout=5)
conn.execute('PRAGMA query_only=ON')
cutoff=int(time.time()*1000)-int(sys.argv[1])*1000
expired=conn.execute('SELECT COUNT(*) FROM local_media_repository WHERE media_length IS NULL AND created_ts < ?', (cutoff,)).fetchone()[0]
empty=conn.execute('SELECT COUNT(*) FROM local_media_repository WHERE media_length IS NULL').fetchone()[0]
uploaded=conn.execute('SELECT COUNT(*) FROM local_media_repository WHERE media_length IS NOT NULL').fetchone()[0]
print(json.dumps({'expired_empty_rows':expired,'all_empty_rows':empty,'uploaded_rows':uploaded,'read_only':True,'physical_cleanup_qualified':False}))
conn.close()
"""
                observed=run(["docker","exec",NAME,"python","-c",observer,ttl],capture_output=True,text=True,required=False)
                import json
                result_data={"read_only":True,"physical_cleanup_qualified":False,"observer_exit":observed.returncode}
                if observed.returncode==0:
                    result_data.update(json.loads(observed.stdout))
                (host_output/"reservation-server-observation.json").write_text(json.dumps(result_data,indent=2))
                # Observation is required to distinguish logical and physical
                # cleanup; physical deletion itself is not a pass criterion.
                if observed.returncode: raise RuntimeError("read-only provider count unavailable")
            if result.returncode: raise RuntimeError("media fault qualification failed; raw trial evidence retained")
        finally:
            run(["docker","rm","-f",NAME],quiet=True,required=False)
            run(["docker","volume","rm",volume],quiet=True,required=False)


if __name__=="__main__":
    main()
