"""Run one isolated synthetic Matrix media qualification on a disposable runner.

No private repository, public relay, external signaling, live identities, or
operational data. Loopback-only port; no federation listener, no registration
or guest access. Fixture passwords and tokens never enter logs or artifacts.
"""
import os
import pathlib
import secrets
import subprocess
import time
import urllib.request

IMAGE = "matrixdotorg/synapse@sha256:2cdc84f1de4687af89e4b7b1fe7b5f93e0ee7913243b63f79b05319cb6a8f525"
ROOT = pathlib.Path(__file__).resolve().parent
NAME = "sm-matrix-fixture-" + secrets.token_hex(5)


def run(args, *, quiet=False, required=True, **kwargs):
    if quiet:
        kwargs.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p = subprocess.run(args, timeout=180, **kwargs)
    if required and p.returncode:
        # Never echo subprocess arguments (fixture registration passwords).
        raise RuntimeError("fixture subprocess failed: " + args[0] + " status " + str(p.returncode))
    return p


def main():
    env = os.environ.copy()
    volume = NAME + "-data"
    network = NAME + "-net"
    config_patch = """
import yaml
p='/data/homeserver.yaml'
with open(p) as f: d=yaml.safe_load(f)
d['listeners']=[{'port':8008,'tls':False,'type':'http','bind_addresses':['0.0.0.0'],'resources':[{'names':['client'],'compress':False}]}]
d.update(enable_registration=False,allow_guest_access=False,url_preview_enabled=False,report_stats=False,
         federation_domain_whitelist=[],max_upload_size='4M')
for key in ('rc_message','rc_registration','rc_login','rc_joins','rc_invites'):
    d[key]={'per_second':100,'burst_count':100} if key in ('rc_message','rc_registration') else d.get(key,{})
d['rc_login']={k:{'per_second':100,'burst_count':100} for k in ('address','account','failed_attempts')}
d['rc_joins']={k:{'per_second':100,'burst_count':100} for k in ('local','remote')}
d['rc_invites']={k:{'per_second':100,'burst_count':100} for k in ('per_room','per_user','per_issuer')}
with open(p,'w') as f: yaml.safe_dump(d,f)
"""
    try:
        run(["docker","pull",IMAGE])
        run(["docker","volume","create",volume],quiet=True)
        run(["docker","network","create","--internal",network],quiet=True)
        run(["docker","run","--rm","--network","none","-v",volume+":/data",
             "-e","SYNAPSE_SERVER_NAME=fixture.invalid","-e","SYNAPSE_REPORT_STATS=no",IMAGE,"generate"],quiet=True)
        run(["docker","run","--rm","--network","none","--user","0","-v",volume+":/data",
             "--entrypoint","python",IMAGE,"-c",config_patch],quiet=True)
        run(["docker","run","-d","--name",NAME,"--network",network,
             "-p","127.0.0.1:18008:8008","-v",volume+":/data",IMAGE],quiet=True)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(90):
            try:
                with opener.open("http://127.0.0.1:18008/_matrix/client/versions",timeout=2) as res:
                    if res.status==200: break
            except OSError:
                time.sleep(1)
        else:
            raise RuntimeError("disposable homeserver did not become ready")
        for user in ("sender","recipient","outsider"):
            password=secrets.token_urlsafe(32)
            run(["docker","exec",NAME,"register_new_matrix_user","-c","/data/homeserver.yaml",
                 "-u",user,"-p",password,"--no-admin","http://127.0.0.1:8008"],quiet=True)
            env["SM_MATRIX_"+user.upper()+"_PASSWORD"]=password
        env["SM_MATRIX_FIXTURE"]="1"
        # Required job explicitly selects the real homeserver test.
        run(["go","test","-mod=readonly","-race","-v","-count=1","-timeout=150s",
             "-run","^TestMatrixArtifactDelivery$","./..."],cwd=ROOT/"artifact-integration",env=env)
    finally:
        # Do not publish homeserver logs/config/credentials. Cleanup regardless.
        run(["docker","rm","-f",NAME],quiet=True,required=False)
        run(["docker","network","rm",network],quiet=True,required=False)
        run(["docker","volume","rm",volume],quiet=True,required=False)


if __name__=="__main__":
    main()
