"""Validate all preregistered DOE-004 fault cells. No statistical reliability claim."""
import argparse, csv, hashlib, itertools, json, pathlib, statistics, sys
p=argparse.ArgumentParser()
p.add_argument("--input",required=True,type=pathlib.Path)
p.add_argument("--output",required=True,type=pathlib.Path)
p.add_argument("--source",required=True)
a=p.parse_args()
raw=pathlib.Path(__file__).with_name("fault_design.json").read_bytes()
design=json.loads(raw);digest=hashlib.sha256(raw).hexdigest()
expected=set(itertools.product(*design["factors"].values()))
blocks=set();rows=[];defects=[]
for f in sorted(a.input.rglob("fault-trials.json")):
    d=json.loads(f.read_text());b=d["block"]
    if b not in design["blocks"] or b in blocks or d["source_commit"]!=a.source or d["version"]!=design["version"] or d["design_sha256"]!=digest or d["seed"]!=design["seed"]+b or d["go_version"]!="go1.27.4" or d["goos"]!="linux" or d["gomaxprocs"]!=2:
        defects.append("invalid block "+str(b));continue
    blocks.add(b);seen=set();orders=set()
    for trial in d["trials"]:
        c=trial["cell"];key=tuple(c[k] for k in design["factors"])
        if key in seen or key not in expected or trial["order"] in orders:
            defects.append("invalid cell "+str((b,key)));continue
        seen.add(key);orders.add(trial["order"])
        want=73 if c["interruption"]=="inside_transaction" else 74
        valid=trial["passed"] and trial["atomic"] and trial["replay"] and trial["integrity"] and trial["exit_code"]==want and trial["child_ns"]>0 and trial["recovery_ns"]>0 and trial["stale_denied"]==(c["epoch"]=="advanced")
        if not valid: defects.append("failed oracle "+str((b,key)))
        rows.append(dict(block=b,**c,**{k:v for k,v in trial.items() if k!="cell"},valid=valid))
    if seen!=expected or orders!=set(range(1,len(expected)+1)):defects.append("incomplete block "+str(b))
if blocks!=set(design["blocks"]):defects.append("missing blocks")
a.output.mkdir(parents=True,exist_ok=True)
if rows:
    with (a.output/"fault-cells.csv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
groups=[]
for phase,boundary in itertools.product(design["factors"]["phase"],design["factors"]["interruption"]):
    values=[r["recovery_ns"]/1e6 for r in rows if r["phase"]==phase and r["interruption"]==boundary and r["valid"]]
    if values:groups.append(dict(phase=phase,interruption=boundary,n=len(values),median_recovery_ms=statistics.median(values),min_ms=min(values),max_ms=max(values)))
summary=dict(source_commit=a.source,design_sha256=digest,blocks=len(blocks),cells=len(rows),passed=sum(r["valid"] for r in rows),defects=defects,stale_denials=sum(r["stale_denied"] for r in rows),groups=groups,interpretation="Descriptive controlled local process fault outcomes. No remote effect, production SLO or reliability rate claim.")
(a.output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
print(json.dumps(summary,indent=2))
sys.exit(bool(defects))
