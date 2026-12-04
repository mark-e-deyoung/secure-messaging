"""Verify preregistered media and open-loop blocks, retain exact outcomes.

Media pass means the expected safe outcome, not delivery for the hold control.
Arrival metrics count all scheduled offers; compare paired independent blocks.
"""
import argparse,csv,hashlib,itertools,json,math,pathlib,statistics,sys

def write_csv(path,rows):
    if not rows:return
    with path.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)

def quantile(values,p):
    values=sorted(values)
    i=(len(values)-1)*p;lo=math.floor(i);hi=math.ceil(i)
    return values[lo]+(i-lo)*(values[hi]-values[lo])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",required=True,type=pathlib.Path)
    p.add_argument("--output",required=True,type=pathlib.Path)
    p.add_argument("--source",required=True)
    p.add_argument("--track",required=True,choices=["media","arrival"])
    a=p.parse_args()
    base=pathlib.Path(__file__).parent
    design_raw=(base/("media_design.json" if a.track=="media" else "openloop_design.json")).read_bytes()
    d=json.loads(design_raw);design_hash=hashlib.sha256(design_raw).hexdigest()
    keys=("mode","boundary","bytes") if a.track=="media" else ("mode","rate","bytes")
    expected=set(itertools.product(d["modes"],d["boundaries"] if a.track=="media" else d["rates"],d["bytes"]))
    files="media-trials.json" if a.track=="media" else "arrival-trials.json"
    by={};defects=[];cells=[];rows=[]
    for f in sorted(a.input.rglob(files)):
        raw=json.loads(f.read_text());block=raw["block"]
        if block not in d["blocks"] or block in by or raw["design_sha256"]!=design_hash or raw["source_commit"]!=a.source or raw["version"]!=d["version"] or raw["seed"]!=d["seed"]+block or raw["go_version"]!="go1.27.4":
            defects.append("invalid block "+str(block));continue
        if a.track=="arrival" and (raw["gomaxprocs"]!=2 or raw["goos"]!="linux"):
            defects.append("unexpected runtime "+str(block));continue
        by[block]=raw
        seen=set();orders=set()
        for trial in raw["trials"]:
            c=trial["cell"];key=tuple(c[k] for k in keys)
            if set(c)!=set(keys) or key not in expected or key in seen or trial["order"] in orders:
                defects.append("duplicate/invalid cell "+str((block,key)));continue
            seen.add(key);orders.add(trial["order"])
            meta=dict(block=block,order=trial["order"],**c)
            if a.track=="media":
                candidate=c["mode"]=="preallocated"
                status=200 if c["boundary"]=="before_upload" else 409
                good=trial["passed"] and trial["exit_code"]==73 and trial["recovery_ns"]>0 and trial["packet_bytes"]>c["bytes"] and trial["held"]== (not candidate) and trial["recovered"]==candidate and trial["verified"]==candidate and trial["overwrite_denied"]==candidate and trial["wrong_owner_denied"]==candidate and trial["retry_status"]==(status if candidate else 0)
                cells.append(dict(meta,**{k:v for k,v in trial.items() if k not in ("cell","order")},valid=good))
            else:
                r=trial["rows"];success=[x for x in r if x["outcome"]=="accepted"];busy=[x for x in r if x["outcome"] in ("busy_inflight","busy_queue")]
                valid_times=all(x["scheduled_ns"]==x["index"]*1000000000//c["rate"] and x["finish_ns"]>=x["dispatch_ns"]>=x["scheduled_ns"]>=0 and x["wait_ns"]>=0 for x in r)
                good=trial["passed"] and len(r)==d["offers"] and {x["index"] for x in r}==set(range(d["offers"])) and len(success)+len(busy)==len(r) and trial["wall_ns"]>0 and valid_times
                latency=[(x["finish_ns"]-x["scheduled_ns"])/1e6 for x in success]
                timely=sum(x<=d["deadlineMs"] for x in latency)
                cells.append(dict(meta,offered=len(r),accepted=len(success),busy=len(busy),timely=timely,timely_fraction=timely/d["offers"],goodput=len(success)/(trial["wall_ns"]/1e9) if trial["wall_ns"]>0 else 0,p95_success_ms=quantile(latency,.95) if latency else None,wall_ns=trial["wall_ns"],valid=good))
                for x in r:rows.append(dict(meta,**x))
            if not good:defects.append("failed oracle "+str((block,key)))
        if seen!=expected or orders!=set(range(1,len(expected)+1)):defects.append("incomplete block "+str(block))
    if set(by)!=set(d["blocks"]):defects.append("missing block(s)")
    a.output.mkdir(parents=True,exist_ok=True)
    write_csv(a.output/"cells.csv",cells)
    write_csv(a.output/"raw-offers.csv",rows)
    summary=dict(track=a.track,source_commit=a.source,design_sha256=design_hash,blocks=len(by),cells=len(cells),passed=sum(x["valid"] for x in cells),defects=defects)
    if a.track=="media":
        summary["safe_holds"]=sum(x["held"] for x in cells)
        summary["recovered_exact"]=sum(x["recovered"] and x["verified"] for x in cells)
        summary["wrong_owner_denials"]=sum(x["wrong_owner_denied"] for x in cells)
        summary["overwrite_denials"]=sum(x["overwrite_denied"] for x in cells)
        summary["interpretation"]="Safe holds are not delivery; preallocated candidate does not qualify lost create response, expired IDs, production authority, or canonical journal integration."
    else:
        summary["offered"]=sum(x["offered"] for x in cells);summary["accepted"]=sum(x["accepted"] for x in cells);summary["busy"]=sum(x["busy"] for x in cells)
        groups=[]
        if not defects:
            # 6 independent paired runner blocks, t(5), fixed per-condition comparisons.
            for rate,size in itertools.product(d["rates"],d["bytes"]):
                bymode={mode:[next(x for x in cells if x["block"]==b and x["mode"]==mode and x["rate"]==rate and x["bytes"]==size) for b in d["blocks"]] for mode in d["modes"]}
                delta=[q["timely_fraction"]-z["timely_fraction"] for q,z in zip(bymode["queue"],bymode["direct"])]
                mean=statistics.mean(delta);half=2.5705818366*statistics.stdev(delta)/math.sqrt(len(delta))
                group=dict(rate=rate,bytes=size,delta=mean,ci95_low=mean-half,ci95_high=mean+half,screen=(mean-half>(.05 if rate==450 else -.05)),block_differences=delta)
                for mode,cs in bymode.items():
                    group[mode]=dict(median_timely=statistics.median(x["timely_fraction"] for x in cs),median_goodput=statistics.median(x["goodput"] for x in cs),median_p95_success_ms=statistics.median([x["p95_success_ms"] for x in cs if x["p95_success_ms"] is not None]) if any(x["p95_success_ms"] is not None for x in cs) else None,total_busy=sum(x["busy"] for x in cs))
                groups.append(group)
        summary["comparisons"]=groups
        summary["candidate_screen_pass"]=not defects and len(groups)==4 and all(x["screen"] for x in groups)
        summary["interpretation"]="Exploratory paired timely-yield screen at fixed arrival rates. 100 ms fixture budget, not production SLO. No change to prior DOE002 promotion criterion, conditional latency is not enough."
    (a.output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2))
    return bool(defects)
if __name__=="__main__":sys.exit(main())
