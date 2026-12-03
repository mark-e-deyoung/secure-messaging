"""DOE-002/003: validate independent blocks and analyze prospective comparisons."""
import argparse
import csv
import hashlib
import itertools
import json
import math
import pathlib
import statistics as st
import sys

DESIGN=pathlib.Path(__file__).with_name("next_design.json")
PLAN=json.loads(DESIGN.read_text())
HASH=hashlib.sha256(DESIGN.read_bytes()).hexdigest()
T95=3.182446305  # four paired blocks; df=3

def q95(values):
    v=sorted(values)
    i=(len(v)-1)*.95
    lo=math.floor(i);hi=math.ceil(i)
    return v[lo]+(i-lo)*(v[hi]-v[lo])

def save_csv(path,rows):
    if not rows:
        path.write_text("")
        return
    with path.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader();w.writerows(rows)

def contrast(values):
    m=st.mean(values)
    h=T95*st.stdev(values)/math.sqrt(len(values))
    return dict(ratio=math.exp(m),ci95_low=math.exp(m-h),ci95_high=math.exp(m+h),block_log_ratios=values)

def run(root,out,source):
    out.mkdir(parents=True,exist_ok=True)
    by={}
    defects=[]
    rows=[]
    cells=[]
    for f in sorted(root.rglob("trials.json")):
        try:
            d=json.loads(f.read_text())
            track,block=d["track"],d["block"]
            key=(track,block)
            if key in by or track not in PLAN["tracks"] or block not in PLAN["blocks"]:
                raise ValueError("unexpected/duplicate block")
            seed=PLAN["seed"]+block+(1000 if track=="cryptoscale" else 0)
            if (d["version"],d["design_sha256"],d["source_commit"],d["seed"],d["go_version"],d["goos"],d["goarch"])!=(PLAN["version"],HASH,source,seed,"go1.27.4","linux","amd64") or d["cpus"]<4:
                raise ValueError("source/design/runtime mismatch")
            by[key]=d
        except (ValueError,TypeError,KeyError) as e:
            defects.append(f"{f.parent.name}: {e}")
    for track,spec in PLAN["tracks"].items():
        names=[x["name"] for x in spec["factors"]]
        expected=set(itertools.product(*(x["levels"] for x in spec["factors"])))
        for block in PLAN["blocks"]:
            d=by.get((track,block))
            if d is None:
                defects.append(f"missing block {track}/{block}");continue
            seen=set();orders=set()
            for t in d["trials"]:
                key=tuple(t["factors"].get(x) for x in names);order=t["order"]
                if set(t["factors"])!=set(names) or key not in expected or key in seen or order in orders:
                    defects.append(f"bad cell {track}/{block}/{order}");continue
                seen.add(key);orders.add(order)
                fac=t["factors"]
                rr=t["rows"] or []
                n=spec["operations"]
                cpu=fac.get("cpu",2)
                valid=(len(rr)==n and {r["index"] for r in rr}==set(range(n))
                       and t["actual_cpu"]==cpu and t["wall_ns"]>0 and t["cpu_ns"]>0 and t["alloc_bytes"]>0 and t["process_peak_rss_kib"]>0 and not t["check_error"])
                for r in rr:
                    valid=valid and not r["error"] and r["phase1_ns"]>0 and r["phase2_ns"]>0 and r["total_ns"]>=r["phase1_ns"]+r["phase2_ns"] and r["packet_bytes"]>0 and 0<=r["queue_wait_ns"]<=r["total_ns"]
                    if track=="cryptoscale" or fac.get("queue")==0:
                        valid=valid and r["queue_wait_ns"]==0
                base=dict(track=track,block=block,order=order,queue=fac.get("queue",""),concurrency=fac["concurrency"],cpu=cpu,bytes=fac["bytes"])
                rows.extend(dict(base,**r) for r in rr)
                if not valid:
                    defects.append(f"correctness/measurement failure {track}/{block}/{order}: {t['check_error']}")
                    continue
                ops=n/(t["wall_ns"]/1e9)
                cells.append(dict(base,operations=n,wall_ms=t["wall_ns"]/1e6,throughput=ops,mib_per_second=ops*fac["bytes"]/1048576,
                                  median_ms=st.median(r["total_ns"] for r in rr)/1e6,p95_ms=q95([r["total_ns"] for r in rr])/1e6,
                                  queue_wait_median_ms=st.median(r["queue_wait_ns"] for r in rr)/1e6,
                                  queue_wait_p95_ms=q95([r["queue_wait_ns"] for r in rr])/1e6,
                                  phase1_median_ms=st.median(r["phase1_ns"] for r in rr)/1e6,
                                  phase2_median_ms=st.median(r["phase2_ns"] for r in rr)/1e6,
                                  cpu_ms_per_op=t["cpu_ns"]/1e6/n,alloc_bytes_per_op=t["alloc_bytes"]/n,
                                  heap_end_bytes=t["heap_end_bytes"],cumulative_process_peak_rss_kib=t["process_peak_rss_kib"]))
            if seen!=expected or orders!=set(range(1,len(expected)+1)):
                defects.append(f"incomplete factorial {track}/{block}")
    effects=[];frontier=[];primary=None
    if not defects:
        ix={(c["track"],c["block"],c["queue"],c["concurrency"],c["cpu"],c["bytes"]):c for c in cells}
        def paired(caller,size,response,block):
            a=ix["writer",block,0,caller,2,size][response]
            b=ix["writer",block,1,caller,2,size][response]
            return math.log(b/a)
        primary={}
        for response in ("throughput","p95_ms"):
            primary[response]=contrast([st.mean(paired(8,size,response,b) for size in (4096,262144)) for b in PLAN["blocks"]])
        primary["candidate_passes_performance_criterion"]=primary["throughput"]["ci95_low"]>1.15 and primary["p95_ms"]["ci95_high"]<1.0
        for caller,size,response in itertools.product((1,2,4,8),(4096,262144),("throughput","median_ms","p95_ms","cpu_ms_per_op","alloc_bytes_per_op")):
            effects.append(dict(concurrency=caller,bytes=size,response=response,**contrast([paired(caller,size,response,b) for b in PLAN["blocks"]])))
        for size in (4096,262144):
            group=[]
            for cpu,caller in itertools.product((1,2,4),(1,2,4,8)):
                subset=[ix["cryptoscale",b,"",caller,cpu,size] for b in PLAN["blocks"]]
                metrics={k:st.median(c[k] for c in subset) for k in ("throughput","mib_per_second","p95_ms","median_ms","cpu_ms_per_op","alloc_bytes_per_op","phase1_median_ms","phase2_median_ms")}
                group.append(dict(bytes=size,cpu=cpu,concurrency=caller,**metrics))
            def dominates(a,b):
                scores=lambda x:(-x["throughput"],x["p95_ms"],x["cpu_ms_per_op"],x["alloc_bytes_per_op"])
                aa,bb=scores(a),scores(b)
                return all(x<=y for x,y in zip(aa,bb)) and any(x<y for x,y in zip(aa,bb))
            for c in group:
                c["pareto"]=not any(dominates(o,c) for o in group)
            frontier.extend(group)
    save_csv(out/"raw-operations.csv",rows)
    save_csv(out/"cells.csv",cells)
    save_csv(out/"writer-contrasts.csv",effects)
    save_csv(out/"crypto-configurations.csv",frontier)
    summary=dict(design=PLAN["version"],design_sha256=HASH,source_commit=source,blocks=len(by),cells=len(cells),operations=len(rows),defects=defects,
                 primary_writer=primary,writer_contrasts=effects,crypto_configurations=frontier,
                 qualification_limit="Performance criterion is conditional on separate fault gates and does not authorize a production default. CPU/allocation are process-wide; peak RSS cumulative, not per-cell. Crypto Pareto descriptive, four blocks.")
    (out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(f"blocks={len(by)} cells={len(cells)} operations={len(rows)} defects={len(defects)}")
    if defects:
        print("\n".join(defects));return 1
    print(json.dumps(primary,indent=2))
    print("crypto Pareto candidates:",[(c["bytes"],c["cpu"],c["concurrency"]) for c in frontier if c["pareto"]])
    return 0

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",required=True,type=pathlib.Path);p.add_argument("--output",required=True,type=pathlib.Path);p.add_argument("--source",required=True)
    a=p.parse_args();sys.exit(run(a.input,a.output,a.source))
