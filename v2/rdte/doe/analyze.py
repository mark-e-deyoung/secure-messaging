"""Analyze preregistered DOE-001 runner blocks, without pooling request rows.

The block is the paired replicate; within-cell observations are subsamples.
Screening intervals are unadjusted for multiplicity, not confirmation.
"""
import argparse
import csv
import hashlib
import itertools
import json
import math
import pathlib
import statistics
import sys

DESIGN=pathlib.Path(__file__).with_name("design.json")
PLAN=json.loads(DESIGN.read_text())
DESIGN_HASH=hashlib.sha256(DESIGN.read_bytes()).hexdigest()
T95=3.182446305  # df=3, exactly four independently allocated blocks


def quantile(values,p):
    values=sorted(values)
    i=(len(values)-1)*p
    lo=math.floor(i)
    hi=math.ceil(i)
    return values[lo]+(i-lo)*(values[hi]-values[lo])


def write_csv(path,rows):
    if not rows:
        path.write_text("")
        return
    with path.open("w",newline="",encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def analyze(root,out,source):
    out.mkdir(parents=True,exist_ok=True)
    by={}
    defects=[]
    all_rows=[]
    cells=[]
    for f in sorted(root.rglob("trials.json")):
        try:
            d=json.loads(f.read_text())
            key=(d["track"],d["block"])
            if key in by:
                raise ValueError("duplicate block")
            if d["track"] not in PLAN["tracks"] or d["block"] not in PLAN["blocks"]:
                raise ValueError("unknown track/block")
            seed=PLAN["seed"]+d["block"]+(1000 if d["track"]=="crypto" else 0)
            if d["source_commit"]!=source or d["design_sha256"]!=DESIGN_HASH or d["version"]!=PLAN["version"] or d["seed"]!=seed or d["gomaxprocs"]!=2 or d["go_version"]!="go1.27.4" or d["goos"]!="linux":
                raise ValueError("source/design/runtime mismatch")
            by[key]=d
        except (ValueError,KeyError,TypeError) as e:
            defects.append(f"{f.parent.name}: {e}")
    for track,spec in PLAN["tracks"].items():
        names=[x["name"] for x in spec["factors"]]
        expected=set(itertools.product(*(x["levels"] for x in spec["factors"])))
        for block in PLAN["blocks"]:
            d=by.get((track,block))
            if d is None:
                defects.append(f"missing block {track}/{block}")
                continue
            seen=set()
            orders=set()
            for trial in d["trials"]:
                key=tuple(trial["factors"].get(x) for x in names)
                order=trial["order"]
                if set(trial["factors"])!=set(names) or key not in expected or key in seen or order in orders:
                    defects.append(f"invalid or duplicate cell {track}/{block}/{order}")
                    continue
                seen.add(key);orders.add(order)
                rows=trial["rows"]
                errors=sum(bool(r["error"]) for r in rows)
                valid=len(rows)==spec["operations"] and {r["index"] for r in rows}==set(range(spec["operations"])) and trial["wall_ns"]>0
                successful=[r for r in rows if not r["error"] and r["total_ns"]>0 and r["phase1_ns"]>0 and r["phase2_ns"]>0 and r["packet_bytes"]>0]
                good=valid and errors==0 and len(successful)==len(rows) and not trial["check_error"]
                if not good:
                    defects.append(f"correctness/measurement failure {track}/{block}/{order}: {errors} failed; {trial['check_error']}")
                base=dict(track=track,block=block,order=order,concurrency=trial["factors"]["concurrency"],bytes=trial["factors"]["bytes"],guarded=trial["factors"].get("guarded",""))
                for r in rows:
                    all_rows.append(dict(base,**r))
                cell=dict(base,operations=len(rows),errors=errors,valid=good,wall_ms=trial["wall_ns"]/1e6,
                          throughput=len(successful)/(trial["wall_ns"]/1e9) if trial["wall_ns"]>0 else None,
                          median_ms=statistics.median(r["total_ns"] for r in successful)/1e6 if successful else None,
                          p95_ms=quantile([r["total_ns"] for r in successful],.95)/1e6 if successful else None,
                          phase1_median_ms=statistics.median(r["phase1_ns"] for r in successful)/1e6 if successful else None,
                          phase2_median_ms=statistics.median(r["phase2_ns"] for r in successful)/1e6 if successful else None,
                          packet_bytes=statistics.mean(r["packet_bytes"] for r in successful) if successful else None)
                cells.append(cell)
            if seen!=expected or orders!=set(range(1,len(expected)+1)):
                defects.append(f"incomplete factorial {track}/{block}")
    effects=[]
    if not defects:
        for track,spec in PLAN["tracks"].items():
            factors={x["name"]:x["levels"] for x in spec["factors"]}
            for response in ("throughput","median_ms","p95_ms"):
                for k in (1,2):
                    for names in itertools.combinations(factors,k):
                        contrasts=[]
                        for block in PLAN["blocks"]:
                            # Balanced log response: product of coded signs.
                            # 2*mean(log(y)*contrast sign) is high/low log ratio
                            # for main effects, and the two-factor half log
                            # ratio-of-ratios (consistent factorial contrast).
                            subset=[c for c in cells if c["track"]==track and c["block"]==block]
                            contrasts.append(2*statistics.mean(math.log(c[response])*math.prod(1 if c[name]==factors[name][1] else -1 for name in names) for c in subset))
                        mean=statistics.mean(contrasts)
                        half=T95*statistics.stdev(contrasts)/math.sqrt(len(contrasts))
                        ratio,lo,hi=math.exp(mean),math.exp(mean-half),math.exp(mean+half)
                        signal=(ratio>=1.15 and lo>1) or (ratio<=1/1.15 and hi<1)
                        effects.append(dict(track=track,response=response,effect=":".join(names),blocks=len(contrasts),
                                            ratio=ratio,ci95_low=lo,ci95_high=hi,screening_signal=signal,
                                            block_log_contrasts=json.dumps(contrasts)))
    write_csv(out/"raw-operations.csv",all_rows)
    write_csv(out/"cells.csv",cells)
    write_csv(out/"effects.csv",effects)
    summary=dict(design=PLAN["version"],design_sha256=DESIGN_HASH,source_commit=source,blocks=len(by),
                 cells=len(cells),operations=len(all_rows),correctness_failures=defects,
                 screening_signals=[e for e in effects if e["screening_signal"]],
                 all_effects=effects,interpretation=PLAN["analysis"]["decision"],
                 runtime_blocks=[{k:d[k] for k in ("track","block","go_version","goos","goarch","cpus","gomaxprocs","seed")} for _,d in sorted(by.items())])
    (out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    lines=["# DOE-001 screening results","",f"Source: {source}",f"Runner blocks: {len(by)}; cells: {len(cells)}; raw operations: {len(all_rows)}.",f"Correctness/measurement defects: {len(defects)}.","",
           "Ratios are high/low geometric contrasts from four paired independent runner blocks. Interactions are square roots of ratio-of-ratios. Intervals are unadjusted screening intervals, not confirmation. No security setting is selected by speed alone.",""]
    if defects:
        lines.extend(defects)
        lines.append("Performance promotion withheld: incomplete or failed design.")
    else:
        lines+=["| Track | Response | Factor | Ratio | 95% interval | Screen |","|---|---|---|---:|---|---|"]
        for e in effects:
            lines.append(f"| {e['track']} | {e['response']} | {e['effect']} | {e['ratio']:.3f} | {e['ci95_low']:.3f}–{e['ci95_high']:.3f} | {'yes' if e['screening_signal'] else 'no'} |")
    (out/"REPORT.md").write_text("\n".join(lines)+"\n")
    print("\n".join(lines))
    return 1 if defects else 0


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",required=True,type=pathlib.Path)
    p.add_argument("--output",required=True,type=pathlib.Path)
    p.add_argument("--source",required=True)
    a=p.parse_args()
    sys.exit(analyze(a.input,a.output,a.source))
