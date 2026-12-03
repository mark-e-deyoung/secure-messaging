//go:build linux

package doe

import (
 "crypto/sha256"
 _ "embed"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "math/rand"
 "os"
 "path/filepath"
 "runtime"
 "strconv"
 "syscall"
 "testing"
)

//go:embed next_design.json
var nextDesign []byte
type NextRow struct{
 Row
 QueueWaitNS int64 `json:"queue_wait_ns"`
}
type NextTrial struct{
 Order int `json:"order"`
 Factors Cell `json:"factors"`
 WallNS int64 `json:"wall_ns"`
 Rows []NextRow `json:"rows"`
 CheckError string `json:"check_error"`
 CPUNS int64 `json:"cpu_ns"`
 AllocBytes uint64 `json:"alloc_bytes"`
 HeapEndBytes uint64 `json:"heap_end_bytes"`
 ProcessPeakRSSKiB int64 `json:"process_peak_rss_kib"`
 ActualCPU int `json:"actual_cpu"`
}
type NextBlock struct{
 Version string `json:"version"`
 DesignSHA256 string `json:"design_sha256"`
 Track string `json:"track"`
 Block int `json:"block"`
 Seed int64 `json:"seed"`
 Source string `json:"source_commit"`
 GoVersion string `json:"go_version"`
 GOOS string `json:"goos"`
 GOARCH string `json:"goarch"`
 CPUs int `json:"cpus"`
 Trials []NextTrial `json:"trials"`
}
func cpuUsage()(int64,int64,error){
 var r syscall.Rusage
 err:=syscall.Getrusage(syscall.RUSAGE_SELF,&r)
 return r.Utime.Nano()+r.Stime.Nano(),r.Maxrss,err
}
// MeasureNext records process-wide CPU and allocation volume ONLY for the
// timed work, excluding fixture initialization and the independent oracle.
// RSS high water is cumulative process peak, not attributable per cell.
func MeasureNext(t *testing.T,run func()NextTrial)NextTrial{
 t.Helper()
 runtime.GC()
 var a,b runtime.MemStats
 runtime.ReadMemStats(&a)
 before,_,err:=cpuUsage();if err!=nil{t.Fatal(err)}
 trial:=run()
 after,peak,err:=cpuUsage();if err!=nil{t.Fatal(err)}
 runtime.ReadMemStats(&b)
 trial.CPUNS=after-before;trial.AllocBytes=b.TotalAlloc-a.TotalAlloc;trial.HeapEndBytes=b.HeapAlloc;trial.ProcessPeakRSSKiB=peak
 return trial
}
func RunNext(t *testing.T,track string,run func(*testing.T,Cell,int)NextTrial){
 t.Helper()
 value:=os.Getenv("SM_DOE_NEXT_BLOCK")
 if value==""{t.Skip("explicit DOE-002/003 execution only")}
 block,err:=strconv.Atoi(value);if err!=nil{t.Fatal("invalid block")}
 var plan Plan
 if err=json.Unmarshal(nextDesign,&plan);err!=nil{t.Fatal(err)}
 found:=false;for _,b:=range plan.Blocks{if b==block{found=true}}
 spec,ok:=plan.Tracks[track]
 if !found||!ok||runtime.NumCPU()<4{t.Fatal("runner or block outside design")}
 source,out:=os.Getenv("GITHUB_SHA"),os.Getenv("SM_DOE_OUT")
 if len(source)!=40||out==""{t.Fatal("source and output required")}
 seed:=plan.Seed+int64(block);if track=="cryptoscale"{seed+=1000}
 ordered:=cells(spec.Factors);rng:=rand.New(rand.NewSource(seed))
 rng.Shuffle(len(ordered),func(i,j int){ordered[i],ordered[j]=ordered[j],ordered[i]})
 h:=sha256.Sum256(nextDesign)
 result:=NextBlock{Version:plan.Version,DesignSHA256:hex.EncodeToString(h[:]),Track:track,Block:block,Seed:seed,Source:source,GoVersion:runtime.Version(),GOOS:runtime.GOOS,GOARCH:runtime.GOARCH,CPUs:runtime.NumCPU()}
 failures:=0
 previous:=runtime.GOMAXPROCS(0);defer runtime.GOMAXPROCS(previous)
 for i,c:=range ordered{
  cpu:=2;if track=="cryptoscale"{cpu=c["cpu"]}
  runtime.GOMAXPROCS(cpu)
  // Subtest scope cleans each trial's DB and endpoints before the next cell.
  var trial NextTrial
  good:=t.Run(fmt.Sprintf("cell-%02d",i+1),func(st *testing.T){trial=run(st,c,spec.Operations)})
  trial.Order=i+1;trial.Factors=c;trial.ActualCPU=runtime.GOMAXPROCS(0)
  if !good||len(trial.Rows)!=spec.Operations||trial.WallNS<=0||trial.CheckError!=""{failures++}
  for _,r:=range trial.Rows{if r.Error!=""||r.TotalNS<=0{failures++}}
  result.Trials=append(result.Trials,trial)
 }
 raw,err:=json.MarshalIndent(result,"","  ");if err!=nil{t.Fatal(err)}
 if err=os.MkdirAll(out,0700);err!=nil{t.Fatal(err)}
 if err=os.WriteFile(filepath.Join(out,"trials.json"),raw,0600);err!=nil{t.Fatal(err)}
 if failures>0{t.Errorf("%d DOE failures; raw rows retained",failures)}
}
