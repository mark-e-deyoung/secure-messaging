// Package doe runs bounded synthetic full-factorial qualification experiments.
// Each cell is independently constructed by the caller. Requests within a
// cell are subsamples, not independent runner replicates.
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
 "sync"
 "testing"
 "time"
)

//go:embed design.json
var designBytes []byte
type Factor struct {Name string `json:"name"`; Levels []int `json:"levels"`}
type Track struct {Operations int `json:"operations"`; Factors []Factor `json:"factors"`}
type Plan struct {Version string `json:"version"`; Seed int64 `json:"seed"`; Blocks []int `json:"blocks"`; Tracks map[string]Track `json:"tracks"`}
type Cell map[string]int
type Row struct {
 Index int `json:"index"`
 Phase1NS int64 `json:"phase1_ns"`
 Phase2NS int64 `json:"phase2_ns"`
 TotalNS int64 `json:"total_ns"`
 PacketBytes int `json:"packet_bytes"`
 Error string `json:"error"`
}
type Trial struct{
 Order int `json:"order"`
 Factors Cell `json:"factors"`
 WallNS int64 `json:"wall_ns"`
 Rows []Row `json:"rows"`
 CheckError string `json:"check_error"`
}
type Block struct{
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
 GOMAXPROCS int `json:"gomaxprocs"`
 Trials []Trial `json:"trials"`
}
func cells(factors []Factor)[]Cell{
 out:=[]Cell{{}}
 for _,f:=range factors{
  next:=[]Cell{}
  for _,c:=range out{for _,v:=range f.Levels{
   n:=Cell{};for k,x:=range c{n[k]=x};n[f.Name]=v;next=append(next,n)
  }}
  out=next
 }
 return out
}
func Run(t *testing.T,track string,run func(*testing.T,Cell,int)Trial){
 t.Helper()
 blockText:=os.Getenv("SM_DOE_BLOCK")
 if blockText==""{t.Skip("explicit synthetic DOE execution only")}
 block,err:=strconv.Atoi(blockText);if err!=nil{t.Fatal("invalid block")}
 var plan Plan
 if err=json.Unmarshal(designBytes,&plan);err!=nil{t.Fatal(err)}
 found:=false;for _,b:=range plan.Blocks{if b==block{found=true}}
 spec,ok:=plan.Tracks[track]
 if !found||!ok||runtime.GOMAXPROCS(0)!=2{t.Fatal("DOE block, track or GOMAXPROCS outside design")}
 source,out:=os.Getenv("GITHUB_SHA"),os.Getenv("SM_DOE_OUT")
 if len(source)!=40||out==""{t.Fatal("source and output required")}
 seed:=plan.Seed+int64(block)
 if track=="crypto"{seed+=1000}
 ordered:=cells(spec.Factors)
 rng:=rand.New(rand.NewSource(seed))
 rng.Shuffle(len(ordered),func(i,j int){ordered[i],ordered[j]=ordered[j],ordered[i]})
 h:=sha256.Sum256(designBytes)
 result:=Block{Version:plan.Version,DesignSHA256:hex.EncodeToString(h[:]),Track:track,Block:block,Seed:seed,Source:source,GoVersion:runtime.Version(),GOOS:runtime.GOOS,GOARCH:runtime.GOARCH,CPUs:runtime.NumCPU(),GOMAXPROCS:runtime.GOMAXPROCS(0)}
 failures:=0
 for i,c:=range ordered{
  trial:=run(t,c,spec.Operations);trial.Order=i+1;trial.Factors=c
  if len(trial.Rows)!=spec.Operations||trial.WallNS<=0||trial.CheckError!=""{failures++}
  for _,r:=range trial.Rows{if r.Error!=""||r.TotalNS<=0{failures++}}
  result.Trials=append(result.Trials,trial)
  t.Logf("DOE track=%s block=%d trial=%d factors=%v wall_ns=%d",track,block,i+1,c,trial.WallNS)
 }
 raw,err:=json.MarshalIndent(result,"","  ");if err!=nil{t.Fatal(err)}
 if err=os.MkdirAll(out,0700);err!=nil{t.Fatal(err)}
 if err=os.WriteFile(filepath.Join(out,"trials.json"),raw,0600);err!=nil{t.Fatal(err)}
 if failures>0{t.Errorf("%d synthetic DOE correctness failures; raw rows retained",failures)}
}
func Work(n,workers int,op func(worker,index int)Row)Trial{
 rows:=make([]Row,n);jobs:=make(chan int,n)
 for i:=0;i<n;i++{jobs<-i};close(jobs)
 start:=make(chan struct{});var wg sync.WaitGroup
 for w:=0;w<workers;w++{wg.Add(1);go func(){
  defer wg.Done();<-start
  for i:=range jobs{
   begin:=time.Now()
   r:=op(w,i);r.Index=i;r.TotalNS=time.Since(begin).Nanoseconds()
   rows[i]=r
  }
 }()}
 before:=time.Now();close(start);wg.Wait()
 return Trial{WallNS:time.Since(before).Nanoseconds(),Rows:rows}
}
func Label(i int)string{return fmt.Sprintf("doe-%04d",i)}
