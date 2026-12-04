//go:build linux

package sqliteintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 crand "crypto/rand"
 "encoding/json"
 "errors"
 "fmt"
 "math/rand"
 "os"
 "path/filepath"
 "runtime"
 "strconv"
 "sync"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 "github.com/mark-e-deyoung/secure-messaging/v2/rdte/doe"
)
type arrivalCell struct{Mode string `json:"mode"`;Rate int `json:"rate"`;Bytes int `json:"bytes"`}
type arrivalRow struct{
 Index int `json:"index"`
 ScheduledNS int64 `json:"scheduled_ns"`
 DispatchNS int64 `json:"dispatch_ns"`
 FinishNS int64 `json:"finish_ns"`
 WaitNS int64 `json:"wait_ns"`
 Outcome string `json:"outcome"`
}
type arrivalTrial struct{
 Order int `json:"order"`
 Cell arrivalCell `json:"cell"`
 Rows []arrivalRow `json:"rows"`
 WallNS int64 `json:"wall_ns"`
 Passed bool `json:"passed"`
}
// Offered arrivals are paced independently of completion. Shared 16-in-flight
// limit bounds memory; queue has capacity 8. Rejections are retained, never
// retried in timed workload or counted as latency wins. Same protected
// commit and full synchronization for both arms. No production queue change.
func TestDOE006OpenLoop(t *testing.T){
 v:=os.Getenv("SM_OPENLOOP_BLOCK");if v==""{t.Skip("explicit DOE only")}
 block,err:=strconv.Atoi(v);faultMust(t,err)
 if block<1||block>6||runtime.GOMAXPROCS(0)!=2{t.Fatal("invalid block/runtime")}
 source,out:=os.Getenv("GITHUB_SHA"),os.Getenv("SM_DOE_OUT")
 if len(source)!=40||out==""{t.Fatal("source/output required")}
 cells:=[]arrivalCell{}
 for _,mode:=range []string{"direct","queue"}{for _,rate:=range []int{150,450}{for _,size:=range []int{4096,262144}{cells=append(cells,arrivalCell{mode,rate,size})}}}
 seed:=int64(261206+block);rng:=rand.New(rand.NewSource(seed));rng.Shuffle(len(cells),func(i,j int){cells[i],cells[j]=cells[j],cells[i]})
 trials:=[]arrivalTrial{}
 defer func(){
  raw,err:=json.MarshalIndent(map[string]any{"version":"sm-doe-006-openloop-v1","design_sha256":faultHash(doe.OpenloopDesign()),"source_commit":source,"block":block,"seed":seed,"go_version":runtime.Version(),"goarch":runtime.GOARCH,"goos":runtime.GOOS,"gomaxprocs":runtime.GOMAXPROCS(0),"cpus":runtime.NumCPU(),"trials":trials},"","  ");faultMust(t,err)
  faultMust(t,os.MkdirAll(out,0700));faultMust(t,os.WriteFile(filepath.Join(out,"arrival-trials.json"),raw,0600))
 }()
 for i,cell:=range cells{
  trial:=arrivalTrial{Order:i+1,Cell:cell}
  trial.Passed=t.Run(fmt.Sprintf("%02d-%s-%d-%d",i+1,cell.Mode,cell.Rate,cell.Bytes),func(t *testing.T){
   path:=filepath.Join(t.TempDir(),"arrival.sqlite")
   db,a:=open(t,path);defer db.Close()
   db2,b:=open(t,path);defer db2.Close()
   handles:=[]*core.SQLite{a,b}
   now:=time.Unix(1000,0);clock:=func()time.Time{return now}
   pub,priv,err:=ed25519.GenerateKey(crand.Reader);faultMust(t,err)
   snapshot:=policy.RegistrySnapshot{Registry:"synthetic-arrival",Audience:policy.RegistryAudience,Epoch:1,NotBefore:990,Expires:1100}
   signed:=faultSigned(t,priv,snapshot)
   subject:=[]string{"grant:synthetic-arrival"}
   v:=policy.RegistryVerifier{Registry:snapshot.Registry,Issuer:pub,Checkpoints:a}
   guard,err:=v.Authorize(signed,subject,clock);faultMust(t,err)
   faultMust(t,a.RequireFixtureTrust(guard.Scope))
   payload:=bytes.Repeat([]byte{0x7d},cell.Bytes)
   var q *core.WriterQueue
   if cell.Mode=="queue"{q,err=core.NewWriterQueue(8);faultMust(t,err);defer q.Close()}
   apply:=func(s *core.SQLite,cmd core.Command)(core.Record,error){
    v:=policy.RegistryVerifier{Registry:snapshot.Registry,Issuer:pub,Checkpoints:s}
    g,err:=v.Authorize(signed,subject,clock);if err!=nil{return core.Record{},err}
    secured,err:=s.WithFixtureTrust(g);if err!=nil{return core.Record{},err}
    bound,err:=secured.BindFixtureData(cmd,core.BoundSealed,payload);if err!=nil{return core.Record{},err}
    return (core.Engine{Store:bound}).Apply(faultSender,cmd)
   }
   if _,err=apply(a,core.Command{ID:"warmup",OpID:"warmup",Action:"submit"});err!=nil{t.Fatal(err)}
   const n=256
   rows:=make([]arrivalRow,n);trial.Rows=rows
   sem:=make(chan struct{},16);var wg sync.WaitGroup
   start:=time.Now()
   for idx:=0;idx<n;idx++{
    offset:=time.Duration(int64(idx)*int64(time.Second)/int64(cell.Rate))
    if wait:=time.Until(start.Add(offset));wait>0{time.Sleep(wait)}
    row:=arrivalRow{Index:idx,ScheduledNS:offset.Nanoseconds(),DispatchNS:time.Since(start).Nanoseconds()}
    select{
    case sem<-struct{}{}:
     wg.Add(1);go func(idx int,row arrivalRow){
      defer wg.Done();defer func(){<-sem}()
      cmd:=core.Command{ID:doe.Label(idx),OpID:doe.Label(idx),Action:"submit"}
      var rec core.Record;var err error
      if q==nil{rec,err=apply(handles[idx%2],cmd)}else{
       got:=q.Do(context.Background(),func()(core.Record,error){return apply(handles[idx%2],cmd)})
       rec,err=got.Record,got.Err;row.WaitNS=got.Wait.Nanoseconds()
      }
      switch{
      case errors.Is(err,core.ErrWriterBusy):row.Outcome="busy_queue"
      case err!=nil:row.Outcome="unexpected_error"
      case rec.State!=core.Accepted||rec.Version!=1:row.Outcome="wrong_result"
      default:row.Outcome="accepted"
      }
      row.FinishNS=time.Since(start).Nanoseconds();rows[idx]=row
     }(idx,row)
    default:
     row.Outcome="busy_inflight";row.FinishNS=time.Since(start).Nanoseconds();rows[idx]=row
    }
   }
   wg.Wait();trial.WallNS=time.Since(start).Nanoseconds()
   if q!=nil{q.Close()}
   accepted:=0
   // Exact replay and absence of rejected work verified independently.
   for _,row:=range rows{
    id:=doe.Label(row.Index);cmd:=core.Command{ID:id,OpID:id,Action:"submit"}
    r,ok,err:=b.Read(id);faultMust(t,err)
    if row.Outcome=="accepted"{
     accepted++
     if !ok||r.State!=core.Accepted||r.Version!=1{t.Fatal("accepted state absent")}
     stored,ok,err:=b.ReadBoundData(id,core.BoundSealed);faultMust(t,err)
     if !ok||!bytes.Equal(stored,payload){t.Fatal("sealed bytes changed")}
     replay,err:=apply(a,cmd);faultMust(t,err);if replay!=r{t.Fatal("replay changed")}
    }else if row.Outcome=="busy_queue"||row.Outcome=="busy_inflight"{
     if ok{t.Fatal("rejected offer persisted")}
    }else{t.Fatalf("unclassified offer: %s",row.Outcome)}
   }
   var count,receipts int
   faultMust(t,db.QueryRow("SELECT COUNT(*) FROM sm_records").Scan(&count))
   faultMust(t,db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts))
   if count!=accepted+1||receipts!=accepted+1{t.Fatal("partial or duplicate state")}
   var integrity string;faultMust(t,db.QueryRow("PRAGMA integrity_check").Scan(&integrity));if integrity!="ok"{t.Fatal("integrity")}
  })
  trials=append(trials,trial)
 }
}
