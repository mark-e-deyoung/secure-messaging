package sqliteintegration

import (
 "bytes"
 "errors"
 "path/filepath"
 "sync"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

func TestLeaseContentionRollbackAndRecovery(t *testing.T){
 path:=filepath.Join(t.TempDir(),"leases.sqlite")
 db,a:=open(t,path)
 db2,b:=open(t,path)
 sender:=core.Principal{ID:"demo-sender",Role:"sender"}
 worker:=core.Principal{ID:"demo-worker",Role:"worker"}
 cmd:=core.Command{ID:"lease-fixture",OpID:"submit",Action:"submit"}
 sealed:=[]byte("synthetic opaque fixture")
 bound,err:=a.BindFixtureData(cmd,core.BoundSealed,sealed);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:bound}).Apply(sender,cmd);err!=nil{t.Fatal(err)}
 now:=time.Unix(1000,0)
 type attempt struct {store *core.SQLite;cmd core.Command;req core.LeaseRequest}
 attemptA:=attempt{a,core.Command{ID:cmd.ID,OpID:"start-a",Action:"start",Expected:1},core.LeaseRequest{Owner:"worker-a",Until:1010}}
 attemptB:=attempt{b,core.Command{ID:cmd.ID,OpID:"start-b",Action:"start",Expected:1},core.LeaseRequest{Owner:"worker-b",Until:1010}}
 apply:=func(x attempt,at time.Time)(core.Record,error){
  store,err:=x.store.BindFixtureLease(x.cmd,x.req,at);if err!=nil{return core.Record{},err}
  return (core.Engine{Store:store}).Apply(worker,x.cmd)
 }
 type result struct {attempt attempt;record core.Record;err error}
 results:=make(chan result,2);var wg sync.WaitGroup
 for _,x:=range []attempt{attemptA,attemptB}{
  wg.Add(1);go func(){defer wg.Done();r,e:=apply(x,now);results<-result{x,r,e}}()
 }
 wg.Wait();close(results)
 var winner,loser attempt;success:=0
 for x:=range results{
  if x.err==nil{success++;winner=x.attempt;if x.record.Version!=2||x.record.State!=core.Sending{t.Fatalf("claim %+v",x.record)}}else{
   if !errors.Is(x.err,core.ErrVersion)&&!errors.Is(x.err,core.ErrLease){t.Fatal(x.err)}
   loser=x.attempt
  }
 }
 if success!=1{t.Fatalf("winners=%d",success)}
 r,err:=apply(winner,now);if err!=nil||r.Version!=2{t.Fatalf("claim replay %+v %v",r,err)}
 changed:=winner;changed.req.Owner=loser.req.Owner
 if _,err=apply(changed,now);!errors.Is(err,core.ErrConflict){t.Fatalf("changed lease replay %v",err)}
 got,err:=loser.store.ReadLeasedFixtureData(cmd.ID,winner.req.Owner,2,now)
 if err!=nil||!bytes.Equal(got,sealed){t.Fatalf("cross-handle effect %v",err)}
 reclaim:=attempt{loser.store,core.Command{ID:cmd.ID,OpID:"reclaim",Action:"reclaim",Expected:2},core.LeaseRequest{Owner:loser.req.Owner,Until:1040}}
 if _,err=apply(reclaim,now);!errors.Is(err,core.ErrLease){t.Fatalf("early reclaim %v",err)}
 after:=time.Unix(1010,0)
 if _,err=db.Exec("CREATE TRIGGER reject_lease_receipt BEFORE INSERT ON sm_receipts BEGIN SELECT RAISE(ABORT, 'fixture_abort'); END");err!=nil{t.Fatal(err)}
 if _,err=apply(reclaim,after);err==nil{t.Fatal("failed lease receipt committed")}
 observed,ok,err:=b.Read(cmd.ID);if err!=nil||!ok||observed.Version!=2{t.Fatalf("partial lease transition %+v %v",observed,err)}
 if _,err=b.ReadLeasedFixtureData(cmd.ID,loser.req.Owner,3,after);!errors.Is(err,core.ErrLease){t.Fatalf("failed reclaim effect %v",err)}
 if _,err=db.Exec("DROP TRIGGER reject_lease_receipt");err!=nil{t.Fatal(err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 if err=db2.Close();err!=nil{t.Fatal(err)}
 _,reopened:=open(t,path);reclaim.store=reopened
 r,err=apply(reclaim,after);if err!=nil||r.Version!=3||r.State!=core.Sending{t.Fatalf("reclaim %+v %v",r,err)}
 if _,err=reopened.ReadLeasedFixtureData(cmd.ID,winner.req.Owner,2,after);!errors.Is(err,core.ErrLease){t.Fatalf("stale fence %v",err)}
 stale:=attempt{reopened,core.Command{ID:cmd.ID,OpID:"stale",Action:"sent",Expected:2},core.LeaseRequest{Owner:winner.req.Owner,Fence:2}}
 if _,err=apply(stale,after);err==nil{t.Fatal("stale worker completed")}
 finish:=attempt{reopened,core.Command{ID:cmd.ID,OpID:"finish",Action:"sent",Expected:3},core.LeaseRequest{Owner:loser.req.Owner,Fence:3}}
 if _,err=apply(finish,after);!errors.Is(err,core.ErrDenied){t.Fatalf("bare finish %v",err)}
 proof:=fixtureProviderAcceptance(t,reopened,cmd.ID,finish.req.Owner,finish.req.Fence,after)
 finishStore,err:=reopened.BindFixtureAcceptance(finish.cmd,finish.req,after,proof);if err!=nil{t.Fatal(err)}
 r,err=(core.Engine{Store:finishStore}).Apply(worker,finish.cmd);if err!=nil||r.State!=core.Sent||r.Version!=4{t.Fatalf("finish %+v %v",r,err)}
 again,err:=(core.Engine{Store:finishStore}).Apply(worker,finish.cmd);if err!=nil||again!=r{t.Fatalf("finish replay %+v %v",again,err)}
 if _,err=reopened.ReadLeasedFixtureData(cmd.ID,loser.req.Owner,3,after);!errors.Is(err,core.ErrLease){t.Fatalf("released effect %v",err)}
}
