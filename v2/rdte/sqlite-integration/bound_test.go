package sqliteintegration

import (
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

func TestBoundDataAtomicityAndReplay(t *testing.T){
 db,s:=open(t,filepath.Join(t.TempDir(),"bound.sqlite"))
 sender:=core.Principal{ID:"demo-sender",Role:"sender"}
 worker:=core.Principal{ID:"demo-worker",Role:"worker"}
 recipient:=core.Principal{ID:"demo-recipient",Role:"recipient"}
 cmd:=core.Command{ID:"bound-fixture",OpID:"submit",Action:"submit",Expected:0}
 data:=[]byte("synthetic-opaque-bytes-not-a-cryptography-test")
 bind:=func(cmd core.Command,kind core.BoundKind,data []byte)core.Engine{
  t.Helper();b,err:=s.BindFixtureData(cmd,kind,data);if err!=nil{t.Fatal(err)}
  return core.Engine{Store:b}
 }
 if _,err:=db.Exec("CREATE TRIGGER reject_bound_receipt BEFORE INSERT ON sm_receipts BEGIN SELECT RAISE(ABORT, 'fixture_abort'); END");err!=nil{t.Fatal(err)}
 if _,err:=bind(cmd,core.BoundSealed,data).Apply(sender,cmd);err==nil{t.Fatal("failed receipt insertion returned acceptance")}
 if _,ok,err:=s.ReadBoundData(cmd.ID,core.BoundSealed);ok||err!=nil{t.Fatalf("partial sealed data visible %v %v",ok,err)}
 if _,ok,err:=s.Read(cmd.ID);ok||err!=nil{t.Fatalf("partial state visible %v %v",ok,err)}
 if _,err:=db.Exec("DROP TRIGGER reject_bound_receipt");err!=nil{t.Fatal(err)}
 first,err:=bind(cmd,core.BoundSealed,data).Apply(sender,cmd);if err!=nil||first.Version!=1{t.Fatalf("submit %+v %v",first,err)}
 replay,err:=bind(cmd,core.BoundSealed,data).Apply(sender,cmd);if err!=nil||replay!=first{t.Fatalf("replay %+v %v",replay,err)}
 if _,err=bind(cmd,core.BoundSealed,[]byte("changed")).Apply(sender,cmd);!errors.Is(err,core.ErrConflict){t.Fatalf("changed replay %v",err)}
 e:=core.Engine{Store:s}
 if _,err=e.Apply(sender,cmd);!errors.Is(err,core.ErrConflict){t.Fatalf("metadata-only replay %v",err)}
 now:=time.Unix(1000,0)
 for i,c:=range []core.Command{{ID:cmd.ID,OpID:"start",Action:"start",Expected:1},{ID:cmd.ID,OpID:"sent",Action:"sent",Expected:2}}{
  request:=core.LeaseRequest{Owner:"fixture-worker"}
  if i==0{request.Until=now.Add(30*time.Second).Unix()}else{request.Fence=2}
  lease,err:=s.BindFixtureLease(c,request,now);if err!=nil{t.Fatal(err)}
  if i==1{
   if _,err=(core.Engine{Store:lease}).Apply(worker,c);!errors.Is(err,core.ErrDenied){t.Fatalf("bare provider acceptance %v",err)}
   proof:=fixtureProviderAcceptance(t,s,cmd.ID,request.Owner,request.Fence,now)
   lease,err=s.BindFixtureAcceptance(c,request,now,proof);if err!=nil{t.Fatal(err)}
  }
  if _,err=(core.Engine{Store:lease}).Apply(worker,c);err!=nil{t.Fatal(err)}
 }
 ack:=core.Command{ID:cmd.ID,OpID:"ack",Action:"ack",Expected:3}
 if _,err=e.Apply(recipient,ack);!errors.Is(err,core.ErrDenied){t.Fatalf("unbound ack %v",err)}
 signedFixture:=[]byte("synthetic-verified-by-outer-layer-fixture")
 if _,err=bind(ack,core.BoundReceipt,signedFixture).Apply(recipient,ack);err!=nil{t.Fatal(err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 // Reopen is covered by the integration service proof; this test asserts that
 // neither artifact nor ack can be committed separately from its state/receipt.
}
