package core
import (
 "errors"
 "sync"
 "sync/atomic"
 "testing"
)
var sender=Principal{"demo-sender","sender"}
var worker=Principal{"demo-worker","worker"}
var recipient=Principal{"demo-recipient","recipient"}
func TestConcurrentReplayAndConflict(t *testing.T) {
 e:=Engine{NewMemory()}
 cmd:=Command{"message","op-1","submit",0}
 var wg sync.WaitGroup
 for i:=0;i<64;i++ {
  wg.Add(1); go func(){defer wg.Done();r,err:=e.Apply(sender,cmd);if err!=nil||r.Version!=1{t.Errorf("replay: %+v %v",r,err)}}()
 }
 wg.Wait()
 changed:=cmd;changed.ID="different"
 if _,err:=e.Apply(sender,changed);!errors.Is(err,ErrConflict){t.Fatalf("expected conflict: %v",err)}
 if _,ok,err:=e.Store.Read("different");ok||err!=nil {t.Fatal("conflict created a record")}
 var success atomic.Int32
 for i:=0;i<2;i++ {
  op:=[]string{"start-a","start-b"}[i];wg.Add(1)
  go func(){defer wg.Done();_,err:=e.Apply(worker,Command{"message",op,"start",1});if err==nil{success.Add(1)}else if !errors.Is(err,ErrVersion){t.Errorf("competing transition: %v",err)}}()
 }
 wg.Wait()
 if success.Load()!=1{t.Fatalf("successful updates: %d",success.Load())}
 r,_,err:=e.Store.Read("message");if err!=nil||r.Version!=2||r.State!=Sending{t.Fatalf("%+v",r)}
}
func TestLifecycleAndDenials(t *testing.T) {
 e:=Engine{NewMemory()}
 apply:=func(p Principal, c Command, state State){t.Helper();r,err:=e.Apply(p,c);if err!=nil||r.State!=state{t.Fatalf("%+v %v",r,err)}}
 apply(sender,Command{"m","1","submit",0},Accepted)
 if _,err:=e.Apply(sender,Command{"m","2","ack",1});!errors.Is(err,ErrDenied){t.Fatal(err)}
 if _,err:=e.Apply(Principal{"imposter","worker"},Command{"m","2","start",1});!errors.Is(err,ErrDenied){t.Fatal(err)}
 apply(worker,Command{"m","2","start",1},Sending)
 apply(worker,Command{"m","3","defer",2},Deferred)
 apply(worker,Command{"m","4","start",3},Sending)
 apply(worker,Command{"m","5","sent",4},Sent)
 apply(recipient,Command{"m","6","ack",5},Acked)
 apply(recipient,Command{"m","7","complete",6},Completed)
 apply(sender,Command{"m","1","submit",0},Accepted) // replay original receipt, not current record
 if _,err:=e.Apply(sender,Command{"m","8","cancel",7});!errors.Is(err,ErrTransition){t.Fatal(err)}
 r,_,err:=e.Store.Read("m");if err!=nil||r.State!=Completed||r.Version!=7{t.Fatalf("%+v",r)}
}
