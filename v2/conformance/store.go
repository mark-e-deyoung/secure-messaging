// Package conformance exposes reusable Store acceptance tests to any backend.
package conformance

import (
 "errors"
 "fmt"
 "sync"
 "sync/atomic"
 "testing"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Run tests one logical database reached through two independent Store handles.
// Hosts own creation, cleanup, driver registration, and reopen/crash fixtures.
func Run(t *testing.T, first, second core.Store) {
 t.Helper()
 sender:=core.Principal{ID:"demo-sender",Role:"sender"}
 worker:=core.Principal{ID:"demo-worker",Role:"worker"}
 a,b:=core.Engine{Store:first},core.Engine{Store:second}
 submit:=core.Command{ID:"shared-fixture",OpID:"submit",Action:"submit",Expected:0}
 original,err:=a.Apply(sender,submit)
 if err!=nil{t.Fatal(err)}
 replay,err:=b.Apply(sender,submit)
 if err!=nil||replay!=original{t.Fatalf("replay %+v: %v",replay,err)}
 changed:=submit;changed.ID="conflicting-fixture"
 if _,err=b.Apply(sender,changed);!errors.Is(err,core.ErrConflict){t.Fatalf("id conflict: %v",err)}
 if _,ok,err:=a.Store.Read(changed.ID);ok||err!=nil{t.Fatalf("conflicting record visible: %v %v",ok,err)}
 var success atomic.Int32
 var wg sync.WaitGroup
 for i:=0;i<16;i++ {
  wg.Add(1)
  go func(n int){
   defer wg.Done()
   e:=a;if n%2==1{e=b}
   _,err:=e.Apply(worker,core.Command{ID:submit.ID,OpID:fmt.Sprintf("start-%d",n),Action:"start",Expected:1})
   if err==nil {success.Add(1)} else if !errors.Is(err,core.ErrVersion){t.Errorf("concurrent error: %v",err)}
  }(i)
 }
 wg.Wait()
 if success.Load()!=1{t.Fatalf("expected one winning transition, got %d",success.Load())}
 now,ok,err:=b.Store.Read(submit.ID)
 if err!=nil||!ok||now.Version!=2||now.State!=core.Sending{t.Fatalf("state %+v %v %v",now,ok,err)}
 replay,err=b.Apply(sender,submit)
 if err!=nil||replay!=original{t.Fatalf("historical receipt changed: %+v %v",replay,err)}
}
