//go:build windows

package core_test

import (
 "testing"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/conformance"
)
func TestNativeESEStore(t *testing.T){
 path:=t.TempDir()
 e,err:=core.OpenESE(path);if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){e.Close()})
 // Two logical callers share one explicit owner; not two database instances.
 conformance.Run(t,e,e)
 if err:=e.Close();err!=nil{t.Fatal(err)}
 if _,_,err:=e.Read("shared-fixture");err==nil{t.Fatal("closed store returned a successful read")}
 reopened,err:=core.OpenESE(path);if err!=nil{t.Fatal(err)}
 defer reopened.Close()
 r,ok,err:=reopened.Read("shared-fixture")
 if err!=nil||!ok||r.State!=core.Sending||r.Version!=2{t.Fatalf("reopen %+v %v %v",r,ok,err)}
 receipt,err:=core.Engine{Store:reopened}.Apply(core.Principal{ID:"demo-sender",Role:"sender"},core.Command{ID:"shared-fixture",OpID:"submit",Action:"submit",Expected:0})
 if err!=nil||receipt.State!=core.Accepted||receipt.Version!=1{t.Fatalf("reopen receipt %+v %v",receipt,err)}
}
