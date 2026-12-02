//go:build windows
package core
import (
 "os"
 "path/filepath"
 "runtime"
 "syscall"
 "testing"
 "unsafe"
)
// Native ESE API probe only: isolated DB and transactional DDL.
// This is NOT a durable Store adapter.
func TestNativeESETransactionProbe(t *testing.T){
 runtime.LockOSThread();defer runtime.UnlockOSThread()
 root:=os.Getenv("SystemRoot");if root==""{t.Fatal("missing SystemRoot")}
 dll:=syscall.NewLazyDLL(filepath.Join(root,"System32","esent.dll"))
 check:=func(name string)func(uintptr,uintptr,error){
  return func(r,_ uintptr,_ error){t.Helper();if int32(r)<0{t.Fatalf("%s: JET_ERR %d",name,int32(r))}}
 }
 ptr:=func(s string)*uint16{v,err:=syscall.UTF16PtrFromString(s);if err!=nil{t.Fatal(err)};return v}
 dir:=t.TempDir()+string(os.PathSeparator)
 var inst,ses,table uintptr;var db uint32
 name:=ptr("secure-messaging-synthetic-rdte")
 check("JetCreateInstanceW")(dll.NewProc("JetCreateInstanceW").Call(uintptr(unsafe.Pointer(&inst))),uintptr(unsafe.Pointer(name)))
 defer func(){check("JetTerm")(dll.NewProc("JetTerm").Call(inst))}()
 for _,param:=range []uintptr{0,1,2}{
  path:=ptr(dir)
  check("JetSetSystemParameterW")(dll.NewProc("JetSetSystemParameterW").Call(uintptr(unsafe.Pointer(&inst))),0,param,0,uintptr(unsafe.Pointer(path)))
  runtime.KeepAlive(path)
 }
 check("JetInit")(dll.NewProc("JetInit").Call(uintptr(unsafe.Pointer(&inst))))
 check("JetBeginSessionW")(dll.NewProc("JetBeginSessionW").Call(inst,uintptr(unsafe.Pointer(&ses))),0,0)
 defer func(){check("JetEndSession")(dll.NewProc("JetEndSession").Call(ses,0))}()
 dbPath:=ptr(filepath.Join(dir,"fixture.edb"))
 check("JetCreateDatabaseW")(dll.NewProc("JetCreateDatabaseW").Call(ses,uintptr(unsafe.Pointer(dbPath))),0,uintptr(unsafe.Pointer(&db)),0)
 defer func(){check("JetCloseDatabase")(dll.NewProc("JetCloseDatabase").Call(ses,uintptr(db),0))}()
 create:=func(name string,commit bool){
  t.Helper();p:=ptr(name)
  check("JetBeginTransaction")(dll.NewProc("JetBeginTransaction").Call(ses))
  check("JetCreateTableW")(dll.NewProc("JetCreateTableW").Call(ses,uintptr(db),uintptr(unsafe.Pointer(p))),16,100,uintptr(unsafe.Pointer(&table)))
  check("JetCloseTable")(dll.NewProc("JetCloseTable").Call(ses,table))
  if commit {check("JetCommitTransaction")(dll.NewProc("JetCommitTransaction").Call(ses,0))}else{check("JetRollback")(dll.NewProc("JetRollback").Call(ses,0))}
  runtime.KeepAlive(p)
 }
 create("committed_fixture",true);create("rolled_back_fixture",false)
 p:=ptr("committed_fixture")
 check("JetOpenTableW")(dll.NewProc("JetOpenTableW").Call(ses,uintptr(db),uintptr(unsafe.Pointer(p))),0,0,0,uintptr(unsafe.Pointer(&table)))
 check("JetCloseTable")(dll.NewProc("JetCloseTable").Call(ses,table))
 absent:=ptr("rolled_back_fixture")
 result,_,_:=dll.NewProc("JetOpenTableW").Call(ses,uintptr(db),uintptr(unsafe.Pointer(absent)),0,0,0,uintptr(unsafe.Pointer(&table)))
 runtime.KeepAlive(absent)
 if int32(result)!=-1305{t.Fatalf("expected JET_errObjectNotFound (-1305), got %d",int32(result))}
}
