//go:build windows
package core
import (
 "fmt"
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
 check:=func(name string,args ...uintptr){
  t.Helper();r,_,_:=dll.NewProc(name).Call(args...);if int32(r)<0{t.Fatalf("%s: JET_ERR %d",name,int32(r))}
 }
 ptr:=func(s string)*uint16{v,err:=syscall.UTF16PtrFromString(s);if err!=nil{t.Fatal(err)};return v}
 dir:=t.TempDir()+string(os.PathSeparator)
 var inst,ses,table uintptr;var db uint32
 name:=ptr("secure-messaging-synthetic-rdte")
 check("JetCreateInstanceW",uintptr(unsafe.Pointer(&inst)),uintptr(unsafe.Pointer(name)))
 defer func(){check("JetTerm",inst)}()
 for _,param:=range []uintptr{0,1,2}{
  path:=ptr(dir)
  check("JetSetSystemParameterW",uintptr(unsafe.Pointer(&inst)),0,param,0,uintptr(unsafe.Pointer(path)))
  runtime.KeepAlive(path)
 }
 check("JetInit",uintptr(unsafe.Pointer(&inst)))
 check("JetBeginSessionW",inst,uintptr(unsafe.Pointer(&ses)),0,0)
 defer func(){check("JetEndSession",ses,0)}()
 dbPath:=ptr(filepath.Join(dir,"fixture.edb"))
 check("JetCreateDatabaseW",ses,uintptr(unsafe.Pointer(dbPath)),0,uintptr(unsafe.Pointer(&db)),0)
 defer func(){check("JetCloseDatabase",ses,uintptr(db),0)}()
 create:=func(name string,commit bool){
  t.Helper();p:=ptr(name)
  check("JetBeginTransaction",ses)
  check("JetCreateTableW",ses,uintptr(db),uintptr(unsafe.Pointer(p)),16,100,uintptr(unsafe.Pointer(&table)))
  check("JetCloseTable",ses,table)
  if commit {check("JetCommitTransaction",ses,0)}else{check("JetRollback",ses,0)}
  runtime.KeepAlive(p)
 }
 create("committed_fixture",true);create("rolled_back_fixture",false)
 p:=ptr("committed_fixture")
 check("JetOpenTableW",ses,uintptr(db),uintptr(unsafe.Pointer(p)),0,0,0,uintptr(unsafe.Pointer(&table)))
 check("JetCloseTable",ses,table)
 absent:=ptr("rolled_back_fixture")
 result,_,_:=dll.NewProc("JetOpenTableW").Call(ses,uintptr(db),uintptr(unsafe.Pointer(absent)),0,0,0,uintptr(unsafe.Pointer(&table)))
 runtime.KeepAlive(absent)
 if int32(result)!=-1305{t.Fatal(fmt.Sprintf("expected JET_errObjectNotFound (-1305), got %d",int32(result)))}
}
