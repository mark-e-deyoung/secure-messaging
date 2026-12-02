//go:build windows

package core

import (
 "crypto/sha256"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "runtime"
 "sync"
 "syscall"
 "unsafe"
)

// ESE is a bounded metadata-only RDTE adapter with one native session owner.
// All callers of this instance are serialized on its dedicated OS thread.
// No independent-process sharing or production payload storage is supported.
// A single long-binary record commits state and replay receipts together.
const eseLimit = 1024*1024
type eseSnapshot struct {
 Schema int
 Records map[string]Record
 Receipts map[string]map[string]Receipt
}
type eseNative struct {
 dll *syscall.LazyDLL
 instance,session,table uintptr
 db,column uint32
 opened bool
}
type eseColumnDef struct {
 Size, ID, Type uint32
 Country,Language,CodePage,Collation uint16
 Max,Flags uint32
}
type eseCall struct {
 fn func(*eseNative)error
 done chan error
}
type ESE struct {
 mu sync.Mutex
 calls chan eseCall
 closed bool
}
func jet(name string)func(uintptr,uintptr,error)error {
 return func(r,_ uintptr,_ error)error{
  if int32(r)<0{return fmt.Errorf("%s: JET_ERR %d",name,int32(r))}
  return nil
 }
}
func eseUTF16(s string)(*uint16,error){return syscall.UTF16PtrFromString(s)}
func OpenESE(dir string)(*ESE,error){
 if !filepath.IsAbs(dir){return nil,ErrInput}
 info,err:=os.Stat(dir);if err!=nil{return nil,err};if !info.IsDir(){return nil,ErrInput}
 e:=&ESE{calls:make(chan eseCall)}
 ready:=make(chan error,1)
 go func(){
  runtime.LockOSThread()
  defer runtime.UnlockOSThread()
  n,err:=eseOpen(dir)
  ready<-err
  if err!=nil{return}
  for c:=range e.calls{c.done<-c.fn(n)}
 }()
 if err:=<-ready;err!=nil{return nil,err}
 return e,nil
}
func(e *ESE)call(fn func(*eseNative)error)error{
 e.mu.Lock();defer e.mu.Unlock()
 if e.closed{return errors.New("ese_closed")}
 done:=make(chan error,1);e.calls<-eseCall{fn,done};return <-done
}
func(e *ESE)Close()error{
 e.mu.Lock();defer e.mu.Unlock()
 if e.closed{return nil}
 e.closed=true
 done:=make(chan error,1);e.calls<-eseCall{func(n *eseNative)error{return n.close()},done}
 err:=<-done;close(e.calls);return err
}
func(n *eseNative)close()error{
 var err error
 if n.table!=0{err=errors.Join(err,jet("JetCloseTable")(n.dll.NewProc("JetCloseTable").Call(n.session,n.table)))}
 if n.opened{err=errors.Join(err,jet("JetCloseDatabase")(n.dll.NewProc("JetCloseDatabase").Call(n.session,uintptr(n.db),0)))}
 if n.session!=0{err=errors.Join(err,jet("JetEndSession")(n.dll.NewProc("JetEndSession").Call(n.session,0)))}
 if n.instance!=0{err=errors.Join(err,jet("JetTerm")(n.dll.NewProc("JetTerm").Call(n.instance)))}
 return err
}
func eseOpen(dir string)(n *eseNative,err error){
 root:=os.Getenv("SystemRoot");if root==""{return nil,errors.New("missing SystemRoot")}
 a:=&eseNative{dll:syscall.NewLazyDLL(filepath.Join(root,"System32","esent.dll"))}
 if err=a.dll.Load();err!=nil{return nil,err}
 defer func(){if err!=nil{err=errors.Join(err,a.close())}}()
 digest:=sha256.Sum256([]byte(dir))
 name,e:=eseUTF16(fmt.Sprintf("sm-fixture-%x",digest[:8]));if e!=nil{return nil,e}
 if err=jet("JetCreateInstanceW")(a.dll.NewProc("JetCreateInstanceW").Call(uintptr(unsafe.Pointer(&a.instance)),uintptr(unsafe.Pointer(name))));err!=nil{return nil,err}
 path,e:=eseUTF16(dir+string(os.PathSeparator));if e!=nil{return nil,e}
 for _,param:=range []uintptr{0,1,2}{
  if err=jet("JetSetSystemParameterW")(a.dll.NewProc("JetSetSystemParameterW").Call(uintptr(unsafe.Pointer(&a.instance)),0,param,0,uintptr(unsafe.Pointer(path))));err!=nil{return nil,err}
 }
 if err=jet("JetInit")(a.dll.NewProc("JetInit").Call(uintptr(unsafe.Pointer(&a.instance))));err!=nil{return nil,err}
 if err=jet("JetBeginSessionW")(a.dll.NewProc("JetBeginSessionW").Call(a.instance,uintptr(unsafe.Pointer(&a.session)),0,0));err!=nil{return nil,err}
 file:=filepath.Join(dir,"fixture.edb")
 _,statErr:=os.Stat(file)
 fresh:=errors.Is(statErr,os.ErrNotExist)
 if statErr!=nil&&!fresh{return nil,statErr}
 dbPath,e:=eseUTF16(file);if e!=nil{return nil,e}
 if fresh{
  err=jet("JetCreateDatabaseW")(a.dll.NewProc("JetCreateDatabaseW").Call(a.session,uintptr(unsafe.Pointer(dbPath)),0,uintptr(unsafe.Pointer(&a.db)),0))
 }else{
  err=jet("JetAttachDatabaseW")(a.dll.NewProc("JetAttachDatabaseW").Call(a.session,uintptr(unsafe.Pointer(dbPath)),0))
  if err==nil{err=jet("JetOpenDatabaseW")(a.dll.NewProc("JetOpenDatabaseW").Call(a.session,uintptr(unsafe.Pointer(dbPath)),0,uintptr(unsafe.Pointer(&a.db)),0))}
 }
 if err!=nil{return nil,err};a.opened=true
 table,e:=eseUTF16("sm_fixture");if e!=nil{return nil,e}
 col,e:=eseUTF16("snapshot");if e!=nil{return nil,e}
 def:=eseColumnDef{Size:uint32(unsafe.Sizeof(eseColumnDef{})),Type:11}
 if fresh{
  err=a.transaction(func()error{
   if e:=jet("JetCreateTableW")(a.dll.NewProc("JetCreateTableW").Call(a.session,uintptr(a.db),uintptr(unsafe.Pointer(table)),16,100,uintptr(unsafe.Pointer(&a.table))));e!=nil{return e}
   if e:=jet("JetAddColumnW")(a.dll.NewProc("JetAddColumnW").Call(a.session,a.table,uintptr(unsafe.Pointer(col)),uintptr(unsafe.Pointer(&def)),0,0,uintptr(unsafe.Pointer(&a.column))));e!=nil{return e}
   return a.save(eseSnapshot{Schema:1,Records:map[string]Record{},Receipts:map[string]map[string]Receipt{}},true)
  })
 }else{
  if err=jet("JetOpenTableW")(a.dll.NewProc("JetOpenTableW").Call(a.session,uintptr(a.db),uintptr(unsafe.Pointer(table)),0,0,0,uintptr(unsafe.Pointer(&a.table))));err!=nil{return nil,err}
  err=jet("JetGetTableColumnInfoW")(a.dll.NewProc("JetGetTableColumnInfoW").Call(a.session,a.table,uintptr(unsafe.Pointer(col)),uintptr(unsafe.Pointer(&def)),uintptr(unsafe.Sizeof(def)),0))
  if err==nil{
   if def.Type!=11||def.ID==0{return nil,errors.New("unsupported_ese_schema")}
   a.column=def.ID
   err=a.transaction(func()error{_,e:=a.load();return e})
  }
 }
 if err!=nil{return nil,err};return a,nil
}
func(n *eseNative)transaction(fn func()error)(err error){
 if err=jet("JetBeginTransaction")(n.dll.NewProc("JetBeginTransaction").Call(n.session));err!=nil{return err}
 committed:=false
 defer func(){if !committed{err=errors.Join(err,jet("JetRollback")(n.dll.NewProc("JetRollback").Call(n.session,0)))}}()
 if err=fn();err!=nil{return err}
 if err=jet("JetCommitTransaction")(n.dll.NewProc("JetCommitTransaction").Call(n.session,0));err!=nil{return err}
 committed=true;return nil
}
func(n *eseNative)load()(eseSnapshot,error){
 var s eseSnapshot
 if err:=jet("JetMove")(n.dll.NewProc("JetMove").Call(n.session,n.table,0x80000000,0));err!=nil{return s,err}
 buf:=make([]byte,eseLimit);var actual uint32
 result,_,_:=n.dll.NewProc("JetRetrieveColumn").Call(n.session,n.table,uintptr(n.column),uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)),uintptr(unsafe.Pointer(&actual)),0,0)
 if int32(result)!=0||actual==0||actual>eseLimit{return s,fmt.Errorf("ese_snapshot_read: %d",int32(result))}
 if err:=json.Unmarshal(buf[:actual],&s);err!=nil{return s,err}
 if s.Schema!=1||s.Records==nil||s.Receipts==nil{return s,errors.New("unsupported_ese_schema")}
 return s,nil
}
func(n *eseNative)save(s eseSnapshot,insert bool)error{
 raw,err:=json.Marshal(s);if err!=nil{return err}
 if len(raw)==0||len(raw)>eseLimit{return errors.New("ese_fixture_capacity")}
 var prep,flags uintptr=2,4
 if insert{prep,flags=0,0}
 if err=jet("JetPrepareUpdate")(n.dll.NewProc("JetPrepareUpdate").Call(n.session,n.table,prep));err!=nil{return err}
 if err=jet("JetSetColumn")(n.dll.NewProc("JetSetColumn").Call(n.session,n.table,uintptr(n.column),uintptr(unsafe.Pointer(&raw[0])),uintptr(len(raw)),flags,0));err!=nil{
  _=jet("JetPrepareUpdate cancel")(n.dll.NewProc("JetPrepareUpdate").Call(n.session,n.table,3));return err
 }
 if err=jet("JetUpdate")(n.dll.NewProc("JetUpdate").Call(n.session,n.table,0,0,0));err!=nil{
  _=jet("JetPrepareUpdate cancel")(n.dll.NewProc("JetPrepareUpdate").Call(n.session,n.table,3));return err
 }
 return nil
}
func(e *ESE)Read(id string)(r Record,ok bool,err error){
 err=e.call(func(n *eseNative)error{
  return n.transaction(func()error{s,err:=n.load();if err!=nil{return err};r,ok=s.Records[id];return nil})
 })
 if err!=nil{return Record{},false,err};return r,ok,nil
}
func(e *ESE)Apply(key OperationKey,cmd Command,decide func(Record,bool)(Record,error))(r Record,err error){
 err=e.call(func(n *eseNative)error{
  return n.transaction(func()error{
   s,err:=n.load();if err!=nil{return err}
   receipts:=s.Receipts[key.Principal]
   if prior,ok:=receipts[key.Operation];ok{
    if prior.Command!=cmd{return ErrConflict};r=prior.Result;return nil
   }
   current,ok:=s.Records[cmd.ID]
   next,err:=decide(current,ok);if err!=nil{return err}
   if next.ID!=cmd.ID||next.Version==0{return ErrInput}
   if receipts==nil{receipts=map[string]Receipt{};s.Receipts[key.Principal]=receipts}
   receipts[key.Operation]=Receipt{Command:cmd,Result:next}
   s.Records[cmd.ID]=next
   if err=n.save(s,false);err!=nil{return err}
   r=next;return nil
  })
 })
 if err!=nil{return Record{},err};return r,nil
}
var _ Store=(*ESE)(nil)
