package sqliteintegration

import (
 "database/sql"
 "errors"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "testing"

 "github.com/mark-e-deyoung/secure-messaging/v2/conformance"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 _ "github.com/mattn/go-sqlite3"
)

func open(t *testing.T,path string)(*sql.DB,*core.SQLite){
 t.Helper()
 u:=url.URL{Scheme:"file",Path:filepath.ToSlash(path)}
 q:=u.Query()
 q.Set("_busy_timeout","15000")
 q.Set("_journal_mode","WAL")
 q.Set("_synchronous","FULL")
 q.Set("_txlock","immediate")
 u.RawQuery=q.Encode()
 db,err:=sql.Open("sqlite3",u.String())
 if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){db.Close()})
 db.SetMaxOpenConns(2)
 s,err:=core.NewSQLite(db)
 if err!=nil{t.Fatal(err)}
 return db,s
}
func TestNativeSQLiteStore(t *testing.T){
 path:=filepath.Join(t.TempDir(),"state.sqlite")
 a,first:=open(t,path)
 b,second:=open(t,path)
 conformance.Run(t,first,second)
 if err:=a.Close();err!=nil{t.Fatal(err)}
 if err:=b.Close();err!=nil{t.Fatal(err)}
 _,reopened:=open(t,path)
 v,ok,err:=reopened.Read("shared-fixture")
 if err!=nil||!ok||v.Version!=2||v.State!=core.Sending{t.Fatalf("reopened state %+v %v %v",v,ok,err)}
 e:=core.Engine{Store:reopened}
 original,err:=e.Apply(core.Principal{ID:"demo-sender",Role:"sender"},core.Command{ID:"shared-fixture",OpID:"submit",Action:"submit",Expected:0})
 if err!=nil||original.Version!=1||original.State!=core.Accepted{t.Fatalf("reopened receipt %+v %v",original,err)}
}
func TestAtomicReceiptFailure(t *testing.T){
 db,s:=open(t,filepath.Join(t.TempDir(),"rollback.sqlite"))
 e:=core.Engine{Store:s}
 sender:=core.Principal{ID:"demo-sender",Role:"sender"}
 cmd:=core.Command{ID:"atomic-fixture",OpID:"submit",Action:"submit",Expected:0}
 if _,err:=db.Exec("CREATE TRIGGER reject_receipt BEFORE INSERT ON sm_receipts BEGIN SELECT RAISE(ABORT, 'fixture_abort'); END");err!=nil{t.Fatal(err)}
 if _,err:=e.Apply(sender,cmd);err==nil{t.Fatal("failed receipt insertion returned acceptance")}
 if _,ok,err:=s.Read(cmd.ID);ok||err!=nil{t.Fatalf("partial state visible %v %v",ok,err)}
 if _,err:=db.Exec("DROP TRIGGER reject_receipt");err!=nil{t.Fatal(err)}
 rec,err:=e.Apply(sender,cmd)
 if err!=nil||rec.Version!=1{t.Fatalf("retry %+v %v",rec,err)}
}
func TestInterruptedTransaction(t *testing.T){
 path:=filepath.Join(t.TempDir(),"crash.sqlite")
 db,s:=open(t,path)
 if err:=db.Close();err!=nil{t.Fatal(err)}
 _=s
 child:=exec.Command(os.Args[0],"-test.run=^TestCrashChild$")
 child.Env=append(os.Environ(),"SM_SQLITE_FIXTURE_CHILD="+path)
 err:=child.Run()
 var ex *exec.ExitError
 if !errors.As(err,&ex)||ex.ExitCode()!=73{t.Fatalf("child did not reach transaction %v",err)}
 _,s=open(t,path)
 if _,ok,err:=s.Read("crash-fixture");ok||err!=nil{t.Fatalf("partial state after process exit %v %v",ok,err)}
 r,err:=core.Engine{Store:s}.Apply(core.Principal{ID:"demo-sender",Role:"sender"},core.Command{ID:"crash-fixture",OpID:"crash",Action:"submit",Expected:0})
 if err!=nil||r.Version!=1{t.Fatalf("retry %+v %v",r,err)}
}
func TestCrashChild(t *testing.T){
 path:=os.Getenv("SM_SQLITE_FIXTURE_CHILD")
 if path==""{t.Skip("subprocess only")}
 _,s:=open(t,path)
 _,err:=s.Apply(core.OperationKey{Principal:"demo-sender",Operation:"crash"},core.Command{ID:"crash-fixture",OpID:"crash",Action:"submit",Expected:0},func(core.Record,bool)(core.Record,error){
  os.Exit(73)
  return core.Record{},nil
 })
 t.Fatalf("did not exit %v",err)
}
