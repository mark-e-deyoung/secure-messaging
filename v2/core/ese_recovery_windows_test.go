//go:build windows

package core

import (
 "errors"
 "os"
 "os/exec"
 "runtime"
 "testing"
)

// Separate process exits after JetUpdate, before JetCommitTransaction. This
// is an RDTE-only bounded metadata fixture; never run against operational ESE.
func TestESEInterruptedSnapshotTransaction(t *testing.T){
 dir:=t.TempDir()
 store,err:=OpenESE(dir);if err!=nil{t.Fatal(err)}
 e:=Engine{Store:store}
 initial:=Command{ID:"recovery-fixture",OpID:"submit",Action:"submit",Expected:0}
 s:=Principal{ID:"demo-sender",Role:"sender"}
 original,err:=e.Apply(s,initial)
 if err!=nil||original.State!=Accepted||original.Version!=1{t.Fatalf("submit %+v %v",original,err)}
 if err=store.Close();err!=nil{t.Fatal(err)}
 child:=exec.Command(os.Args[0],"-test.run=^TestESECrashChild$")
 child.Env=append(os.Environ(),"SM_ESE_FIXTURE_CRASH_DIR="+dir)
 output,err:=child.CombinedOutput()
 var exit *exec.ExitError
 if !errors.As(err,&exit)||exit.ExitCode()!=73{t.Fatalf("child did not reach JetUpdate/exit: %v %s",err,output)}
 reopened,err:=OpenESE(dir);if err!=nil{t.Fatal(err)}
 defer reopened.Close()
 observed,ok,err:=reopened.Read(initial.ID)
 if err!=nil||!ok||observed!=original{t.Fatalf("interrupted state not rolled back: %+v %v %v",observed,ok,err)}
 e.Store=reopened
 worker:=Principal{ID:"demo-worker",Role:"worker"}
 retry:=Command{ID:initial.ID,OpID:"interrupted",Action:"start",Expected:1}
 next,err:=e.Apply(worker,retry)
 if err!=nil||next.Version!=2||next.State!=Sending{t.Fatalf("interrupted receipt survived or retry failed: %+v %v",next,err)}
 replay,err:=e.Apply(worker,retry)
 if err!=nil||replay!=next{t.Fatalf("retry replay %+v %v",replay,err)}
 historical,err:=e.Apply(s,initial)
 if err!=nil||historical!=original{t.Fatalf("historical replay %+v %v",historical,err)}
}
func TestESECrashChild(t *testing.T){
 dir:=os.Getenv("SM_ESE_FIXTURE_CRASH_DIR")
 if dir==""{t.Skip("subprocess only")}
 runtime.LockOSThread()
 defer runtime.UnlockOSThread()
 native,err:=eseOpen(dir);if err!=nil{t.Fatal(err)}
 defer native.close()
 err=native.transaction(func()error{
  snapshot,err:=native.load();if err!=nil{return err}
  row,ok:=snapshot.Records["recovery-fixture"]
  if !ok||row.Version!=1||row.State!=Accepted{return ErrInput}
  cmd:=Command{ID:row.ID,OpID:"interrupted",Action:"start",Expected:1}
  row.Version=2;row.State=Sending
  snapshot.Records[row.ID]=row
  snapshot.Receipts["demo-worker"]=map[string]Receipt{"interrupted":{Command:cmd,Result:row}}
  if err=native.save(snapshot,false);err!=nil{return err}
  os.Exit(73)
  return nil
 })
 t.Fatalf("child transaction did not exit: %v",err)
}
