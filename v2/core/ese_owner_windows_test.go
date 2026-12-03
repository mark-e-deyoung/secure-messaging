//go:build windows

package core

import (
 "bytes"
 "errors"
 "os"
 "os/exec"
 "testing"
)

func TestESEExclusiveOwnerBoundary(t *testing.T){
 dir:=t.TempDir()
 first,err:=OpenESE(dir);if err!=nil{t.Fatal(err)}
 defer first.Close()
 if second,err:=OpenESE(dir);!errors.Is(err,ErrESEOwned){if second!=nil{second.Close()};t.Fatalf("second owner %v",err)}
 child:=func(expect string){
  t.Helper()
  cmd:=exec.Command(os.Args[0],"-test.run=^TestESEOwnerChild$")
  cmd.Env=append(os.Environ(),"SM_ESE_OWNER_DIR="+dir,"SM_ESE_OWNER_EXPECT="+expect)
  if out,err:=cmd.CombinedOutput();err!=nil{t.Fatalf("owner child %v %s",err,out)}
 }
 child("denied")
 if err=first.Close();err!=nil{t.Fatal(err)}
 child("allowed")
 reopened,err:=OpenESE(dir);if err!=nil{t.Fatal(err)};defer reopened.Close()
}
func TestESEOwnerChild(t *testing.T){
 dir:=os.Getenv("SM_ESE_OWNER_DIR");if dir==""{t.Skip("subprocess only")}
 e,err:=OpenESE(dir)
 if os.Getenv("SM_ESE_OWNER_EXPECT")=="denied"{if !errors.Is(err,ErrESEOwned){if e!=nil{e.Close()};t.Fatalf("expected owner denial: %v",err)};return}
 if err!=nil{t.Fatal(err)}
 if err=e.Close();err!=nil{t.Fatal(err)}
}
func TestESESealedAdmissionParity(t *testing.T){
 dir:=t.TempDir();s,err:=OpenESE(dir);if err!=nil{t.Fatal(err)};defer s.Close()
 sender:=Principal{ID:"demo-sender",Role:"sender"}
 // Preserve a legacy metadata record while upgrading the snapshot.
 legacy:=Command{ID:"legacy-fixture",OpID:"legacy",Action:"submit"}
 if _,err=(Engine{Store:s}).Apply(sender,legacy);err!=nil{t.Fatal(err)}
 cmd:=Command{ID:"sealed-fixture",OpID:"sealed",Action:"submit"}
 sealed:=bytes.Repeat([]byte("synthetic opaque bytes"),2048)
 b,err:=s.BindFixtureData(cmd,BoundSealed,sealed);if err!=nil{t.Fatal(err)}
 first,err:=(Engine{Store:b}).Apply(sender,cmd);if err!=nil||first.State!=Accepted||first.Version!=1{t.Fatalf("bound admission %+v %v",first,err)}
 if _,err=(Engine{Store:s}).Apply(sender,cmd);!errors.Is(err,ErrConflict){t.Fatalf("unbound replay %v",err)}
 wrong,err:=s.BindFixtureData(cmd,BoundSealed,[]byte("changed"));if err!=nil{t.Fatal(err)}
 if _,err=(Engine{Store:wrong}).Apply(sender,cmd);!errors.Is(err,ErrConflict){t.Fatalf("changed replay %v",err)}
 if _,err=(Engine{Store:s}).Apply(Principal{ID:"demo-worker",Role:"worker"},Command{ID:cmd.ID,OpID:"start",Action:"start",Expected:1});!errors.Is(err,ErrDenied){t.Fatalf("unqualified ESE delivery %v",err)}
 if err=s.Close();err!=nil{t.Fatal(err)}
 next,err:=OpenESE(dir);if err!=nil{t.Fatal(err)};defer next.Close()
 got,ok,err:=next.ReadBoundData(cmd.ID,BoundSealed);if err!=nil||!ok||!bytes.Equal(got,sealed){t.Fatalf("reopened sealed bytes %v %v",ok,err)}
 if r,ok,err:=next.Read(legacy.ID);err!=nil||!ok||r.State!=Accepted{t.Fatalf("legacy lost %+v %v",r,err)}
 b,err=next.BindFixtureData(cmd,BoundSealed,sealed);if err!=nil{t.Fatal(err)}
 replay,err:=(Engine{Store:b}).Apply(sender,cmd);if err!=nil||replay!=first{t.Fatalf("replay %+v %v",replay,err)}
}
