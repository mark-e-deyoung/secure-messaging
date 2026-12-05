//go:build linux

package artifactintegration

import (
 "errors"
 "os"
 "path/filepath"
 "testing"
)

func TestNativeCustodyPathControls(t *testing.T){
 outer:=t.TempDir()
 info,err:=os.Stat(outer);must(t,err)
 t.Logf("actual numbered TempDir mode=%04o",info.Mode().Perm())
 if info.Mode().Perm()&0077!=0{
  if owner,err:=acquireNativeCryptoCustody(filepath.Join(outer,"unsafe.sqlite"));!errors.Is(err,ErrCryptoCustodyUnsafe)||owner!=nil{t.Fatal("nonprivate numbered directory admitted")}
 }
 // Independent deliberate nonprivate-parent negative, even if a future
 // runner changes umask. The custody guard itself remains unchanged.
 public:=filepath.Join(outer,"nonprivate")
 must(t,os.Mkdir(public,0755));must(t,os.Chmod(public,0755))
 if owner,err:=acquireNativeCryptoCustody(filepath.Join(public,"unsafe.sqlite"));!errors.Is(err,ErrCryptoCustodyUnsafe)||owner!=nil{t.Fatal("nonprivate parent admitted")}
 dir,err:=os.MkdirTemp(outer,"native-crypto-");must(t,err)
 dir,err=filepath.EvalSymlinks(dir);must(t,err)
 info,err=os.Stat(dir);must(t,err)
 t.Logf("dedicated native crypto directory mode=%04o",info.Mode().Perm())
 if info.Mode().Perm()&0077!=0{t.Fatal("private directory provisioning failed")}
 path:=filepath.Join(dir,"crypto.sqlite")
 owner,err:=acquireNativeCryptoCustody(path);must(t,err)
 if other,err:=acquireNativeCryptoCustody(path);!errors.Is(err,ErrCryptoCustodyBusy)||other!=nil{t.Fatal("second descriptor obtained custody")}
 must(t,owner.Close())
 alias:=filepath.Join(dir,"hardlink.sqlite");must(t,os.Link(path,alias))
 if other,err:=acquireNativeCryptoCustody(path);!errors.Is(err,ErrCryptoCustodyUnsafe)||other!=nil{t.Fatal("hard-linked store admitted")}
 must(t,os.Remove(alias))
 symlink:=filepath.Join(dir,"symlink.sqlite");must(t,os.Symlink(path,symlink))
 if other,err:=acquireNativeCryptoCustody(symlink);err==nil||other!=nil{t.Fatal("symlink store admitted")}
 must(t,os.Chmod(path,0644))
 if other,err:=acquireNativeCryptoCustody(path);!errors.Is(err,ErrCryptoCustodyUnsafe)||other!=nil{t.Fatal("nonprivate store admitted")}
 must(t,os.Chmod(path,0600))
 owner,err=acquireNativeCryptoCustody(path);must(t,err);must(t,owner.Close())
}
