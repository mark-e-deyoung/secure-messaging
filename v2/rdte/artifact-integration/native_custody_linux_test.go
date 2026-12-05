//go:build linux

package artifactintegration

import (
 "errors"
 "os"
 "path/filepath"
 "testing"
)

func TestNativeCustodyPathControls(t *testing.T){
 dir:=t.TempDir();path:=filepath.Join(dir,"crypto.sqlite")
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
