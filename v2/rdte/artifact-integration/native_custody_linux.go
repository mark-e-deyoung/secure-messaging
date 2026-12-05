//go:build linux

package artifactintegration

import (
 "errors"
 "os"
 "path/filepath"
 "syscall"
)

var ErrCryptoCustodyBusy=errors.New("native_crypto_custody_busy")
var ErrCryptoCustodyUnsafe=errors.New("native_crypto_custody_unsafe")

// Kernel flock on the actual SQLite DB inode. Cooperative same-host local
// filesystem only. The trusted owner must not rename/replace the DB or
// give other software an unguarded path while this lock is held. SQLite
// writer locking is a different mechanism, not SDK session ownership.
func acquireNativeCryptoCustody(path string)(*os.File,error){
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path{return nil,ErrCryptoCustodyUnsafe}
 dir:=filepath.Dir(path)
 resolved,err:=filepath.EvalSymlinks(dir)
 if err!=nil||resolved!=dir{return nil,ErrCryptoCustodyUnsafe}
 parent,err:=os.Lstat(dir)
 if err!=nil||!parent.IsDir()||parent.Mode().Perm()&0077!=0{return nil,ErrCryptoCustodyUnsafe}
 ps,ok:=parent.Sys().(*syscall.Stat_t)
 if !ok||ps.Uid!=uint32(os.Geteuid()){return nil,ErrCryptoCustodyUnsafe}
 file,err:=os.OpenFile(path,os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0600)
 if err!=nil{return nil,err}
 success:=false
 defer func(){if !success{_ = file.Close()}}()
 own,err:=file.Stat()
 if err!=nil||!own.Mode().IsRegular()||own.Mode().Perm()&0077!=0{return nil,ErrCryptoCustodyUnsafe}
 stat,ok:=own.Sys().(*syscall.Stat_t)
 if !ok||stat.Uid!=uint32(os.Geteuid())||stat.Nlink!=1{return nil,ErrCryptoCustodyUnsafe}
 if err=syscall.Flock(int(file.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=nil{
  if errors.Is(err,syscall.EWOULDBLOCK)||errors.Is(err,syscall.EAGAIN){return nil,ErrCryptoCustodyBusy}
  return nil,err
 }
 current,err:=os.Lstat(path)
 if err!=nil||!current.Mode().IsRegular()||!os.SameFile(own,current){return nil,ErrCryptoCustodyUnsafe}
 success=true
 return file,nil
}
