//go:build linux

package sqliteintegration

import (
 "bytes"
 "errors"
 "os"
 "path/filepath"
 "testing"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Offline backup/restore rehearsal for active schema-3 native return state.
// The retained signed current registry snapshot is external to the backup.
// A restored DB alone is NOT an anti-rollback authority. Do not start a
// restored service until the operator has observed current trusted evidence.
func TestNativeReturnBackupRestoreWithExternalEpoch(t *testing.T){
 dir:=t.TempDir()
 path:=filepath.Join(dir,"active.sqlite")
 in,key:=faultSetup(t,faultCell{Phase:"return_ack"},path)
 db,store:=open(t,path)
 faultOracle(t,db,store,in,false)
 backup:=filepath.Join(dir,"snapshot.sqlite")
 if _,err:=db.Exec("VACUUM INTO ?",backup);err!=nil{t.Fatal(err)}
 image,err:=os.ReadFile(backup);faultMust(t,err)
 imageSHA:=faultHash(image)
 if len(image)<4096{t.Fatal("backup missing")}
 // An external trusted registry advances while this snapshot is offline.
 oldGuard:=faultGuard(t,store,in)
 next:=in.Snapshot.Body;next.Epoch=2;next.Revoked=[]string{"grant:unrelated-fixture"}
 updated:=in;updated.Snapshot=faultSigned(t,key,next)
 currentGuard:=faultGuard(t,store,updated)
 if err=faultApply(oldGuard,in);!errors.Is(err,core.ErrTrustRollback){t.Fatalf("source stale guard %v",err)}
 faultMust(t,faultApply(currentGuard,updated))
 faultOracle(t,db,store,updated,true)
 faultMust(t,db.Close())
 // Restore only the exact independently checked synthetic snapshot bytes
 // into a new isolated directory. No overwrite of a live DB.
 restore:=filepath.Join(t.TempDir(),"restored.sqlite")
 faultMust(t,os.WriteFile(restore,image,0600))
 checked,err:=os.ReadFile(restore);faultMust(t,err)
 if faultHash(checked)!=imageSHA||!bytes.Equal(checked,image){t.Fatal("backup image changed")}
 restoredDB,restored:=open(t,restore)
 faultOracle(t,restoredDB,restored,in,false)
 // Current signed registry observation must be imported BEFORE admitting
 // work on the restored copy. A bare handle cannot ACK the old snapshot.
 if err=faultApply(restored,in);!errors.Is(err,core.ErrTrustRequired){t.Fatalf("bare restored ack %v",err)}
 staleRestored:=faultGuard(t,restored,in)
 fresh:=faultGuard(t,restored,updated)
 if err=faultApply(staleRestored,in);!errors.Is(err,core.ErrTrustRollback){t.Fatalf("restored stale guard %v",err)}
 // This demonstrates re-observation with externally retained current
 // authority; the old snapshot cannot detect whole-image rollback by itself.
 // Exact return wire, acceptance, receipt and witness survive backup.
 faultMust(t,faultApply(fresh,updated))
 faultMust(t,faultApply(fresh,updated))
 faultOracle(t,restoredDB,restored,updated,true)
 faultMust(t,restoredDB.Close())
 restoredDB,restored=open(t,restore)
 faultOracle(t,restoredDB,restored,updated,true)
}
