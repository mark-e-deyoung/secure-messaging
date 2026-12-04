//go:build linux

package sqliteintegration

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/json"
 "os"
 "path/filepath"
 "testing"

)

// Test-only external backup anchor. An independent retained head is a
// prerequisite, not something reconstructed from the restored image.
// No production issuer, restore API, or durable external store is supplied.
type restoreAnchor struct {
 Generation uint64
 ImageSHA string
 RegistrySHA string
}
type signedRestoreAnchor struct{
 Body restoreAnchor
 Signature []byte
}
func anchorMessage(a restoreAnchor)[]byte{
 raw,_:=json.Marshal(a)
 return append([]byte("sm-fixture-restore-anchor-v1\x00"),raw...)
}
func signRestoreAnchor(t *testing.T,key ed25519.PrivateKey,generation uint64,image []byte,in faultInput)signedRestoreAnchor{
 t.Helper()
 raw,err:=json.Marshal(in.Snapshot);faultMust(t,err)
 a:=restoreAnchor{generation,faultHash(image),faultHash(raw)}
 return signedRestoreAnchor{a,ed25519.Sign(key,anchorMessage(a))}
}
func anchorHead(t *testing.T,a signedRestoreAnchor)string{
 t.Helper()
 raw,err:=json.Marshal(a);faultMust(t,err)
 return faultHash(raw)
}
func restoreAdmitted(t *testing.T,pub ed25519.PublicKey,head string,generation uint64,a signedRestoreAnchor,image []byte,in faultInput)bool{
 t.Helper()
 raw,err:=json.Marshal(in.Snapshot);faultMust(t,err)
 return a.Body.Generation==generation&&anchorHead(t,a)==head&&ed25519.Verify(pub,anchorMessage(a.Body),a.Signature)&&
  a.Body.ImageSHA==faultHash(image)&&a.Body.RegistrySHA==faultHash(raw)
}
func TestExternallyAnchoredActiveRestore(t *testing.T){
 dir:=t.TempDir()
 path:=filepath.Join(dir,"active.sqlite")
 in,issuer:=faultSetup(t,faultCell{Phase:"return_ack"},path)
 db,store:=open(t,path)
 faultOracle(t,db,store,in,false)
 backup:=func(name string)[]byte{
  t.Helper()
  path:=filepath.Join(dir,name)
  _,err:=db.Exec("VACUUM INTO ?",path);faultMust(t,err)
  raw,err:=os.ReadFile(path);faultMust(t,err)
  if len(raw)<4096{t.Fatal("missing snapshot")}
  return raw
 }
 oldImage:=backup("old.sqlite")
 pub,key,err:=ed25519.GenerateKey(rand.Reader);faultMust(t,err)
 oldAnchor:=signRestoreAnchor(t,key,1,oldImage,in)
 next:=in.Snapshot.Body;next.Epoch=2;next.Revoked=[]string{"grant:unrelated-fixture"}
 updated:=in;updated.Snapshot=faultSigned(t,issuer,next)
 guard:=faultGuard(t,store,updated)
 faultMust(t,faultApply(guard,updated))
 faultOracle(t,db,store,updated,true)
 currentImage:=backup("current.sqlite")
 faultMust(t,db.Close())
 currentAnchor:=signRestoreAnchor(t,key,2,currentImage,updated)
 // Simulates separately retained authenticated current backup head.
 // It is never inferred from the image or a restored trust checkpoint.
 head:=anchorHead(t,currentAnchor)
 if bytes.Equal(currentImage,oldImage){t.Fatal("snapshots did not differ")}
 if !restoreAdmitted(t,pub,anchorHead(t,oldAnchor),1,oldAnchor,oldImage,in){t.Fatal("positive old-anchor control")}
 if restoreAdmitted(t,pub,head,2,oldAnchor,oldImage,in){t.Fatal("stale signed checkpoint admitted")}
 if restoreAdmitted(t,pub,head,2,currentAnchor,oldImage,updated){t.Fatal("stale image with current checkpoint admitted")}
 damaged:=append([]byte(nil),currentImage...);damaged[len(damaged)-1]^=1
 if restoreAdmitted(t,pub,head,2,currentAnchor,damaged,updated){t.Fatal("tampered image admitted")}
 forged:=currentAnchor;forged.Signature=append([]byte(nil),forged.Signature...);forged.Signature[0]^=1
 if restoreAdmitted(t,pub,anchorHead(t,forged),2,forged,currentImage,updated){t.Fatal("forged signature admitted")}
 if restoreAdmitted(t,pub,head,2,currentAnchor,currentImage,in){t.Fatal("old registry admitted")}
 if !restoreAdmitted(t,pub,head,2,currentAnchor,currentImage,updated){t.Fatal("valid current backup denied")}
 // Restore only the approved image into a new isolated directory.
 restore:=filepath.Join(t.TempDir(),"restored.sqlite")
 faultMust(t,os.WriteFile(restore,currentImage,0600))
 checked,err:=os.ReadFile(restore);faultMust(t,err)
 if !restoreAdmitted(t,pub,head,2,currentAnchor,checked,updated){t.Fatal("restored bytes changed")}
 restoredDB,restored:=open(t,restore)
 faultOracle(t,restoredDB,restored,updated,true)
 // The protected database and current authority remain independent gates.
 if err=faultApply(restored,updated);err==nil{t.Fatal("bare restored replay accepted")}
 fresh:=faultGuard(t,restored,updated)
 faultMust(t,faultApply(fresh,updated))
 faultOracle(t,restoredDB,restored,updated,true)
 faultMust(t,restoredDB.Close())
 restoredDB,restored=open(t,restore)
 faultOracle(t,restoredDB,restored,updated,true)
 // A fixture checkpoint protects exact offline image selection, not all
 // state after that checkpoint or a compromised external authority.
}
