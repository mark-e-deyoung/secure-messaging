package sqliteintegration

import (
 "crypto/ed25519"
 "crypto/rand"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

func TestTransactionTrustExpiryAndRollback(t *testing.T){
 path:=filepath.Join(t.TempDir(),"trust.sqlite")
 db,s:=open(t,path)
 pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
 v:=policy.RegistryVerifier{Registry:"fixture-trust",Issuer:pub,Checkpoints:s}
 now:=time.Unix(1000,0)
 clock:=func()time.Time{return now}
 b:=policy.RegistrySnapshot{Registry:v.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:990,Expires:1100}
 raw,err:=policy.RegistrySigningBytes(b);if err!=nil{t.Fatal(err)}
 signed:=policy.SignedRegistrySnapshot{Body:b,Signature:ed25519.Sign(priv,raw)}
 guard,err:=v.Authorize(signed,[]string{"grant:sender-fixture"},clock,1010);if err!=nil{t.Fatal(err)}
 if err=s.RequireFixtureTrust(guard.Scope);err!=nil{t.Fatal(err)}
 guarded,err:=s.WithFixtureTrust(guard);if err!=nil{t.Fatal(err)}
 sender:=core.Principal{ID:"demo-sender",Role:"sender"}
 c:=core.Command{ID:"protected-fixture",OpID:"submit",Action:"submit"}
 if _,err=(core.Engine{Store:s}).Apply(sender,c);!errors.Is(err,core.ErrTrustRequired){t.Fatalf("bare transition %v",err)}
 // Clock expires after the decision but before commit: both transition
 // and clock high-water update must roll back, not return acceptance.
 _,err=guarded.Apply(core.OperationKey{Principal:sender.ID,Operation:c.OpID},c,func(core.Record,bool)(core.Record,error){
  now=time.Unix(1010,0)
  return core.Record{ID:c.ID,State:core.Accepted,Version:1,Sender:sender.ID,Recipient:"demo-recipient"},nil
 })
 if !errors.Is(err,core.ErrTrustRequired){t.Fatalf("expired commit %v",err)}
 if _,ok,err:=s.Read(c.ID);ok||err!=nil{t.Fatalf("partial protected state %v %v",ok,err)}
 now=time.Unix(1001,0)
 r,err:=(core.Engine{Store:guarded}).Apply(sender,c);if err!=nil||r.Version!=1{t.Fatalf("retry %+v %v",r,err)}
 now=time.Unix(1000,0)
 if _,err=(core.Engine{Store:guarded}).Apply(sender,c);!errors.Is(err,core.ErrTrustRollback){t.Fatalf("clock rollback replay %v",err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 _,s=open(t,path)
 if _,err=(core.Engine{Store:s}).Apply(sender,c);!errors.Is(err,core.ErrTrustRequired){t.Fatalf("reopened raw replay %v",err)}
}
