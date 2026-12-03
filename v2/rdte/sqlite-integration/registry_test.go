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

func TestSignedRegistryCheckpoint(t *testing.T){
 path:=filepath.Join(t.TempDir(),"registry.sqlite")
 db,s:=open(t,path)
 pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
 v:=policy.RegistryVerifier{Registry:"fixture-registry",Issuer:pub,Checkpoints:s}
 now:=time.Unix(1000,0)
 subjects:=[]string{"grant:worker-fixture","qualification:provider-fixture"}
 signed:=func(b policy.RegistrySnapshot)policy.SignedRegistrySnapshot{
  t.Helper();raw,err:=policy.RegistrySigningBytes(b);if err!=nil{t.Fatal(err)}
  return policy.SignedRegistrySnapshot{Body:b,Signature:ed25519.Sign(priv,raw)}
 }
 one:=policy.RegistrySnapshot{Registry:v.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:990,Expires:1100}
 first:=signed(one)
 if err=v.Observe(first,subjects,now);err!=nil{t.Fatal(err)}
 if err=v.Observe(first,subjects,now);err!=nil{t.Fatalf("idempotent observation %v",err)}
 forged:=first;forged.Signature=append([]byte(nil),first.Signature...);forged.Signature[0]^=1
 if err=v.Observe(forged,subjects,now);!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("forged snapshot %v",err)}
 other:=one;other.Audience="wrong";if err=v.Observe(signed(other),subjects,now);!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("wrong audience %v",err)}
 two:=one;two.Epoch=2;two.Revoked=[]string{"grant:worker-fixture"}
 if err=v.Observe(signed(two),subjects,now.Add(time.Second));!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("revoked subject %v",err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 _,s=open(t,path);v.Checkpoints=s
 if err=v.Observe(first,subjects,now.Add(2*time.Second));!errors.Is(err,core.ErrTrustRollback){t.Fatalf("epoch rollback %v",err)}
 changed:=two;changed.Expires++
 if err=v.Observe(signed(changed),subjects,now.Add(2*time.Second));!errors.Is(err,core.ErrTrustRollback){t.Fatalf("equivocation %v",err)}
 three:=two;three.Epoch=3;three.Revoked=nil
 if err=v.Observe(signed(three),subjects,now.Add(2*time.Second));!errors.Is(err,core.ErrTrustRollback){t.Fatalf("revocation removed %v",err)}
 three.Revoked=[]string{"grant:worker-fixture","qualification:provider-fixture"}
 if err=v.Observe(signed(three),[]string{"grant:other"},now.Add(2*time.Second));err!=nil{t.Fatal(err)}
 if err=v.Observe(signed(three),[]string{"grant:other"},now);!errors.Is(err,core.ErrTrustRollback){t.Fatalf("clock rollback %v",err)}
 if err=v.Observe(signed(three),[]string{"grant:other"},time.Unix(1100,0));!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("expired snapshot %v",err)}
 if err=v.Observe(signed(three),subjects,now.Add(3*time.Second));!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("revocation after reopen %v",err)}
}
