package artifactintegration

import (
 "bytes"
 "crypto/ed25519"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)
func TestRegistryBoundDelivery(t *testing.T){
 f:=newFixture(t);id:=f.grant.Body.Message
 w:=newWorker(t,f,"guarded-worker")
 path:=filepath.Join(t.TempDir(),"guarded.sqlite")
 db,s:=openStore(t,path)
 _,second:=openStore(t,path)
 issuer,issuerKey:=key(t)
 now:=f.now
 clock:=func()time.Time{return now}
 verifier:=policy.RegistryVerifier{Registry:"fixture-registry",Issuer:issuer,Checkpoints:second}
 snap:=policy.RegistrySnapshot{Registry:verifier.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:now.Add(-time.Second).Unix(),Expires:now.Add(4*time.Minute).Unix()}
 signed:=func(b policy.RegistrySnapshot)policy.SignedRegistrySnapshot{
  t.Helper();raw,err:=policy.RegistrySigningBytes(b);must(t,err)
  return policy.SignedRegistrySnapshot{Body:b,Signature:ed25519.Sign(issuerKey,raw)}
 }
 one:=signed(snap)
 guard,err:=verifier.Authorize(one,[]string{"grant:"+f.grant.Body.ID},clock);must(t,err)
 must(t,s.RequireFixtureTrust(guard.Scope))
 must(t,second.RequireFixtureTrust(guard.Scope))
 if err=s.RequireFixtureTrust(digest([]byte("other-root")));!errors.Is(err,core.ErrTrustRequired){t.Fatalf("root switch %v",err)}
 raw,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("synthetic guarded delivery")),now);must(t,err)
 svc:=Service{Store:s,Trust:f.trust}
 if _,err=svc.Submit(raw,"submit-1",now);!errors.Is(err,core.ErrTrustRequired){t.Fatalf("unguarded submit %v",err)}
 svc.Registry=&RegistryGate{Verifier:verifier,Snapshot:one,Clock:clock}
 r,err:=svc.Submit(raw,"submit-1",now);checkState(t,r,err,core.Accepted,1)
 r,err=svc.ApplyWorker(w.Permit,w.command(t,"start","start",1,0,now.Add(60*time.Second).Unix()),now);checkState(t,r,err,core.Sending,2)
 command:=w.command(t,"effect","effect",2,2,0)
 e,err:=svc.PrepareProviderEffect(w.Permit,command,now);must(t,err)
 if e.Stage!=core.EffectIntent{t.Fatal("intent absent")}
 // Obtain an old, valid preflight guard, then commit a newer revocation
 // through another connection before the protected transaction starts.
 stale,err:=verifier.Authorize(one,[]string{"grant:"+w.Permit.Body.ID},clock);must(t,err)
 staleStore,err:=s.WithFixtureTrust(stale);must(t,err)
 owner,err:=hashValue(w.Permit);must(t,err)
 now=now.Add(time.Second)
 two:=snap;two.Epoch=2;two.Revoked=[]string{"grant:"+w.Permit.Body.ID}
 snapshotTwo:=signed(two)
 if err=verifier.Observe(snapshotTwo,[]string{"grant:"+w.Permit.Body.ID},now);!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("revocation %v",err)}
 if _,err=staleStore.ReserveFixtureUpload(id,owner,2,now,w.Permit.Body.ProviderScope);!errors.Is(err,core.ErrTrustRollback){t.Fatalf("stale transaction %v",err)}
 if _,err=second.ReserveFixtureUpload(id,owner,2,now,w.Permit.Body.ProviderScope);!errors.Is(err,core.ErrTrustRequired){t.Fatalf("unguarded effect %v",err)}
 if _,err=svc.EffectPacket(w.Permit,command,now);err==nil{t.Fatal("old service snapshot accepted")}
 svc.Registry=&RegistryGate{Verifier:verifier,Snapshot:snapshotTwo,Clock:clock}
 if _,_,err=svc.ReserveProviderUpload(w.Permit,command,now);!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("revoked service %v",err)}
 actual,ok,err:=s.ReadFixtureEffect(id);must(t,err);if !ok||actual!=e{t.Fatal("revocation changed journal")}
 must(t,db.Close())
 _,s=openStore(t,path);svc.Store=s
 if _,_,err=svc.ReserveProviderUpload(w.Permit,command,now);err==nil{t.Fatal("revocation lost after reopen")}
 // A new, nonrevoked worker can reclaim after expiry and complete under
 // the current signed snapshot. Existing revoke remains cumulative.
 now=f.now.Add(60*time.Second)
 next:=newWorker(t,f,"replacement")
 r,err=svc.ApplyWorker(next.Permit,next.command(t,"reclaim","reclaim",2,0,now.Add(30*time.Second).Unix()),now);checkState(t,r,err,core.Sending,3)
 proof:=localProviderProof(t,svc,f,next,3,now)
 r,err=svc.AcceptProvider(next.Permit,next.command(t,"sent","sent",3,3,0),proof,now);checkState(t,r,err,core.Sent,4)
 _,receipt,err:=Receive(f.trust,raw,f.identity,f.recipient,now);must(t,err)
 r,err=svc.Ack(id,"ack",4,receipt,now);checkState(t,r,err,core.Acked,5)
 r,err=svc.Complete(id,"complete",5,now);checkState(t,r,err,core.Completed,6)
 // After a newer epoch has revoked the artifact grant itself, even
 // historical submission replay is denied by the guarded service.
 three:=two;three.Epoch=3;three.Revoked=[]string{"grant:"+f.grant.Body.ID,"grant:"+w.Permit.Body.ID}
 svc.Registry=&RegistryGate{Verifier:verifier,Snapshot:signed(three),Clock:clock}
 if _,err=svc.Submit(raw,"submit-1",now);!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("revoked replay %v",err)}
}
