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

// Independent synthetic storage/authority fault oracle. Actual encryption
// and remote event observation are qualified by the combined Matrix test.
func TestNativeReturnGuardAndAtomicAck(t *testing.T){
 f:=newFixture(t);id:=f.grant.Body.Message
 raw,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("synthetic return fixture")),f.now);must(t,err)
 path:=filepath.Join(t.TempDir(),"return.sqlite")
 db,s:=openStore(t,path)
 issuer,key:=key(t)
 now:=f.now;clock:=func()time.Time{return now}
 verifier:=policy.RegistryVerifier{Registry:"synthetic-return-registry",Issuer:issuer,Checkpoints:s}
 snapshot:=policy.RegistrySnapshot{Registry:verifier.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:now.Add(-time.Second).Unix(),Expires:now.Add(4*time.Minute).Unix()}
 signed:=func()policy.SignedRegistrySnapshot{raw,err:=policy.RegistrySigningBytes(snapshot);must(t,err);return policy.SignedRegistrySnapshot{Body:snapshot,Signature:ed25519.Sign(key,raw)}}
 one:=signed()
 guard,err:=verifier.Authorize(one,[]string{"grant:"+f.grant.Body.ID},clock);must(t,err)
 must(t,s.RequireFixtureTrust(guard.Scope))
 svc:=Service{Store:s,Trust:f.trust,Registry:&RegistryGate{Verifier:verifier,Snapshot:one,Clock:clock}}
 r,err:=svc.Submit(raw,"submit-1",now);checkState(t,r,err,core.Accepted,1)
 w:=newWorker(t,f,"native-return-worker")
 r,err=svc.ApplyWorker(w.Permit,w.command(t,"start","start",1,0,now.Add(60*time.Second).Unix()),now);checkState(t,r,err,core.Sending,2)
 c:=w.command(t,"effect","effect",2,2,0)
 _,err=svc.PrepareEncryptedProviderEffect(w.Permit,c,now);must(t,err)
 reserved,_,err:=svc.ReserveProviderUpload(w.Permit,c,now);must(t,err)
 media:="fixture://"+reserved.ID
 _,err=svc.RecordProviderMedia(w.Permit,c,observerProof(t,f,reserved,media,"","media_verified",now),now);must(t,err)
 pending,err:=svc.StageEncryptedProviderPublish(w.Permit,c,[]byte("opaque native forward fixture"),now);must(t,err)
 r,err=svc.AcceptProvider(w.Permit,w.command(t,"sent","sent",2,2,0),observerProof(t,f,pending,media,"fixture-event","event_verified",now),now);checkState(t,r,err,core.Sent,3)
 _,proof,err:=Receive(f.trust,raw,f.identity,f.recipient,now);must(t,err)
 scope:=digest([]byte("fixture reverse session"))
 wire:=[]byte("opaque native return fixture")
 changed:=append([]byte(nil),proof...);changed[len(changed)-1]^=1
 if _,err=svc.StageNativeReturn(id,scope,3,changed,wire,now);err==nil{t.Fatal("invalid receipt staged")}
 if _,err=svc.Ack(id,"bare-ack",3,proof,now);!errors.Is(err,core.ErrDenied){t.Fatalf("unwitnessed ack %v",err)}
 staged,err:=svc.StageNativeReturn(id,scope,3,proof,wire,now);must(t,err)
 if _,err=svc.StageNativeReturn(id,scope,3,proof,[]byte("changed"),now);!errors.Is(err,core.ErrConflict){t.Fatalf("changed stage %v",err)}
 if _,_,err=s.RecoverFixtureNativeReturn(id,scope,3);!errors.Is(err,core.ErrTrustRequired){t.Fatalf("unguarded return %v",err)}
 stale,err:=verifier.Authorize(one,[]string{"provider:"+scope,"provider:"+pending.Scope},clock);must(t,err)
 guarded,err:=s.WithFixtureTrust(stale);must(t,err)
 // A newer epoch without a subject revocation still invalidates stale
 // preflight decisions. Re-authorize under epoch 2 to resume.
 snapshot.Epoch=2;two:=signed();must(t,verifier.Observe(two,[]string{"grant:"+f.grant.Body.ID},now))
 if _,_,err=guarded.RecoverFixtureNativeReturn(id,scope,3);!errors.Is(err,core.ErrTrustRollback){t.Fatalf("stale return guard %v",err)}
 svc.Registry=&RegistryGate{Verifier:verifier,Snapshot:two,Clock:clock}
 must(t,db.Close());db,s=openStore(t,path);svc.Store=s
 recovered,got,err:=svc.RecoverNativeReturn(id,scope,3,now);must(t,err)
 if recovered!=staged||!bytes.Equal(got,wire){t.Fatal("return recovery mismatch")}
 witness:=ReturnWitness{Message:id,EffectID:pending.ID,Scope:scope,TxnID:staged.TxnID,WireSHA256:staged.WireSHA256,ProofSHA256:digest(proof),RemoteID:"return-event",Issued:now.Unix()}
 sig,err:=sign(f.observer,"return-witness",witness);must(t,err);witnessed:=SignedReturnWitness{witness,sig}
 if _,err=db.Exec("UPDATE sm_return_events SET value=? WHERE id=?",[]byte("corrupt"),id);err!=nil{t.Fatal(err)}
 if _,_,err=svc.RecoverNativeReturn(id,scope,3,now);!errors.Is(err,core.ErrEffect){t.Fatalf("corrupt recovery %v",err)}
 if _,err=svc.AckNativeReturn(id,"ack",3,proof,witnessed,now);!errors.Is(err,core.ErrEffect){t.Fatalf("corrupt acceptance %v",err)}
 if _,err=db.Exec("UPDATE sm_return_events SET value=? WHERE id=?",wire,id);err!=nil{t.Fatal(err)}
 if _,err=db.Exec("CREATE TRIGGER reject_return_receipt BEFORE INSERT ON sm_receipts BEGIN SELECT RAISE(ABORT, 'fixture_abort'); END");err!=nil{t.Fatal(err)}
 if _,err=svc.AckNativeReturn(id,"ack",3,proof,witnessed,now);err==nil{t.Fatal("failed ack committed")}
 recovered,got,err=svc.RecoverNativeReturn(id,scope,3,now);must(t,err);if recovered!=staged||!bytes.Equal(got,wire){t.Fatal("partial ack")}
 if _,ok,err:=s.ReadBoundData(id,core.BoundReceipt);err!=nil||ok{t.Fatalf("partial receipt %v %v",ok,err)}
 if _,err=db.Exec("DROP TRIGGER reject_return_receipt");err!=nil{t.Fatal(err)}
 r,err=svc.AckNativeReturn(id,"ack",3,proof,witnessed,now);checkState(t,r,err,core.Acked,4)
 again,err:=svc.AckNativeReturn(id,"ack",3,proof,witnessed,now);must(t,err);if again!=r{t.Fatal("ack replay changed")}
 changedWitness:=witness;changedWitness.RemoteID="other-event"
 sig,err=sign(f.observer,"return-witness",changedWitness);must(t,err)
 if _,err=svc.AckNativeReturn(id,"ack",3,proof,SignedReturnWitness{changedWitness,sig},now);!errors.Is(err,core.ErrConflict){t.Fatalf("changed witness %v",err)}
 if _,_,err=svc.RecoverNativeReturn(id,scope,3,now);err==nil{t.Fatal("accepted return dispatchable")}
 r,err=svc.Complete(id,"complete",4,now);checkState(t,r,err,core.Completed,5)
}
