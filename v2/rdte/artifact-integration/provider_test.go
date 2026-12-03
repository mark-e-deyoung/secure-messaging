package artifactintegration

import (
 "bytes"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

func observerProof(t *testing.T,f fixture,e core.ProviderEffect,media,remote,outcome string,now time.Time)SignedProviderObservation{
 t.Helper()
 b:=ProviderObservation{EffectID:e.ID,Scope:e.Scope,PacketSHA256:e.PacketSHA256,Media:media,RemoteID:remote,WireSHA256:e.WireSHA256,Outcome:outcome,Issued:now.Unix()}
 sig,err:=sign(f.observer,"provider-observation",b);must(t,err)
 return SignedProviderObservation{b,sig}
}
// Synthetic independent local provider observation; not a remote delivery claim.
func localProviderProof(t *testing.T,s Service,f fixture,w fixtureWorker,fence uint64,now time.Time)SignedProviderObservation{
 t.Helper()
 c:=w.command(t,"fixture-effect","effect",fence,fence,0)
 _,err:=s.PrepareProviderEffect(w.Permit,c,now);must(t,err)
 e,raw,err:=s.ReserveProviderUpload(w.Permit,c,now);must(t,err)
 if digest(raw)!=e.PacketSHA256{t.Fatal("fixture packet mismatch")}
 media:="fixture://"+e.ID
 _,err=s.RecordProviderMedia(w.Permit,c,observerProof(t,f,e,media,"","media_verified",now),now);must(t,err)
 pending,err:=s.PrepareProviderPublish(w.Permit,c,now);must(t,err)
 return observerProof(t,f,pending,media,"fixture-event-"+pending.ID,"event_verified",now)
}
func TestProviderJournalRecovery(t *testing.T){
 f:=newFixture(t);id:=f.grant.Body.Message
 a,b:=newWorker(t,f,"provider-a"),newWorker(t,f,"provider-b")
 raw,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("provider journal synthetic")),f.now);must(t,err)
 path:=filepath.Join(t.TempDir(),"provider.sqlite");db,store:=openStore(t,path)
 svc:=Service{Store:store,Trust:f.trust}
 r,err:=svc.Submit(raw,"submit-1",f.now);checkState(t,r,err,core.Accepted,1)
 r,err=svc.ApplyWorker(a.Permit,a.command(t,"start","start",1,0,f.now.Add(5*time.Second).Unix()),f.now);checkState(t,r,err,core.Sending,2)
 ca:=a.command(t,"effect-a","effect",2,2,0)
 intent,err:=svc.PrepareProviderEffect(a.Permit,ca,f.now);must(t,err)
 reserved,got,err:=svc.ReserveProviderUpload(a.Permit,ca,f.now);must(t,err)
 if reserved.ID!=intent.ID||!bytes.Equal(got,raw){t.Fatal("effect binding")}
 must(t,db.Close());db,store=openStore(t,path);svc.Store=store
 after:=f.now.Add(5*time.Second)
 r,err=svc.ApplyWorker(b.Permit,b.command(t,"reclaim","reclaim",2,0,after.Add(30*time.Second).Unix()),after);checkState(t,r,err,core.Sending,3)
 cb:=b.command(t,"effect-b","effect",3,3,0)
 resumed,err:=svc.PrepareProviderEffect(b.Permit,cb,after);must(t,err)
 if resumed.ID!=reserved.ID||resumed.Stage!=core.EffectUploadUnknown{t.Fatal("lost reservation")}
 if _,_,err=svc.ReserveProviderUpload(b.Permit,cb,after);!errors.Is(err,core.ErrAmbiguous){t.Fatalf("duplicate upload %v",err)}
 media:="fixture://"+resumed.ID
 forged:=observerProof(t,f,resumed,media,"","media_verified",after);forged.Signature[0]^=1
 if _,err=svc.RecordProviderMedia(b.Permit,cb,forged,after);err==nil{t.Fatal("forged media accepted")}
 _,err=svc.RecordProviderMedia(b.Permit,cb,observerProof(t,f,resumed,media,"","media_verified",after),after);must(t,err)
 pending,err:=svc.PrepareProviderPublish(b.Permit,cb,after);must(t,err)
 again,err:=svc.PrepareProviderPublish(b.Permit,cb,after);must(t,err);if again!=pending{t.Fatal("unstable event ID")}
 proof:=observerProof(t,f,pending,media,"fixture-event-"+pending.ID,"event_verified",after)
 finish:=b.command(t,"sent","sent",3,3,0)
 bad:=proof;bad.Body.PacketSHA256=digest([]byte("changed"));bad.Signature,_=sign(f.observer,"provider-observation",bad.Body)
 if _,err=svc.AcceptProvider(b.Permit,finish,bad,after);err==nil{t.Fatal("wrong packet accepted")}
 if _,err=db.Exec("CREATE TRIGGER reject_provider_receipt BEFORE INSERT ON sm_receipts BEGIN SELECT RAISE(ABORT, 'fixture_abort'); END");err!=nil{t.Fatal(err)}
 if _,err=svc.AcceptProvider(b.Permit,finish,proof,after);err==nil{t.Fatal("partial acceptance")}
 observed,ok,err:=store.ReadFixtureEffect(id);must(t,err);if !ok||observed.Stage!=core.EffectPublishPending{t.Fatalf("partial effect %+v",observed)}
 _,ok,err=store.ReadBoundData(id,core.BoundProvider);must(t,err);if ok{t.Fatal("partial proof committed")}
 if _,err=db.Exec("DROP TRIGGER reject_provider_receipt");err!=nil{t.Fatal(err)}
 r,err=svc.AcceptProvider(b.Permit,finish,proof,after);checkState(t,r,err,core.Sent,4)
 againR,err:=svc.AcceptProvider(b.Permit,finish,proof,after);must(t,err);if againR!=r{t.Fatal("acceptance replay mismatch")}
 observed,ok,err=store.ReadFixtureEffect(id);must(t,err);if !ok||observed.Stage!=core.EffectAccepted||observed.RemoteID!=proof.Body.RemoteID{t.Fatal("acceptance not committed")}
 if _,err=svc.PrepareProviderPublish(b.Permit,cb,after);!errors.Is(err,core.ErrLease){t.Fatalf("released effect %v",err)}
}
