package artifactintegration

import (
 "bytes"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

func TestSignedCanonicalMediaAllocation(t *testing.T){
 f:=newFixture(t);w:=newWorker(t,f,"media-worker")
 packet,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("synthetic allocation")),f.now);must(t,err)
 _,store:=openStore(t,filepath.Join(t.TempDir(),"media.sqlite"))
 s:=Service{Store:store,Trust:f.trust}
 r,err:=s.Submit(packet,"submit-media",f.now);checkState(t,r,err,core.Accepted,1)
 r,err=s.ApplyWorker(w.Permit,w.command(t,"start-media","start",1,0,f.now.Add(30*time.Second).Unix()),f.now);checkState(t,r,err,core.Sending,2)
 c:=w.command(t,"effect-media","effect",2,2,0)
 _,err=s.PreparePreallocatedProviderEffect(w.Permit,c,f.now);must(t,err)
 e,err:=s.ReserveProviderAllocation(w.Permit,c,f.now);must(t,err)
 if raw,err:=s.EffectPacket(w.Permit,c,f.now);err==nil||raw!=nil{t.Fatal("generic packet bypass")}
 if _,err=s.ReserveProviderAllocation(w.Permit,c,f.now);!errors.Is(err,core.ErrAmbiguous){t.Fatalf("repeat unknown %v",err)}
 media:="mxc://fixture.invalid/media_1"
 o:=observerProof(t,f,e,media,"","allocation_verified",f.now)
 o.Body.AllocationExpiresMS=f.now.Add(20*time.Second).UnixMilli()
 o.Signature,err=sign(f.observer,"provider-observation",o.Body);must(t,err)
 forged:=o;forged.Signature=append([]byte(nil),o.Signature...);forged.Signature[0]^=1
 if _,err=s.RecordProviderAllocation(w.Permit,c,forged,f.now);err==nil{t.Fatal("forged allocation")}
 if _,raw,err:=s.RecoverPreallocatedProviderUpload(w.Permit,c,f.now);err==nil||raw!=nil{t.Fatal("bytes before allocation")}
 e,err=s.RecordProviderAllocation(w.Permit,c,o,f.now);must(t,err)
 got,raw,err:=s.RecoverPreallocatedProviderUpload(w.Permit,c,f.now);must(t,err)
 if got!=e||!bytes.Equal(raw,packet){t.Fatal("changed committed packet")}
 bad:=observerProof(t,f,e,"mxc://fixture.invalid/other","","media_verified",f.now)
 if _,err=s.RecordProviderMedia(w.Permit,c,bad,f.now);!errors.Is(err,core.ErrConflict){t.Fatalf("wrong readback %v",err)}
 ready,err:=s.RecordProviderMedia(w.Permit,c,observerProof(t,f,e,media,"","media_verified",f.now),f.now);must(t,err)
 if ready.Stage!=core.EffectMediaReady{t.Fatal("unverified stage")}
 pending,err:=s.PrepareProviderPublish(w.Permit,c,f.now);must(t,err)
 proof:=observerProof(t,f,pending,media,"fixture-event-"+pending.ID,"event_verified",f.now)
 r,err=s.AcceptProvider(w.Permit,w.command(t,"sent-media","sent",2,2,0),proof,f.now);checkState(t,r,err,core.Sent,3)
}
