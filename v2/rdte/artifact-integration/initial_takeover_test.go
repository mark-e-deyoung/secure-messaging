package artifactintegration

import (
 "bytes"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Local correctness DOE: the provider responses here are synthetic signed
// observations. Actual native custody/content interruption is a separate cell.
func TestInitialTakeoverMatrix(t *testing.T){
 for _,stage:=range []string{"intent","reserved","ready","unknown","expired-reservation","pending","stale-expected"}{t.Run(stage,func(t *testing.T){
  f:=newFixture(t);clock:=func()time.Time{return f.now}
  path:=filepath.Join(t.TempDir(),"takeover.sqlite")
  db,store:=openStore(t,path)
  svc,_:=ingressRegistry(t,f,store,clock)
  packet,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("synthetic initial takeover oracle")),f.now);must(t,err)
  rec,err:=svc.Submit(packet,"submit-takeover",f.now);checkState(t,rec,err,core.Accepted,1)
  a,b:=newWorker(t,f,"takeover-a"),newWorker(t,f,"takeover-b")
  other:=newScopedWorker(t,f,"takeover-other",digest([]byte("wrong-provider")))
  plan,err:=svc.PrepareInitialNativeWork(a.Permit,a.Key,f.now);must(t,err)
  initial:=plan.Effect
  if initial.Stage!=core.EffectIntent||plan.Fence!=2{t.Fatal("intent missing")}
  if _,err=svc.RecoverInitialNativeWork(b.Permit,b.Key,f.now);!errors.Is(err,core.ErrLease){t.Fatalf("live takeover %v",err)}
  cmd,err:=publicationCommand(a.Permit,a.Key,"effect",2,2,0);must(t,err)
  expected:=initial
  if stage!="intent"{
   unknown,err:=svc.ReserveProviderAllocation(a.Permit,cmd,f.now);must(t,err)
   expected=unknown
   if stage!="unknown"&&stage!="stale-expected"{
    proof:=observerProof(t,f,unknown,"mxc://fixture.invalid/syntheticmedia","","allocation_verified",f.now)
    proof.Body.AllocationExpiresMS=f.now.Add(180*time.Second).UnixMilli()
    if stage=="expired-reservation"{proof.Body.AllocationExpiresMS=f.now.Add(20*time.Second).UnixMilli()}
    proof.Signature,err=sign(f.observer,"provider-observation",proof.Body);must(t,err)
    expected,err=svc.RecordProviderAllocation(a.Permit,cmd,proof,f.now);must(t,err)
    if stage=="ready"||stage=="pending"{
     expected,err=svc.RecordProviderMedia(a.Permit,cmd,observerProof(t,f,expected,expected.Media,"","media_verified",f.now),f.now);must(t,err)
     if stage=="pending"{
      expected,err=svc.StageEncryptedProviderPublish(a.Permit,cmd,[]byte("synthetic opaque local wire oracle"),f.now);must(t,err)
     }
    }
   }
  }
  must(t,db.Close());db,store=openStore(t,path);svc.Store=store
  f.now=f.now.Add(60*time.Second)
  if _,err=svc.RecoverInitialNativeWork(other.Permit,other.Key,f.now);!errors.Is(err,ErrPublicationHeld){t.Fatalf("wrong scope %v",err)}
  if stage=="stale-expected"{
   // Use a previously valid intent as the expected effect after an
   // independent old-owner allocation transition. Reclaim must compare
   // the exact journal inside the writer transaction, not trust the view.
   claim,err:=publicationCommand(b.Permit,b.Key,"reclaim",2,0,f.now.Add(30*time.Second).Unix());must(t,err)
   owner,raw,err:=svc.authorizeWorker(b.Permit,claim,f.now);must(t,err)
   guarded,err:=svc.guardedStore(raw,&b.Permit.Body,f.now);must(t,err)
   c:=claim.Body;command:=core.Command{ID:c.Message,OpID:c.OpID,Action:c.Action,Expected:c.Expected}
   bound,err:=guarded.BindFixtureInitialReclaim(command,core.LeaseRequest{Owner:owner,Until:c.Until},f.now,initial);must(t,err)
   if _,err=(core.Engine{Store:bound}).Apply(workerPrincipal,command);!errors.Is(err,core.ErrEffect){t.Fatalf("stale expected journal %v",err)}
  }
  recovered,err:=svc.RecoverInitialNativeWork(b.Permit,b.Key,f.now)
  positive:=stage=="intent"||stage=="reserved"||stage=="ready"
  version:=uint64(2);receiptCount:=2
  if positive{
   must(t,err)
   if !recovered.Claimed||recovered.Fence!=3||recovered.Effect!=expected{t.Fatal("takeover altered effect")}
   again,err:=svc.RecoverInitialNativeWork(b.Permit,b.Key,f.now);must(t,err)
   if again.Claimed||again.Fence!=3||again.Effect!=expected{t.Fatal("takeover replay changed fence")}
   if _,err=svc.PrepareEncryptedPreallocatedProviderEffect(a.Permit,cmd,f.now);!errors.Is(err,core.ErrLease){t.Fatalf("old fence accepted %v",err)}
   if stage=="reserved"{
    current,err:=publicationCommand(b.Permit,b.Key,"effect",3,3,0);must(t,err)
    e,raw,err:=svc.RecoverPreallocatedProviderUpload(b.Permit,current,f.now);must(t,err)
    if e!=expected||!bytes.Equal(raw,packet){t.Fatal("takeover changed reserved packet")}
   }
   version=3;receiptCount=3
  }else if !errors.Is(err,ErrPublicationHeld){t.Fatalf("unsafe stage not held %v",err)}
  r,ok,err:=store.Read(f.grant.Body.Message);must(t,err)
  if !ok||r.State!=core.Sending||r.Version!=version{t.Fatal("unexpected canonical version")}
  e,ok,err:=store.ReadFixtureEffect(r.ID);must(t,err)
  if !ok||e!=expected{t.Fatal("takeover mutated immutable effect")}
  var leases,receipts int
  must(t,db.QueryRow("SELECT COUNT(*) FROM sm_worker_leases").Scan(&leases))
  must(t,db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts))
  if leases!=1||receipts!=receiptCount{t.Fatal("unexpected lease/receipt count")}
  t.Logf("stage=%s reclaimed=%t final_version=%d",stage,positive,version)
 })}
}

func TestInitialTakeoverDeadlineCommit(t *testing.T){
 f:=newFixture(t);clock:=func()time.Time{return f.now}
 db,store:=openStore(t,filepath.Join(t.TempDir(),"deadline.sqlite"))
 svc,_:=ingressRegistry(t,f,store,clock)
 packet,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("synthetic commit deadline oracle")),f.now);must(t,err)
 rec,err:=svc.Submit(packet,"submit-deadline",f.now);checkState(t,rec,err,core.Accepted,1)
 a,b:=newWorker(t,f,"deadline-a"),newWorker(t,f,"deadline-b")
 _,err=svc.PrepareInitialNativeWork(a.Permit,a.Key,f.now);must(t,err)
 cmd,err:=publicationCommand(a.Permit,a.Key,"effect",2,2,0);must(t,err)
 unknown,err:=svc.ReserveProviderAllocation(a.Permit,cmd,f.now);must(t,err)
 proof:=observerProof(t,f,unknown,"mxc://fixture.invalid/deadlinemedia","","allocation_verified",f.now)
 proof.Body.AllocationExpiresMS=f.now.Add(61*time.Second).UnixMilli()
 proof.Signature,err=sign(f.observer,"provider-observation",proof.Body);must(t,err)
 reserved,err:=svc.RecordProviderAllocation(a.Permit,cmd,proof,f.now);must(t,err)
 f.now=f.now.Add(60*time.Second)
 claim,err:=publicationCommand(b.Permit,b.Key,"reclaim",2,0,f.now.Add(30*time.Second).Unix());must(t,err)
 owner,_,err:=svc.authorizeWorker(b.Permit,claim,f.now);must(t,err)
 // A controlled trusted clock advances only during the canonical
 // transaction. The reservation expires between admission and commit.
 guard,err:=svc.Registry.Verifier.Authorize(svc.Registry.Snapshot,[]string{"grant:"+b.Permit.Body.ID,"provider:"+b.Permit.Body.ProviderScope},clock);must(t,err)
 calls:=0
 guard.Clock=func()time.Time{calls++;if calls==1{return f.now};return f.now.Add(time.Second)}
 guarded,err:=store.WithFixtureTrust(guard);must(t,err)
 c:=claim.Body;command:=core.Command{ID:c.Message,OpID:c.OpID,Action:c.Action,Expected:c.Expected}
 bound,err:=guarded.BindFixtureInitialReclaim(command,core.LeaseRequest{Owner:owner,Until:c.Until},f.now,reserved);must(t,err)
 if _,err=(core.Engine{Store:bound}).Apply(workerPrincipal,command);!errors.Is(err,core.ErrEffect)||calls<2{t.Fatalf("expiry commit guard %v calls=%d",err,calls)}
 r,ok,err:=store.Read(c.Message);must(t,err)
 if !ok||r.State!=core.Sending||r.Version!=2{t.Fatal("expired commit changed record")}
 e,ok,err:=store.ReadFixtureEffect(r.ID);must(t,err)
 if !ok||e!=reserved{t.Fatal("expired commit changed journal")}
 var receipts int
 must(t,db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts))
 if receipts!=2{t.Fatal("expired commit created receipt")}
 t.Log("actual SQLite transaction rolled back when reservation expired at final trusted-clock check")
}
