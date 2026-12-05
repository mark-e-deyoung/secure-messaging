package artifactintegration

import (
 "bytes"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

func TestStateDerivedInitialPreparation(t *testing.T){
 for _,mode:=range []string{"expired-owner","unknown-allocation","revoked-owner"}{t.Run(mode,func(t *testing.T){
  f:=newFixture(t);clock:=func()time.Time{return f.now}
  db,store:=openStore(t,filepath.Join(t.TempDir(),"initial.sqlite"))
  svc,issuer:=ingressRegistry(t,f,store,clock)
  raw,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("synthetic initial worker oracle")),f.now);must(t,err)
  rec,err:=svc.Submit(raw,"submit-initial",f.now);checkState(t,rec,err,core.Accepted,1)
  a,b:=newWorker(t,f,"initial-a"),newWorker(t,f,"initial-b")
  if _,err=svc.PrepareInitialNativeWork(a.Permit,b.Key,f.now);err==nil{t.Fatal("wrong worker key admitted")}
  rec,ok,err:=store.Read(f.grant.Body.Message);must(t,err)
  if !ok||rec.State!=core.Accepted||rec.Version!=1{t.Fatal("wrong key changed record")}
  plan,err:=svc.PrepareInitialNativeWork(a.Permit,a.Key,f.now);must(t,err)
  if !plan.Claimed||plan.Fence!=2||plan.Effect.Stage!=core.EffectIntent||plan.Effect.PacketSHA256!=digest(raw){t.Fatal("wrong derived initial intent")}
  again,err:=svc.PrepareInitialNativeWork(a.Permit,a.Key,f.now);must(t,err)
  if again.Claimed||again.Effect!=plan.Effect||again.Fence!=plan.Fence{t.Fatal("same owner recovery changed intent")}
  if _,err=svc.PrepareInitialNativeWork(b.Permit,b.Key,f.now);!errors.Is(err,core.ErrLease){t.Fatalf("competing live lease: %v",err)}
  want:=plan.Effect
  switch mode{
  case "expired-owner":
   f.now=f.now.Add(60*time.Second)
   if _,err=svc.PrepareInitialNativeWork(a.Permit,a.Key,f.now);!errors.Is(err,core.ErrLease){t.Fatalf("expired initial owner: %v",err)}
   if _,err=svc.PrepareInitialNativeWork(b.Permit,b.Key,f.now);!errors.Is(err,core.ErrLease){t.Fatalf("initial reclaim not yet admitted: %v",err)}
  case "unknown-allocation":
   cmd,err:=publicationCommand(a.Permit,a.Key,"effect",2,2,0);must(t,err)
   want,err=svc.ReserveProviderAllocation(a.Permit,cmd,f.now);must(t,err)
   if _,err=svc.PrepareInitialNativeWork(a.Permit,a.Key,f.now);!errors.Is(err,ErrPublicationHeld){t.Fatalf("unknown create: %v",err)}
  case "revoked-owner":
   gate:=*svc.Registry
   next:=gate.Snapshot.Body;next.Epoch=2;next.Revoked=[]string{"grant:"+a.Permit.Body.ID}
   gate.Snapshot=ingressSign(t,issuer,next);svc.Registry=&gate
   if _,err=svc.PrepareInitialNativeWork(a.Permit,a.Key,f.now);!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("revoked initial worker: %v",err)}
  }
  rec,ok,err=store.Read(f.grant.Body.Message);must(t,err)
  if !ok||rec.State!=core.Sending||rec.Version!=2{t.Fatal("refusal changed record")}
  journal,ok,err:=store.ReadFixtureEffect(rec.ID);must(t,err)
  if !ok||journal!=want{t.Fatal("refusal changed effect")}
  var leases,receipts int
  must(t,db.QueryRow("SELECT COUNT(*) FROM sm_worker_leases").Scan(&leases))
  must(t,db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts))
  if leases!=1||receipts!=2{t.Fatalf("refusal changed lease or receipt count: %d/%d",leases,receipts)}
 })}
}
