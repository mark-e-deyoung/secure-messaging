package artifactintegration

import (
 "bytes"
 "crypto/ed25519"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

type fixtureWorker struct{ Permit SignedWorkerGrant; Key ed25519.PrivateKey }
func newWorker(t *testing.T,f fixture,name string)fixtureWorker{
 return newScopedWorker(t,f,name,digest([]byte("synthetic-local-provider")))
}
func newScopedWorker(t *testing.T,f fixture,name,scope string)fixtureWorker{
 t.Helper()
 pub,priv:=key(t)
 gd,err:=hashValue(f.grant);must(t,err)
 g:=WorkerGrant{ID:"permit-"+name,Message:f.grant.Body.Message,ArtifactGrantDigest:gd,ProviderScope:scope,Worker:name,SigningKey:pub,NotBefore:f.grant.Body.NotBefore,Expires:f.grant.Body.Expires}
 sig,err:=sign(f.authority,"worker-grant",g);must(t,err)
 return fixtureWorker{SignedWorkerGrant{g,sig},priv}
}
func(w fixtureWorker)command(t *testing.T,op,action string,expected,fence uint64,until int64)SignedWorkerCommand{
 t.Helper()
 hash,err:=hashValue(w.Permit);must(t,err)
 c:=WorkerCommand{PermitDigest:hash,Message:w.Permit.Body.Message,OpID:op,Action:action,Expected:expected,Fence:fence,Until:until}
 sig,err:=sign(w.Key,"worker-command",c);must(t,err)
 return SignedWorkerCommand{c,sig}
}
func TestWorkerDelegationAndFencing(t *testing.T){
 f:=newFixture(t);id:=f.grant.Body.Message
 a,b:=newWorker(t,f,"worker-a"),newWorker(t,f,"worker-b")
 raw,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("synthetic lease payload")),f.now);must(t,err)
 path:=filepath.Join(t.TempDir(),"worker.sqlite")
 db,store:=openStore(t,path)
 svc:=Service{Store:store,Trust:f.trust}
 r,err:=svc.Submit(raw,"submit-1",f.now);checkState(t,r,err,core.Accepted,1)
 claim:=a.command(t,"claim-a","start",1,0,f.now.Add(10*time.Second).Unix())
 forged:=claim;forged.Signature=append([]byte(nil),claim.Signature...);forged.Signature[0]^=1
 if _,err=svc.ApplyWorker(a.Permit,forged,f.now);err==nil{t.Fatal("forged worker accepted")}
 if _,err=svc.ApplyWorker(b.Permit,claim,f.now);err==nil{t.Fatal("cross-permit command accepted")}
 if _,err=svc.ApplyWorker(a.Permit,a.command(t,"overlong","start",1,0,f.now.Add(61*time.Second).Unix()),f.now);err==nil{t.Fatal("overlong lease accepted")}
 if _,err=(core.Engine{Store:store}).Apply(workerPrincipal,core.Command{ID:id,OpID:"bare-start",Action:"start",Expected:1});!errors.Is(err,core.ErrDenied){t.Fatalf("bare worker %v",err)}
 r,err=svc.ApplyWorker(a.Permit,claim,f.now);checkState(t,r,err,core.Sending,2)
 replay,err:=svc.ApplyWorker(a.Permit,claim,f.now);if err!=nil||replay!=r{t.Fatalf("claim replay %+v %v",replay,err)}
 if _,err=svc.ApplyWorker(b.Permit,b.command(t,"claim-a","reclaim",2,0,f.now.Add(20*time.Second).Unix()),f.now);err==nil{t.Fatal("operation ID rebound")}
 if _,err=svc.ApplyWorker(b.Permit,b.command(t,"early","reclaim",2,0,f.now.Add(20*time.Second).Unix()),f.now);!errors.Is(err,core.ErrLease){t.Fatalf("early reclaim %v",err)}
 effect:=a.command(t,"effect-a","effect",2,2,0)
 got,err:=svc.EffectPacket(a.Permit,effect,f.now);must(t,err);if !bytes.Equal(got,raw){t.Fatal("wrong sealed bytes")}
 if _,err=svc.EffectPacket(b.Permit,b.command(t,"bad-owner","effect",2,2,0),f.now);!errors.Is(err,core.ErrLease){t.Fatalf("wrong lease owner %v",err)}
 must(t,db.Close())
 _,store=openStore(t,path);svc.Store=store
 after:=f.now.Add(10*time.Second)
 if _,err=svc.EffectPacket(a.Permit,effect,after);!errors.Is(err,core.ErrLease){t.Fatalf("expired effect %v",err)}
 reclaim:=b.command(t,"reclaim-b","reclaim",2,0,after.Add(30*time.Second).Unix())
 r,err=svc.ApplyWorker(b.Permit,reclaim,after);checkState(t,r,err,core.Sending,3)
 if _,err=svc.ApplyWorker(a.Permit,a.command(t,"stale-finish","sent",2,2,0),after);err==nil{t.Fatal("stale worker completed")}
 effectB:=b.command(t,"effect-b","effect",3,3,0)
 if _,err=svc.EffectPacket(b.Permit,effectB,after);err!=nil{t.Fatal(err)}
 revoked:=svc;revoked.Trust.RevokedGrants=map[string]bool{b.Permit.Body.ID:true}
 if _,err=revoked.EffectPacket(b.Permit,effectB,after);err==nil{t.Fatal("revoked worker accessed artifact")}
 observedEffect:=localProviderProof(t,svc,f,b,3,after)
 if _,err=revoked.AcceptProvider(b.Permit,b.command(t,"revoked-finish","sent",3,3,0),observedEffect,after);err==nil{t.Fatal("revoked worker advanced state")}
 finish:=b.command(t,"finish-b","sent",3,3,0)
 if _,err=svc.ApplyWorker(b.Permit,finish,after);err==nil{t.Fatal("unobserved worker completion")}
 r,err=svc.AcceptProvider(b.Permit,finish,observedEffect,after);checkState(t,r,err,core.Sent,4)
 replay,err=svc.AcceptProvider(b.Permit,finish,observedEffect,after);if err!=nil||replay!=r{t.Fatalf("finish replay %+v %v",replay,err)}
 if _,err=svc.EffectPacket(b.Permit,effectB,after);!errors.Is(err,core.ErrLease){t.Fatalf("released lease usable %v",err)}
 _,proof,err:=Receive(f.trust,raw,f.identity,f.recipient,after);must(t,err)
 r,err=svc.Ack(id,"ack",4,proof,after);checkState(t,r,err,core.Acked,5)
 r,err=svc.Complete(id,"complete",5,after);checkState(t,r,err,core.Completed,6)
}
