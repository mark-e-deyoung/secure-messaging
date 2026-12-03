package artifactintegration

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "database/sql"
 "encoding/json"
 "errors"
 "io"
 "net/url"
 "os"
 "path/filepath"
 "testing"
 "time"

 "filippo.io/age"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 _ "github.com/mattn/go-sqlite3"
)

type fixture struct {
 trust Trust
 grant SignedGrant
 authority,qualifier,sender,recipient,observer ed25519.PrivateKey
 identity *age.HybridIdentity
 now time.Time
}
func must(t *testing.T,err error){t.Helper();if err!=nil{t.Fatal(err)}}
func key(t *testing.T)(ed25519.PublicKey,ed25519.PrivateKey){t.Helper();p,k,err:=ed25519.GenerateKey(rand.Reader);must(t,err);return p,k}
func newFixture(t *testing.T)fixture{
 t.Helper()
 authority,authKey:=key(t)
 qualifier,qualKey:=key(t)
 observer,observerKey:=key(t)
 sender,senderKey:=key(t)
 recipient,recipientKey:=key(t)
 identity,err:=age.GenerateHybridIdentity();must(t,err)
 now:=time.Now().UTC().Truncate(time.Second)
 req:=policy.Request{Profile:policy.Confidential,Provider:fixtureProvider,Configuration:fixtureConfiguration,Recipient:recipientPrincipal.ID}
 g:=Grant{ID:"fixture-grant",Message:"artifact-fixture",Sender:senderPrincipal.ID,Recipient:recipientPrincipal.ID,
  SenderSigning:digest(sender),RecipientSigning:digest(recipient),EncryptionRecipient:digest([]byte(identity.Recipient().String())),
  NotBefore:now.Add(-time.Second).Unix(),Expires:now.Add(8*time.Minute).Unix(),MaxBytes:maxPlain,Request:req}
 grantSig,err:=sign(authKey,"grant",g);must(t,err)
 // A fixture authority issues scoped evidence for this exact configuration,
 // not for any other Matrix provider or production security profile.
 e:=policy.Evidence{Provider:req.Provider,Configuration:req.Configuration,Recipient:req.Recipient,QualificationID:"fixture-evidence",
  NotBefore:now.Add(-time.Second),Expires:now.Add(8*time.Minute),
  Capabilities:map[policy.Capability]bool{policy.AuthenticatedPeer:true,policy.VerifiedDevice:true,policy.E2EE:true,policy.ProtectedArtifact:true,policy.CiphertextPersistence:true,policy.AuthenticatedReceipt:true}}
 es,err:=sign(qualKey,"evidence",e);must(t,err)
 trust:=Trust{Authority:authority,Qualifier:qualifier,Observer:observer,Sender:sender,Recipient:recipient,AgeRecipient:identity.Recipient().String(),Evidence:SignedEvidence{e,es}}
 return fixture{trust,SignedGrant{g,grantSig},authKey,qualKey,senderKey,recipientKey,observerKey,identity,now}
}
func openStore(t *testing.T,path string)(*sql.DB,*core.SQLite){
 t.Helper()
 u:=url.URL{Scheme:"file",Path:filepath.ToSlash(path)}
 q:=u.Query();q.Set("_busy_timeout","15000");q.Set("_journal_mode","WAL");q.Set("_synchronous","FULL");q.Set("_txlock","immediate");u.RawQuery=q.Encode()
 db,err:=sql.Open("sqlite3",u.String());must(t,err);t.Cleanup(func(){db.Close()})
 db.SetMaxOpenConns(2)
 s,err:=core.NewSQLite(db);must(t,err);return db,s
}
func checkState(t *testing.T,r core.Record,err error,want core.State,v uint64){
 t.Helper();must(t,err);if r.State!=want||r.Version!=v{t.Fatalf("state %+v, want %s/%d",r,want,v)}
}
type forbiddenReader struct { read bool }
func (r *forbiddenReader)Read([]byte)(int,error){r.read=true;return 0,io.EOF}
func TestAdmissionFailsBeforeReading(t *testing.T){
 f:=newFixture(t)
 denied:=func(tr Trust,g SignedGrant,key ed25519.PrivateKey,now time.Time){
  t.Helper();r:=new(forbiddenReader)
  if _,err:=Seal(tr,g,key,r,now);err==nil||r.read{t.Fatalf("authorization failed open: %v read=%v",err,r.read)}
 }
 denied(f.trust,f.grant,f.sender,f.now.Add(9*time.Minute))
 bad:=f.grant;bad.Body.Recipient="other";denied(f.trust,bad,f.sender,f.now)
 bad=f.grant;bad.Body.Request.RequireForwardSecrecy=true
 bad.Signature,_=sign(f.authority,"grant",bad.Body);denied(f.trust,bad,f.sender,f.now)
 revoked:=f.trust;revoked.RevokedGrants=map[string]bool{f.grant.Body.ID:true};denied(revoked,f.grant,f.sender,f.now)
 revoked=f.trust;revoked.RevokedQualifications=map[string]bool{f.trust.Evidence.Body.QualificationID:true};denied(revoked,f.grant,f.sender,f.now)
 forged:=f.trust;forged.Evidence.Signature=append([]byte(nil),forged.Evidence.Signature...);forged.Evidence.Signature[0]^=1;denied(forged,f.grant,f.sender,f.now)
 missing:=f.trust;caps:=map[policy.Capability]bool{};for k,v:=range missing.Evidence.Body.Capabilities{caps[k]=v};delete(caps,policy.AuthenticatedReceipt);missing.Evidence.Body.Capabilities=caps
 missing.Evidence.Signature,_=sign(f.qualifier,"evidence",missing.Evidence.Body);denied(missing,f.grant,f.sender,f.now)
 denied(f.trust,f.grant,f.recipient,f.now)
 other,err:=age.GenerateHybridIdentity();must(t,err)
 mismatch:=f.trust;mismatch.AgeRecipient=other.Recipient().String();denied(mismatch,f.grant,f.sender,f.now)
 if _,err=Seal(f.trust,f.grant,f.sender,bytes.NewReader(make([]byte,maxPlain+1)),f.now);err==nil{t.Fatal("oversize accepted")}
}
func TestSealedArtifactDurableLifecycle(t *testing.T){
 f:=newFixture(t)
 plain:=bytes.Repeat([]byte("synthetic-confidential-artifact-marker\n"),5000)
 raw,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader(plain),f.now);must(t,err)
 if bytes.Contains(raw,plain[:39]){t.Fatal("plaintext marker in sealed packet")}
 id:=f.grant.Body.Message
 dir:=t.TempDir();path:=filepath.Join(dir,"fixture.sqlite")
 db,s:=openStore(t,path)
 svc:=Service{Store:s,Trust:f.trust}
 r,err:=svc.Submit(raw,"submit-1",f.now);checkState(t,r,err,core.Accepted,1)
 r,err=svc.Submit(raw,"submit-1",f.now);checkState(t,r,err,core.Accepted,1)
 changed,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("different synthetic payload")),f.now);must(t,err)
 if _,err=svc.Submit(changed,"submit-1",f.now);!errors.Is(err,core.ErrConflict){t.Fatalf("changed replay: %v",err)}
 w:=newWorker(t,f,"worker-local")
 claim:=w.command(t,"start","start",1,0,f.now.Add(60*time.Second).Unix())
 if _,err=svc.ApplyWorker(w.Permit,claim,f.now.Add(9*time.Minute));err==nil{t.Fatal("expired retry accepted")}
 r,err=svc.ApplyWorker(w.Permit,claim,f.now);checkState(t,r,err,core.Sending,2)
 sealed,err:=svc.EffectPacket(w.Permit,w.command(t,"effect","effect",2,2,0),f.now);must(t,err);if !bytes.Equal(sealed,raw){t.Fatal("leased bytes mismatch")}
 observedEffect:=localProviderProof(t,svc,f,w,2,f.now)
 r,err=svc.AcceptProvider(w.Permit,w.command(t,"sent","sent",2,2,0),observedEffect,f.now);checkState(t,r,err,core.Sent,3)
 if _,err=(core.Engine{Store:s}).Apply(recipientPrincipal,core.Command{ID:id,OpID:"bare-ack",Action:"ack",Expected:3});!errors.Is(err,core.ErrDenied){t.Fatalf("bare ack: %v",err)}
 stored,err:=svc.stored(id,f.now);must(t,err)
 decoded,proof,err:=Receive(f.trust,stored,f.identity,f.recipient,f.now);must(t,err)
 if !bytes.Equal(decoded,plain){t.Fatal("plaintext roundtrip mismatch")}
 wrong,err:=age.GenerateHybridIdentity();must(t,err)
 if _,_,err=Receive(f.trust,stored,wrong,f.recipient,f.now);err==nil{t.Fatal("wrong decryption identity accepted")}
 var packet Packet;must(t,decode(stored,&packet));packet.Ciphertext[0]^=1
 tampered,err:=canonical(packet);must(t,err)
 if _,_,err=Receive(f.trust,tampered,f.identity,f.recipient,f.now);err==nil{t.Fatal("tampered ciphertext accepted")}
 var ack SignedReceipt;must(t,decode(proof,&ack));ack.Signature[0]^=1
 forged,err:=canonical(ack);must(t,err)
 if _,err=svc.Ack(id,"ack",3,forged,f.now);err==nil{t.Fatal("forged receipt accepted")}
 r,err=svc.Ack(id,"ack",3,proof,f.now);checkState(t,r,err,core.Acked,4)
 r,err=svc.Complete(id,"complete",4,f.now);checkState(t,r,err,core.Completed,5)
 // Observe database and WAL files while open. This checks only this synthetic
 // plaintext marker, not metadata confidentiality, RAM, swap or crash dumps.
 for _,name:=range []string{path,path+"-wal"}{
  b,e:=os.ReadFile(name);if errors.Is(e,os.ErrNotExist){continue};must(t,e)
  if bytes.Contains(b,plain[:39]){t.Fatal("plaintext marker persisted")}
 }
 must(t,db.Close())
 _,reopened:=openStore(t,path);svc.Store=reopened
 r,ok,err:=reopened.Read(id);must(t,err);if !ok||r.State!=core.Completed||r.Version!=5{t.Fatalf("reopened %+v",r)}
 r,err=svc.Submit(raw,"submit-1",f.now);checkState(t,r,err,core.Accepted,1)
 r,err=svc.Ack(id,"ack",3,proof,f.now);checkState(t,r,err,core.Acked,4)
 retained,err:=svc.stored(id,f.now);must(t,err);if !bytes.Equal(retained,raw){t.Fatal("sealed bytes changed")}
 if out:=os.Getenv("SM_ARTIFACT_OUT");out!=""{
  must(t,os.MkdirAll(out,0700))
  must(t,os.WriteFile(filepath.Join(out,"synthetic-sealed-packet.json"),raw,0600))
  must(t,os.WriteFile(filepath.Join(out,"synthetic-verified-receipt.json"),proof,0600))
  b,err:=json.MarshalIndent(map[string]any{"profile":"fixture-only","state":"completed","ciphertext_packet_sha256":digest(raw),"plaintext_bytes":len(plain),"packet_bytes":len(raw),"receipt_verified":true,"plaintext_marker_in_database":false},"","  ");must(t,err)
  must(t,os.WriteFile(filepath.Join(out,"summary.json"),b,0600))
 }
}
