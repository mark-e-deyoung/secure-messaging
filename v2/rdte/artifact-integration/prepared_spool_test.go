package artifactintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/tls"
 "database/sql"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "sync/atomic"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

func openPreparedFixture(t *testing.T,path string,create bool)(*sql.DB,*PreparedSpool){
 t.Helper()
 if create{
  f,err:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_RDWR,0600);must(t,err);must(t,f.Close())
 }
 info,err:=os.Lstat(path);must(t,err)
 if !info.Mode().IsRegular()||info.Mode().Perm()&0077!=0{t.Fatal("prepared store not private regular file")}
 u:=url.URL{Scheme:"file",Path:filepath.ToSlash(path)}
 q:=u.Query();q.Set("mode","rw");q.Set("_busy_timeout","15000");q.Set("_journal_mode","WAL");q.Set("_synchronous","FULL");q.Set("_txlock","immediate");u.RawQuery=q.Encode()
 db,err:=sql.Open("sqlite3",u.String());must(t,err);db.SetMaxOpenConns(1)
 t.Cleanup(func(){db.Close()})
 s,err:=NewPreparedSpool(db);must(t,err)
 return db,s
}
func fixturePreparedScope(f fixture,h ingressHarness)PreparedScope{
 return PreparedScope{Request:ingressRequest(f,"submit","submit-1"),Origin:h.Server.URL,ServerPin:digest(h.Server.Certificate().Raw),PeerPin:h.Peer}
}
func TestPreparedSpoolImmutable(t *testing.T){
 f:=newFixture(t)
 scope:=PreparedScope{Request:ingressRequest(f,"submit","submit-1"),Origin:"https://127.0.0.1:18443",ServerPin:digest([]byte("fixture-server")),PeerPin:digest([]byte("fixture-peer"))}
 plain:=[]byte("synthetic-immutable-prepared-marker-2026")
 raw,err:=PrepareArtifact(f.trust,f.grant,f.sender,bytes.NewReader(plain),f.now);must(t,err)
 changed,err:=PrepareArtifact(f.trust,f.grant,f.sender,bytes.NewReader(plain),f.now);must(t,err)
 if bytes.Equal(raw,changed){t.Fatal("independent seal unexpectedly identical")}
 path:=filepath.Join(t.TempDir(),"prepared.sqlite")
 db,s:=openPreparedFixture(t,path,true)
 db2,s2:=openPreparedFixture(t,path,false)
 // Independent DB handles contend for exactly the same durable intent.
 start:=make(chan struct{});done:=make(chan error,8)
 for i:=0;i<8;i++{
  slot:=s;if i%2!=0{slot=s2}
  go func(){<-start;done<-slot.Save(scope,f.trust,f.grant,raw,f.now)}()
 }
 close(start)
 for i:=0;i<8;i++{must(t,<-done)}
 var n int
 must(t,db.QueryRow("SELECT COUNT(*) FROM sm_prepared_v1").Scan(&n));if n!=1{t.Fatal("duplicate custody record")}
 if err=s.Save(scope,f.trust,f.grant,changed,f.now);!errors.Is(err,ErrPreparedConflict){t.Fatalf("reseal changed intent: %v",err)}
 wrong:=scope;wrong.Request.OperationID="other-op"
 if err=s2.Save(wrong,f.trust,f.grant,raw,f.now);!errors.Is(err,ErrPreparedConflict){t.Fatalf("operation replaced: %v",err)}
 wrong=scope;wrong.ServerPin=digest([]byte("wrong-server"))
 if p,err:=s.Load(wrong,f.trust,f.grant,f.now);!errors.Is(err,ErrPreparedConflict)||p!=nil{t.Fatal("wrong pin loaded")}
 wrong=scope;wrong.Request.RecipientRef="other-ref"
 if p,err:=s.Load(wrong,f.trust,f.grant,f.now);!errors.Is(err,ErrPreparedConflict)||p!=nil{t.Fatal("wrong recipient loaded")}
 wrong=scope;wrong.Origin="https://example.invalid"
 if p,err:=s.Load(wrong,f.trust,f.grant,f.now);err==nil||p!=nil{t.Fatal("nonfixture endpoint loaded")}
 if p,err:=s.Load(scope,f.trust,f.grant,f.now.Add(9*time.Minute));err==nil||p!=nil{t.Fatal("expired grant loaded")}
 revoked:=f.trust;revoked.RevokedGrants=map[string]bool{f.grant.Body.ID:true}
 if p,err:=s.Load(scope,revoked,f.grant,f.now);err==nil||p!=nil{t.Fatal("revoked grant loaded")}
 must(t,db2.Close());must(t,db.Close())
 db,s=openPreparedFixture(t,path,false)
 p,err:=s.Load(scope,f.trust,f.grant,f.now);must(t,err)
 if !bytes.Equal(p,raw){t.Fatal("reopen changed packet")}
 // Physical bytes checked for this synthetic marker/key only. No
 // whole-database encryption or general memory/OS leakage claim.
 for _,name:=range []string{path,path+"-wal"}{
  b,err:=os.ReadFile(name)
  if os.IsNotExist(err){continue};must(t,err)
  if bytes.Contains(b,plain)||bytes.Contains(b,f.sender)||bytes.Contains(b,[]byte(f.identity.String())){t.Fatal("plaintext or secret fixture key in spool")}
 }
 // Independent corruption control on disposable DB, no production mutate API.
 _,err=db.Exec("UPDATE sm_prepared_v1 SET packet=? WHERE correlation=?",changed,scope.Request.CorrelationID);must(t,err)
 if p,err:=s.Load(scope,f.trust,f.grant,f.now);err==nil||p!=nil{t.Fatal("digest corruption loaded")}
 t.Log("eight concurrent exact saves, one immutable row, scope/reseal/expiry/revocation/corruption refusal and exact reopen PASS")
}

// Only synthetic trusted configuration and TLS client custody are supplied.
// No packet, original plaintext, sender signing key or recipient decrypt key
// travels over stdin. The child actually reopens the independent spool.
type preparedChildInput struct{
 Path string
 Scope PreparedScope
 Trust Trust
 Grant SignedGrant
 Now time.Time
 ServerDER []byte
 ClientChain [][]byte
 ClientKey ed25519.PrivateKey
 Mode string
 Result string
}
func TestPreparedDispatchChild(t *testing.T){
 if os.Getenv("SM_PREPARED_CHILD")!="1"{t.Skip("subprocess only")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024+1));must(t,err)
 if len(raw)>64*1024{t.Fatal("oversized fixture handoff")}
 var in preparedChildInput;must(t,json.Unmarshal(raw,&in))
 if len(in.ClientKey)!=ed25519.PrivateKeySize||len(in.ClientChain)==0{t.Fatal("invalid fixture custody")}
 _,spool:=openPreparedFixture(t,in.Path,false)
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 if in.Mode=="before"{
  if p,err:=spool.Load(in.Scope,in.Trust,in.Grant,in.Now);err!=nil||len(p)==0{t.Fatal("pre-dispatch custody not recovered")}
  os.Exit(73)
 }
 result,err:=DispatchPrepared(ctx,spool,in.Scope,in.Trust,in.Grant,in.Now,in.ServerDER,tls.Certificate{Certificate:in.ClientChain,PrivateKey:in.ClientKey})
 if in.Mode=="revoked"{
  if !errors.Is(err,ErrSubmissionRefused){t.Fatalf("expected current ingress refusal: %v",err)}
  os.Exit(75)
 }
 must(t,err)
 if result.State!=core.Accepted||result.Version!=1{t.Fatal("not a canonical accepted receipt")}
 if in.Mode=="after"{os.Exit(74)} // actual remote commit, no local result
 if in.Mode!="replay"{t.Fatal("invalid test mode")}
 out,err:=canonical(result);must(t,err);must(t,os.WriteFile(in.Result,out,0600))
 os.Exit(76)
}
func preparedChildConfig(t *testing.T,f fixture,h ingressHarness,path string)preparedChildInput{
 t.Helper()
 tr,ok:=h.Client.Transport.(*http.Transport);if !ok{t.Fatal("fixture transport absent")}
 cert:=tr.TLSClientConfig.Certificates[0]
 key,ok:=cert.PrivateKey.(ed25519.PrivateKey);if !ok{t.Fatal("fixture client key absent")}
 if bytes.Equal(key,f.sender)||bytes.Equal(key,f.recipient)||bytes.Equal(key,f.observer){t.Fatal("role key overlap")}
 return preparedChildInput{Path:path,Scope:fixturePreparedScope(f,h),Trust:f.trust,Grant:f.grant,Now:f.now,ServerDER:h.Server.Certificate().Raw,ClientChain:cert.Certificate,ClientKey:key}
}
func runPreparedChild(t *testing.T,ctx context.Context,in preparedChildInput,mode string,want int)IngressResult{
 t.Helper()
 in.Mode=mode;in.Result=filepath.Join(t.TempDir(),"accepted.json")
 raw,err:=canonical(in);must(t,err)
 if len(raw)>64*1024{t.Fatal("fixture handoff too large")}
 child:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestPreparedDispatchChild$","-test.timeout=30s")
 child.Stdin=bytes.NewReader(raw)
 for _,v:=range os.Environ(){if !strings.HasPrefix(v,"SM_MATRIX_")&&!strings.HasPrefix(v,"SM_PREPARED_CHILD=")&&!strings.HasPrefix(v,"SM_ARTIFACT_OUT="){child.Env=append(child.Env,v)}}
 child.Env=append(child.Env,"SM_PREPARED_CHILD=1")
 output,err:=child.CombinedOutput()
 var exit *exec.ExitError
 if !errors.As(err,&exit)||exit.ExitCode()!=want{t.Fatalf("prepared child boundary %s exit=%v output-bytes=%d",mode,err,len(output))}
 if mode!="replay"{
  if _,err=os.Stat(in.Result);!os.IsNotExist(err){t.Fatal("interrupted or denied process emitted receipt")}
  return IngressResult{}
 }
 out,err:=os.ReadFile(in.Result);must(t,err)
 var result IngressResult;must(t,json.Unmarshal(out,&result))
 if result.CorrelationID!=in.Scope.Request.CorrelationID||result.State!=core.Accepted||result.Version!=1||!result.PolicySatisfied{t.Fatal("restart receipt mismatch")}
 return result
}
func exercisePreparedRestart(t *testing.T,ctx context.Context,f fixture,h ingressHarness,raw []byte,store *core.SQLite)preparedChildInput{
 t.Helper()
 path:=filepath.Join(t.TempDir(),"consumer-custody.sqlite")
 db,spool:=openPreparedFixture(t,path,true)
 in:=preparedChildConfig(t,f,h,path)
 must(t,spool.Save(in.Scope,f.trust,f.grant,raw,f.now))
 must(t,db.Close())
 runPreparedChild(t,ctx,in,"before",73)
 if _,ok,err:=store.Read(in.Scope.Request.CorrelationID);err!=nil||ok{t.Fatal("pre-dispatch interruption created remote state")}
 runPreparedChild(t,ctx,in,"after",74)
 record,ok,err:=store.Read(in.Scope.Request.CorrelationID);must(t,err)
 if !ok||record.State!=core.Accepted||record.Version!=1{t.Fatal("remote commit not observed independently")}
 stored,ok,err:=store.ReadBoundData(in.Scope.Request.CorrelationID,core.BoundSealed);must(t,err)
 if !ok||!bytes.Equal(stored,raw){t.Fatal("remote accepted different sealed bytes")}
 receipt:=runPreparedChild(t,ctx,in,"replay",76)
 if receipt.Version!=record.Version{t.Fatal("recovery receipt version changed")}
 db,spool=openPreparedFixture(t,path,false)
 p,err:=spool.Load(in.Scope,f.trust,f.grant,f.now);must(t,err)
 if !bytes.Equal(p,raw){t.Fatal("consumer custody changed after dispatch")}
 must(t,db.Close())
 return in
}
func TestDurablePreparedDispatch(t *testing.T){
 f:=newFixture(t);clock:=func()time.Time{return f.now}
 db,store:=openStore(t,filepath.Join(t.TempDir(),"receiver.sqlite"))
 svc,issuer:=ingressRegistry(t,f,store,clock)
 var current atomic.Pointer[RegistryGate];current.Store(svc.Registry)
 h:=ingressHarnessFor(t,func(_ string,q IngressRequest)(IngressAdmission,error){
  if q.RecipientRef!=ingressRecipient||q.CorrelationID!=f.grant.Body.Message{return IngressAdmission{},errDenied}
  copy:=svc;copy.Registry=current.Load()
  return IngressAdmission{copy,f.grant,ingressRecipient},nil
 },clock)
 raw,err:=PrepareArtifact(f.trust,f.grant,f.sender,bytes.NewReader([]byte("synthetic durable independent submission")),f.now);must(t,err)
 ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
 in:=exercisePreparedRestart(t,ctx,f,h,raw,store)
 var records,receipts int
 must(t,db.QueryRow("SELECT COUNT(*) FROM sm_records").Scan(&records));must(t,db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts))
 if records!=1||receipts!=1{t.Fatal("remote replay duplicated acceptance")}
 gate:=*svc.Registry
 next:=gate.Snapshot.Body;next.Epoch=2;next.Revoked=[]string{"peer:"+h.Peer}
 gate.Snapshot=ingressSign(t,issuer,next);current.Store(&gate)
 runPreparedChild(t,ctx,in,"revoked",75)
 must(t,db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts))
 if receipts!=1{t.Fatal("revocation created receipt")}
 // Durable packet remains intact but is not authority to dispatch.
 spoolDB,spool:=openPreparedFixture(t,in.Path,false)
 again,err:=spool.Load(in.Scope,f.trust,f.grant,f.now);must(t,err)
 if !bytes.Equal(again,raw){t.Fatal("denial changed custody")};must(t,spoolDB.Close())
 t.Log("fresh consumer processes exit before dispatch and after actual acceptance, exact spool replay and current revoked peer refusal PASS")
}
