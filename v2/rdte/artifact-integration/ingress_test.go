package artifactintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/tls"
 "crypto/x509"
 "encoding/json"
 "fmt"
 "io"
 "log"
 "math/big"
 "net/http"
 "net/http/httptest"
 "net/http/httptrace"
 "os"
 "path/filepath"
 "sync/atomic"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

const ingressRecipient="fixture-recipient-ref"
type ingressHarness struct {
 Server *httptest.Server
 Client *http.Client
 Unmapped *http.Client
 Anonymous *http.Client
 Peer string
}
func fixtureTLS(t *testing.T,handler http.Handler,clock func()time.Time)ingressHarness{
 t.Helper()
 now:=clock()
 caPub,caKey:=key(t)
 caTemplate:=&x509.Certificate{SerialNumber:big.NewInt(1),NotBefore:now.Add(-time.Minute),NotAfter:now.Add(10*time.Minute),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature}
 caDER,err:=x509.CreateCertificate(rand.Reader,caTemplate,caTemplate,caPub,caKey);must(t,err)
 ca,err:=x509.ParseCertificate(caDER);must(t,err)
 pool:=x509.NewCertPool();pool.AddCert(ca)
 clientCert:=func(serial int64)(tls.Certificate,string){
  pub,priv:=key(t)
  template:=&x509.Certificate{SerialNumber:big.NewInt(serial),NotBefore:now.Add(-time.Minute),NotAfter:now.Add(9*time.Minute),KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
  der,err:=x509.CreateCertificate(rand.Reader,template,ca,pub,caKey);must(t,err)
  return tls.Certificate{Certificate:[][]byte{der,caDER},PrivateKey:priv},digest(der)
 }
 good,peer:=clientCert(2);bad,_:=clientCert(3)
 server:=httptest.NewUnstartedServer(handler)
 server.Config.ErrorLog=log.New(io.Discard,"",0)
 server.Config.ReadHeaderTimeout=3*time.Second
 server.Config.ReadTimeout=8*time.Second
 server.Config.WriteTimeout=8*time.Second
 server.Config.MaxHeaderBytes=8192
 server.TLS=&tls.Config{MinVersion:tls.VersionTLS13,ClientAuth:tls.RequireAndVerifyClientCert,ClientCAs:pool}
 server.StartTLS()
 t.Cleanup(server.Close)
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 client:=func(certs []tls.Certificate)*http.Client{
  transport:=&http.Transport{Proxy:nil,TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS13,RootCAs:roots,Certificates:certs},MaxIdleConnsPerHost:1}
  t.Cleanup(transport.CloseIdleConnections)
  return &http.Client{Transport:transport,Timeout:12*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 }
 return ingressHarness{server,client([]tls.Certificate{good}),client([]tls.Certificate{bad}),client(nil),peer}
}
func ingressHarnessFor(t *testing.T,resolve func(string,IngressRequest)(IngressAdmission,error),clock func()time.Time)ingressHarness{
 t.Helper()
 var peer atomic.Pointer[string]
 h:=fixtureTLS(t,Ingress{Clock:clock,Resolve:func(_ context.Context,p string,q IngressRequest)(IngressAdmission,error){
  allowed:=peer.Load()
  if allowed==nil||p!=*allowed{return IngressAdmission{},errDenied}
  return resolve(p,q)
 }},clock)
 peer.Store(&h.Peer)
 return h
}
func ingressCall(t *testing.T,h ingressHarness,client *http.Client,q IngressRequest,body io.Reader,alter func(*http.Request))(int,IngressResult,bool){
 t.Helper()
 method,path:="POST","/v1/artifacts"
 if q.Action=="status"{method="GET"}else if q.Action=="cancel"{path+="/cancel"}
 req,err:=http.NewRequest(method,h.Server.URL+path,body);must(t,err)
 req.Header.Set("X-SM-Recipient",q.RecipientRef)
 req.Header.Set("X-SM-Correlation",q.CorrelationID)
 req.Header.Set("X-SM-Profile",string(q.Profile))
 if q.Action!="status"{req.Header.Set("X-SM-Operation",q.OperationID)}
 if q.Action=="cancel"{req.Header.Set("X-SM-Expected-Version",fmt.Sprint(q.Expected))}
 if q.Action=="submit"{req.Header.Set("Content-Type","application/octet-stream")}
 if alter!=nil{alter(req)}
 var reused atomic.Bool
 req=req.WithContext(httptrace.WithClientTrace(req.Context(),&httptrace.ClientTrace{GotConn:func(info httptrace.GotConnInfo){reused.Store(info.Reused)}}))
 resp,err:=client.Do(req)
 if err!=nil{return 0,IngressResult{},reused.Load()}
 defer resp.Body.Close()
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,16385));must(t,err)
 if len(raw)>16384{t.Fatal("oversized ingress response")}
 if resp.Header.Get("Cache-Control")!="no-store"{t.Fatal("missing response cache policy")}
 var result IngressResult
 if resp.StatusCode==200{
  must(t,json.Unmarshal(raw,&result))
  if result.CorrelationID!=q.CorrelationID||!result.PolicySatisfied{t.Fatal("incorrect ingress response binding")}
 }else{
  var failure map[string]any;must(t,json.Unmarshal(raw,&failure))
  if failure["policy_satisfied"]!=false||len(failure)!=2{t.Fatal("unexpected refusal frame")}
 }
 return resp.StatusCode,result,reused.Load()
}
func ingressStatus(t *testing.T,got,want int){t.Helper();if got!=want{t.Fatalf("ingress status %d want %d",got,want)}}
func ingressRequest(f fixture,action,op string)IngressRequest{
 return IngressRequest{RecipientRef:ingressRecipient,CorrelationID:f.grant.Body.Message,OperationID:op,Profile:policy.Confidential,Action:action}
}
func ingressRegistry(t *testing.T,f fixture,store *core.SQLite,clock func()time.Time)(Service,ed25519.PrivateKey){
 t.Helper()
 pub,priv:=key(t)
 verifier:=policy.RegistryVerifier{Registry:"synthetic-ingress-registry",Issuer:pub,Checkpoints:store}
 snapshot:=policy.RegistrySnapshot{Registry:verifier.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:f.now.Add(-time.Second).Unix(),Expires:f.now.Add(4*time.Minute).Unix()}
 signed:=ingressSign(t,priv,snapshot)
 g,err:=verifier.Authorize(signed,[]string{"grant:"+f.grant.Body.ID},clock);must(t,err)
 must(t,store.RequireFixtureTrust(g.Scope))
 return Service{Store:store,Trust:f.trust,Registry:&RegistryGate{Verifier:verifier,Snapshot:signed,Clock:clock}},priv
}
func ingressSign(t *testing.T,key ed25519.PrivateKey,b policy.RegistrySnapshot)policy.SignedRegistrySnapshot{
 t.Helper();raw,err:=policy.RegistrySigningBytes(b);must(t,err);return policy.SignedRegistrySnapshot{Body:b,Signature:ed25519.Sign(key,raw)}
}
func TestAuthenticatedArtifactIngress(t *testing.T){
 for _,mode:=range []string{"file","stream","mid-body-revocation"}{t.Run(mode,func(t *testing.T){
  f:=newFixture(t);clock:=func()time.Time{return f.now}
  path:=filepath.Join(t.TempDir(),"ingress.sqlite")
  db,store:=openStore(t,path)
  svc,issuer:=ingressRegistry(t,f,store,clock)
  var current atomic.Pointer[RegistryGate]
  current.Store(svc.Registry)
  var resolves atomic.Int64
  h:=ingressHarnessFor(t,func(_ string,q IngressRequest)(IngressAdmission,error){
   resolves.Add(1)
   if q.RecipientRef!=ingressRecipient||q.CorrelationID!=f.grant.Body.Message{return IngressAdmission{},errDenied}
   copy:=svc;copy.Registry=current.Load()
   return IngressAdmission{copy,f.grant,ingressRecipient},nil
  },clock)
  plain:=[]byte("synthetic-ingress-opaque-content")
  var reader io.Reader=bytes.NewReader(plain)
  if mode=="file"{
   name:=filepath.Join(t.TempDir(),"consumer-synthetic.txt")
   must(t,os.WriteFile(name,plain,0600))
   file,err:=os.Open(name);must(t,err);defer file.Close();reader=file
  }
  packet,err:=PrepareArtifact(f.trust,f.grant,f.sender,reader,f.now);must(t,err)
  if bytes.Contains(packet,plain){t.Fatal("plaintext in envelope")}
  q:=ingressRequest(f,"submit","submit-1")
  revoke:=func(){
   gate:=*svc.Registry
   next:=gate.Snapshot.Body;next.Epoch=2;next.Revoked=[]string{"peer:"+h.Peer}
   gate.Snapshot=ingressSign(t,issuer,next);current.Store(&gate)
  }
  status,_,_:=ingressCall(t,h,h.Anonymous,q,bytes.NewReader(packet),nil);ingressStatus(t,status,0)
  status,_,_ = ingressCall(t,h,h.Unmapped,q,bytes.NewReader(packet),nil);ingressStatus(t,status,403)
  bad:=q;bad.Profile=policy.LiveSecret
  status,_,_ = ingressCall(t,h,h.Client,bad,bytes.NewReader(packet),nil);ingressStatus(t,status,403)
  bad=q;bad.RecipientRef="wrong-recipient"
  status,_,_ = ingressCall(t,h,h.Client,bad,bytes.NewReader(packet),nil);ingressStatus(t,status,403)
  status,_,_ = ingressCall(t,h,h.Client,q,bytes.NewReader(packet),func(r *http.Request){r.Header.Add("X-SM-Correlation",q.CorrelationID)});ingressStatus(t,status,400)
  status,_,_ = ingressCall(t,h,h.Client,q,bytes.NewReader(make([]byte,maxPacket+1)),nil);ingressStatus(t,status,413)
  status,_,_ = ingressCall(t,h,h.Client,q,bytes.NewReader(append(append([]byte(nil),packet...),byte(' '))),nil);ingressStatus(t,status,403)
  if _,ok,err:=store.Read(q.CorrelationID);err!=nil||ok{t.Fatal("refusal created record")}
  if mode=="mid-body-revocation"{
   before:=resolves.Load()
   pr,pw:=io.Pipe()
   done:=make(chan error,1)
   go func(){
    req,err:=http.NewRequest("POST",h.Server.URL+"/v1/artifacts",pr)
    if err!=nil{done<-err;return}
    req.Header.Set("X-SM-Recipient",q.RecipientRef);req.Header.Set("X-SM-Correlation",q.CorrelationID)
    req.Header.Set("X-SM-Profile",string(q.Profile));req.Header.Set("X-SM-Operation",q.OperationID);req.Header.Set("Content-Type","application/octet-stream")
    resp,err:=h.Client.Do(req)
    if err!=nil{done<-err;return}
    defer resp.Body.Close();_,err=io.Copy(io.Discard,resp.Body)
    if err==nil&&resp.StatusCode!=403{err=fmt.Errorf("midbody status %d",resp.StatusCode)}
    done<-err
   }()
   defer pr.Close();defer pw.Close()
   until:=time.Now().Add(3*time.Second)
   for resolves.Load()==before&&time.Now().Before(until){time.Sleep(10*time.Millisecond)}
   if resolves.Load()==before{t.Fatal("preflight not observed")}
   revoke()
   _,err=pw.Write(packet);must(t,err);must(t,pw.Close())
   select{case err:=<-done:must(t,err);case <-time.After(12*time.Second):t.Fatal("midbody timeout")}
   if _,ok,err:=store.Read(q.CorrelationID);err!=nil||ok{t.Fatal("revoked body committed")}
   current.Store(svc.Registry)
   status,_,_ = ingressCall(t,h,h.Client,q,bytes.NewReader(packet),nil);ingressStatus(t,status,403)
   t.Log("mid-body peer revocation and stale snapshot refused; no record")
   return
  }
  status,result,_:=ingressCall(t,h,h.Client,q,bytes.NewReader(packet),nil);ingressStatus(t,status,200)
  if result.State!=core.Accepted||result.Version!=1{t.Fatal("wrong accepted state")}
  status,again,_:=ingressCall(t,h,h.Client,q,bytes.NewReader(packet),nil);ingressStatus(t,status,200)
  if again!=result{t.Fatal("retry changed receipt")}
  changed,err:=PrepareArtifact(f.trust,f.grant,f.sender,bytes.NewReader(plain),f.now);must(t,err)
  status,_,_ = ingressCall(t,h,h.Client,q,bytes.NewReader(changed),nil);ingressStatus(t,status,409)
  got,ok,err:=store.ReadBoundData(q.CorrelationID,core.BoundSealed);must(t,err)
  if !ok||!bytes.Equal(got,packet){t.Fatal("stored packet changed")}
  opened,proof,err:=Receive(f.trust,got,f.identity,f.recipient,f.now);must(t,err)
  if !bytes.Equal(opened,plain){t.Fatal("recipient verification mismatch")};must(t,VerifyReceipt(f.trust,got,proof,f.now))
  s:=ingressRequest(f,"status","")
  status,observed,_:=ingressCall(t,h,h.Client,s,nil,nil);ingressStatus(t,status,200)
  if observed!=result{t.Fatal("status mismatch")}
  c:=ingressRequest(f,"cancel","cancel-1");c.Expected=1
  status,cancelled,_:=ingressCall(t,h,h.Client,c,nil,nil);ingressStatus(t,status,200)
  if cancelled.State!=core.Cancelled||cancelled.Version!=2{t.Fatal("cancel failed")}
  status,again,_=ingressCall(t,h,h.Client,c,nil,nil);ingressStatus(t,status,200)
  if again!=cancelled{t.Fatal("cancel replay changed")}
  status,_,_ = ingressCall(t,h,h.Client,s,nil,nil);ingressStatus(t,status,200)
  revoke()
  status,_,reused:=ingressCall(t,h,h.Client,s,nil,nil);ingressStatus(t,status,403)
  if !reused{t.Fatal("persistent TLS session not reused")}
  current.Store(svc.Registry)
  status,_,_ = ingressCall(t,h,h.Client,s,nil,nil);ingressStatus(t,status,403)
  var records,receipts int
  must(t,db.QueryRow("SELECT COUNT(*) FROM sm_records").Scan(&records))
  must(t,db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts))
  if records!=1||receipts!=2{t.Fatalf("unexpected records/receipts %d/%d",records,receipts)}
  t.Log("actual TLS file/stream, exact retry, changed packet refusal, cancel, current peer revocation and stale snapshot PASS")
 })}
}
