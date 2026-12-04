package artifactintegration

import (
 "bytes"
 "crypto/ed25519"
 "encoding/json"
 "fmt"
 "io"
 "net/http"
 "net/url"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

// Isolated HTTP client to the disposable loopback homeserver. Not a general
// Matrix SDK, Matrix room-E2EE implementation, or production transport.
const matrixOrigin="http://127.0.0.1:18008"
const matrixServer="fixture.invalid"
const artifactEvent="org.example.fixture.artifact"
const receiptEvent="org.example.fixture.receipt"
var matrixHTTP=&http.Client{
 Transport:&http.Transport{Proxy:nil,DisableKeepAlives:true},
 Timeout:20*time.Second,
 CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse},
}
type matrixUser struct{ ID,Token,Device string }
func matrixCall(method,path,token,contentType string,body []byte)(int,[]byte,error){
 if !strings.HasPrefix(path,"/_matrix/"){return 0,nil,errDenied}
 req,err:=http.NewRequest(method,matrixOrigin+path,bytes.NewReader(body));if err!=nil{return 0,nil,errDenied}
 if token!=""{req.Header.Set("Authorization","Bearer "+token)}
 if contentType!=""{req.Header.Set("Content-Type",contentType)}
 resp,err:=matrixHTTP.Do(req);if err!=nil{return 0,nil,fmt.Errorf("fixture matrix transport error")}
 defer resp.Body.Close()
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,maxPacket+1))
 if err!=nil||len(raw)>maxPacket{return 0,nil,fmt.Errorf("fixture matrix response limit")}
 return resp.StatusCode,raw,nil
}
func matrixJSON(t *testing.T,method,path,token string,body any,result any){
 t.Helper()
 var raw []byte
 var err error
 if body!=nil{raw,err=json.Marshal(body);must(t,err)}
 status,response,err:=matrixCall(method,path,token,"application/json",raw);must(t,err)
 if status<200||status>=300{t.Fatalf("fixture Matrix %s status=%d",method,status)}
 if result!=nil{if err=json.Unmarshal(response,result);err!=nil{t.Fatal("invalid fixture Matrix response")}}
}
func loginFixture(t *testing.T,name string)matrixUser{
 t.Helper()
 pass:=os.Getenv("SM_MATRIX_"+strings.ToUpper(name)+"_PASSWORD")
 if pass==""{t.Fatal("fixture password absent")}
 var response struct{UserID string `json:"user_id"`;AccessToken string `json:"access_token"`;DeviceID string `json:"device_id"`}
 matrixJSON(t,"POST","/_matrix/client/v3/login","",map[string]any{
  "type":"m.login.password","identifier":map[string]string{"type":"m.id.user","user":name},
  "password":pass,"device_id":"FIXTURE-"+strings.ToUpper(name),
 },&response)
 if response.UserID!="@"+name+":"+matrixServer||response.AccessToken==""||response.DeviceID==""{t.Fatal("fixture login identity mismatch")}
 u:=matrixUser{response.UserID,response.AccessToken,response.DeviceID}
 var who struct{UserID string `json:"user_id"`;DeviceID string `json:"device_id"`}
 matrixJSON(t,"GET","/_matrix/client/v3/account/whoami",u.Token,nil,&who)
 if who.UserID!=u.ID||who.DeviceID!=u.Device{t.Fatal("fixture token identity mismatch")}
 return u
}
func roomPath(room string)string{return "/_matrix/client/v3/rooms/"+url.PathEscape(room)}
func exactMembers(room string,sender,recipient matrixUser)error{
 for _,u:=range []matrixUser{sender,recipient}{
  status,raw,err:=matrixCall("GET",roomPath(room)+"/joined_members",u.Token,"",nil)
  if err!=nil||status!=200{return errDenied}
  var data struct{Joined map[string]json.RawMessage `json:"joined"`}
  if json.Unmarshal(raw,&data)!=nil||len(data.Joined)!=2{return errDenied}
  if _,ok:=data.Joined[sender.ID];!ok{return errDenied}
  if _,ok:=data.Joined[recipient.ID];!ok{return errDenied}
 }
 return nil
}
func sendEvent(t *testing.T,u matrixUser,room,kind,txn string,content any)string{
 t.Helper()
 var result struct{EventID string `json:"event_id"`}
 matrixJSON(t,"PUT",roomPath(room)+"/send/"+url.PathEscape(kind)+"/"+url.PathEscape(txn),u.Token,content,&result)
 if result.EventID==""{t.Fatal("fixture Matrix event ID absent")}
 return result.EventID
}
type matrixEvent struct{
 Sender string `json:"sender"`
 EventID string `json:"event_id"`
 Type string `json:"type"`
 RoomID string `json:"room_id"`
 Content json.RawMessage `json:"content"`
}
func receiveEvent(t *testing.T,u matrixUser,room,id,kind,sender string)matrixEvent{
 t.Helper()
 var result matrixEvent
 matrixJSON(t,"GET",roomPath(room)+"/event/"+url.PathEscape(id),u.Token,nil,&result)
 // Some server API versions omit room_id on the event-in-room endpoint.
 if result.EventID!=id||result.Sender!=sender||result.Type!=kind||(result.RoomID!=""&&result.RoomID!=room){t.Fatal("fixture event identity mismatch")}
 return result
}
func uploadCiphertext(t *testing.T,u matrixUser,raw []byte)string{
 t.Helper()
 status,response,err:=matrixCall("POST","/_matrix/media/v3/upload",u.Token,"application/octet-stream",raw);must(t,err)
 var m struct{URI string `json:"content_uri"`}
 if status!=200||json.Unmarshal(response,&m)!=nil||m.URI==""{t.Fatalf("fixture media upload status=%d",status)}
 return m.URI
}
func downloadCiphertext(t *testing.T,u matrixUser,uri string)[]byte{
 t.Helper()
 parsed,err:=url.Parse(uri);must(t,err)
 id:=strings.TrimPrefix(parsed.Path,"/")
 if parsed.Scheme!="mxc"||parsed.Host!=matrixServer||parsed.User!=nil||parsed.RawQuery!=""||parsed.Fragment!=""||id==""||strings.Contains(id,"/"){t.Fatal("fixture media locator outside allowed server")}
 status,raw,err:=matrixCall("GET","/_matrix/client/v1/media/download/"+url.PathEscape(matrixServer)+"/"+url.PathEscape(id),u.Token,"",nil);must(t,err)
 if status!=200{t.Fatalf("fixture authenticated download status=%d",status)}
 return raw
}
func TestMatrixArtifactDelivery(t *testing.T){testMatrixArtifactDelivery(t,false)}
func TestMatrixPreallocatedArtifactDelivery(t *testing.T){testMatrixArtifactDelivery(t,true)}
func testMatrixArtifactDelivery(t *testing.T,preallocated bool){
 if os.Getenv("SM_MATRIX_FIXTURE")!="1"{t.Skip("requires disposable loopback Synapse; separate required job")}
 a,b,c:=loginFixture(t,"sender"),loginFixture(t,"recipient"),loginFixture(t,"outsider")
 var room struct{ID string `json:"room_id"`}
 matrixJSON(t,"POST","/_matrix/client/v3/createRoom",a.Token,map[string]any{
  "preset":"private_chat","visibility":"private","invite":[]string{b.ID},
  "creation_content":map[string]any{"m.federate":false},
 },&room)
 if room.ID==""{t.Fatal("fixture room absent")}
 matrixJSON(t,"POST","/_matrix/client/v3/join/"+url.PathEscape(room.ID),b.Token,map[string]any{},nil)
 must(t,exactMembers(room.ID,a,b))
 f:=newFixture(t)
 plain:=bytes.Repeat([]byte("matrix-synthetic-artifact-marker\n"),4096)
 raw,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader(plain),f.now);must(t,err)
 if bytes.Contains(raw,plain[:32]){t.Fatal("plaintext marker in media")}
 path:=filepath.Join(t.TempDir(),"matrix.sqlite")
 db,store:=openStore(t,path)
 // Actual provider qualification now runs on a protected fresh DB.
 // The injected logical clock is intentionally deterministic for fault
 // placement; this does not qualify real clock or issuer availability.
 registryPub,registryKey:=key(t)
 _,checkpointStore:=openStore(t,path)
 clock:=func()time.Time{return f.now}
 verifier:=policy.RegistryVerifier{Registry:"synthetic-matrix-registry",Issuer:registryPub,Checkpoints:checkpointStore}
 registry:=policy.RegistrySnapshot{Registry:verifier.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:f.now.Add(-time.Second).Unix(),Expires:f.now.Add(4*time.Minute).Unix()}
 signedRegistry:=func()policy.SignedRegistrySnapshot{
  raw,err:=policy.RegistrySigningBytes(registry);must(t,err)
  return policy.SignedRegistrySnapshot{Body:registry,Signature:ed25519.Sign(registryKey,raw)}
 }
 one:=signedRegistry()
 guard,err:=verifier.Authorize(one,[]string{"grant:"+f.grant.Body.ID},clock);must(t,err)
 must(t,store.RequireFixtureTrust(guard.Scope))
 svc:=Service{Store:store,Trust:f.trust,Registry:&RegistryGate{Verifier:verifier,Snapshot:one,Clock:clock}}
 id:=f.grant.Body.Message
 r,err:=svc.Submit(raw,"submit-1",f.now);checkState(t,r,err,core.Accepted,1)
 // Matrix transaction replay is scoped to the same authenticated session,
 // room, event type and recipient. Never persist the access token itself.
 scope,err:=hashValue([]string{matrixOrigin,a.ID,a.Device,room.ID,b.ID,artifactEvent,digest([]byte(a.Token))});must(t,err)
 w:=newScopedWorker(t,f,"worker-matrix",scope)
 r,err=svc.ApplyWorker(w.Permit,w.command(t,"start","start",1,0,f.now.Add(60*time.Second).Unix()),f.now);checkState(t,r,err,core.Sending,2)
 effectCmd:=w.command(t,"effect","effect",2,2,0)
 var intent core.ProviderEffect
 if preallocated{intent,err=svc.PreparePreallocatedProviderEffect(w.Permit,effectCmd,f.now)}else{intent,err=svc.PrepareProviderEffect(w.Permit,effectCmd,f.now)};must(t,err)
 // Inject committed revocation before the non-idempotent provider effect.
 // Independently verify that the old preflight cannot reserve or upload.
 oldGuard,err:=verifier.Authorize(one,[]string{"grant:"+w.Permit.Body.ID},clock);must(t,err)
 oldStore,err:=store.WithFixtureTrust(oldGuard);must(t,err)
 owner,err:=hashValue(w.Permit);must(t,err)
 registry.Epoch=2;registry.Revoked=[]string{"grant:"+w.Permit.Body.ID}
 two:=signedRegistry()
 if err=verifier.Observe(two,[]string{"grant:"+w.Permit.Body.ID},f.now);err!=policy.ErrRegistryDenied{t.Fatalf("expected committed revocation denial %v",err)}
 if preallocated{_,err=oldStore.ReserveFixtureAllocation(id,owner,2,f.now,scope)}else{_,err=oldStore.ReserveFixtureUpload(id,owner,2,f.now,scope)}
 if err!=core.ErrTrustRollback{t.Fatalf("stale provider reservation %v",err)}
 svc.Registry=&RegistryGate{Verifier:verifier,Snapshot:two,Clock:clock}
 if preallocated{_,err=svc.ReserveProviderAllocation(w.Permit,effectCmd,f.now)}else{_,_,err=svc.ReserveProviderUpload(w.Permit,effectCmd,f.now)}
 if err!=policy.ErrRegistryDenied{t.Fatalf("revoked worker reservation %v",err)}
 still,ok,err:=store.ReadFixtureEffect(id);must(t,err)
 if !ok||still!=intent||still.Stage!=core.EffectIntent{t.Fatal("revocation changed provider journal")}
 // Reclaim with an unrevoked permit after the original logical lease expires.
 f.now=f.now.Add(60*time.Second)
 w=newScopedWorker(t,f,"worker-matrix-recovery",scope)
 r,err=svc.ApplyWorker(w.Permit,w.command(t,"reclaim","reclaim",2,0,f.now.Add(60*time.Second).Unix()),f.now);checkState(t,r,err,core.Sending,3)
 effectCmd=w.command(t,"effect-recovered","effect",3,3,0)
 var reserved core.ProviderEffect
 var stored []byte
 var uri string
 if preallocated{
  unknown,err:=svc.ReserveProviderAllocation(w.Permit,effectCmd,f.now);must(t,err)
  if unknown.Stage!=core.EffectAllocationUnknown||unknown.ID!=intent.ID{t.Fatal("allocation intent mismatch")}
  // Reopen with unknown create outcome. Without a trusted response there is
  // no second allocation and no release through the reservation API.
  must(t,db.Close());db,store=openStore(t,path);svc.Store=store
  if _,err=svc.ReserveProviderAllocation(w.Permit,effectCmd,f.now);err!=core.ErrAmbiguous{t.Fatalf("unknown create retry %v",err)}
  if _,p,err:=svc.RecoverPreallocatedProviderUpload(w.Permit,effectCmd,f.now);err==nil||p!=nil{t.Fatal("unknown allocation released payload")}
  // Fixture orchestrator retains the original dispatch authorization; the
  // actual create is observed with the authenticated sender session. This
  // models one in-flight request, not permission to reissue an unknown one.
  must(t,exactMembers(room.ID,a,b))
  var allocation struct{URI string `json:"content_uri"`;Expires int64 `json:"unused_expires_at"`}
  matrixJSON(t,"POST","/_matrix/media/v1/create",a.Token,map[string]any{},&allocation)
  uri=allocation.URI
  parsed,err:=url.Parse(uri);must(t,err)
  mediaID:=strings.TrimPrefix(parsed.Path,"/")
  if parsed.Scheme!="mxc"||parsed.Host!=matrixServer||parsed.User!=nil||parsed.RawQuery!=""||parsed.Fragment!=""||mediaID==""||strings.Contains(mediaID,"/"){t.Fatal("outside allocated scope")}
  uploadPath:="/_matrix/media/v3/upload/"+url.PathEscape(matrixServer)+"/"+url.PathEscape(mediaID)
  attestation:=observerProof(t,f,unknown,uri,"","allocation_verified",f.now)
  attestation.Body.AllocationExpiresMS=allocation.Expires
  attestation.Signature,err=sign(f.observer,"provider-observation",attestation.Body);must(t,err)
  reserved,err=svc.RecordProviderAllocation(w.Permit,effectCmd,attestation,f.now);must(t,err)
  status,_,err:=matrixCall("PUT",uploadPath,c.Token,"application/octet-stream",[]byte("synthetic wrong-account attempt"));must(t,err)
  if status!=403{t.Fatalf("wrong allocation account status %d",status)}
  exact,p,err:=svc.RecoverPreallocatedProviderUpload(w.Permit,effectCmd,f.now);must(t,err)
  if exact!=reserved{t.Fatal("reservation changed")};stored=p
  must(t,exactMembers(room.ID,a,b))
  status,_,err=matrixCall("PUT",uploadPath,a.Token,"application/octet-stream",stored);must(t,err)
  if status!=200{t.Fatalf("initial same-address upload %d",status)}
  // Lost upload result: recover the committed address and exact bytes from
  // the existing protected effect journal, not a second reservation store.
  must(t,db.Close());db,store=openStore(t,path);svc.Store=store
  recovered,p,err:=svc.RecoverPreallocatedProviderUpload(w.Permit,effectCmd,f.now);must(t,err)
  if recovered!=reserved||!bytes.Equal(p,stored){t.Fatal("recovered allocation changed")}
  must(t,exactMembers(room.ID,a,b))
  status,response,err:=matrixCall("PUT",uploadPath,a.Token,"application/octet-stream",p);must(t,err)
  var apiError struct{Code string `json:"errcode"`};must(t,json.Unmarshal(response,&apiError))
  if status!=409||apiError.Code!="M_CANNOT_OVERWRITE_MEDIA"{t.Fatalf("same-address replay %d",status)}
 }else{
  reserved,stored,err=svc.ReserveProviderUpload(w.Permit,effectCmd,f.now);must(t,err)
  must(t,exactMembers(room.ID,a,b))
  uri=uploadCiphertext(t,a,stored)
  must(t,db.Close());db,store=openStore(t,path);svc.Store=store
  if _,_,err=svc.ReserveProviderUpload(w.Permit,effectCmd,f.now);err!=core.ErrAmbiguous{t.Fatalf("ambiguous upload retry: %v",err)}
 }
 if intent.ID!=reserved.ID{t.Fatal("effect identity changed")}
 downloaded:=downloadCiphertext(t,b,uri)
 if !bytes.Equal(downloaded,stored){t.Fatal("media observation mismatch")}
 mediaProof:=observerProof(t,f,reserved,uri,"","media_verified",f.now)
 ready,err:=svc.RecordProviderMedia(w.Permit,effectCmd,mediaProof,f.now);must(t,err)
 pending,err:=svc.PrepareProviderPublish(w.Permit,effectCmd,f.now);must(t,err)
 if pending.ID!=intent.ID||pending.Media!=ready.Media{t.Fatal("unstable publish binding")}
 content:=map[string]any{"message_id":id,"uri":uri,"packet_sha256":digest(stored),"effect_id":pending.ID}
 must(t,exactMembers(room.ID,a,b))
 event:=sendEvent(t,a,room.ID,artifactEvent,pending.ID,content)
 // Lose the first response at the local state boundary, then reopen. Replay
 // the exact provider transaction (same device/session, URI and payload).
 must(t,db.Close());db,store=openStore(t,path);svc.Store=store
 replayPending,err:=svc.PrepareProviderPublish(w.Permit,effectCmd,f.now);must(t,err)
 if replayPending!=pending{t.Fatal("provider intent changed after response loss")}
 if replay:=sendEvent(t,a,room.ID,artifactEvent,replayPending.ID,content);replay!=event{t.Fatal("Matrix transaction replay changed event")}
 if _,err=svc.ApplyWorker(w.Permit,w.command(t,"sent","sent",3,3,0),f.now);err==nil{t.Fatal("bare worker acceptance permitted")}
 status,_,err:=matrixCall("GET",roomPath(room.ID)+"/event/"+url.PathEscape(event),c.Token,"",nil);must(t,err)
 if status!=403&&status!=404{t.Fatalf("outsider room event status=%d",status)}
 must(t,exactMembers(room.ID,a,b))
 observed:=receiveEvent(t,b,room.ID,event,artifactEvent,a.ID)
 var ref struct{Message string `json:"message_id"`;URI string `json:"uri"`;SHA string `json:"packet_sha256"`;EffectID string `json:"effect_id"`}
 must(t,json.Unmarshal(observed.Content,&ref))
 if ref.Message!=id||ref.URI!=uri||ref.SHA!=digest(stored)||ref.EffectID!=pending.ID{t.Fatal("fixture locator mismatch")}
 received:=downloadCiphertext(t,b,ref.URI)
 if !bytes.Equal(received,stored)||digest(received)!=ref.SHA{t.Fatal("media bytes changed")}
 acceptance:=observerProof(t,f,pending,uri,event,"event_verified",f.now)
 r,err=svc.AcceptProvider(w.Permit,w.command(t,"sent","sent",3,3,0),acceptance,f.now);checkState(t,r,err,core.Sent,4)
 decoded,proof,err:=Receive(f.trust,received,f.identity,f.recipient,f.now);must(t,err)
 if !bytes.Equal(decoded,plain){t.Fatal("artifact roundtrip failed")}
 ackEvent:=sendEvent(t,b,room.ID,receiptEvent,"receipt-txn-1",map[string]any{"proof":proof})
 got:=receiveEvent(t,a,room.ID,ackEvent,receiptEvent,b.ID)
 var ack struct{Proof []byte `json:"proof"`}
 must(t,json.Unmarshal(got.Content,&ack))
 r,err=svc.Ack(id,"ack",4,ack.Proof,f.now);checkState(t,r,err,core.Acked,5)
 r,err=svc.Complete(id,"complete",5,f.now);checkState(t,r,err,core.Completed,6)
 // Additional joined account must cause the fixture admission check to fail.
 matrixJSON(t,"POST",roomPath(room.ID)+"/invite",a.Token,map[string]string{"user_id":c.ID},nil)
 matrixJSON(t,"POST","/_matrix/client/v3/join/"+url.PathEscape(room.ID),c.Token,map[string]any{},nil)
 if exactMembers(room.ID,a,b)==nil{t.Fatal("unexpected joined member accepted")}
 if out:=os.Getenv("SM_ARTIFACT_OUT");out!=""{
  must(t,os.MkdirAll(out,0700))
  report,err:=json.MarshalIndent(map[string]any{
   "qualification":"synthetic Matrix media / custom room events, application-layer age encryption",
   "canonical_preallocation":preallocated,"room_e2ee":false,"actual_homeserver":true,"authenticated_media":true,"matrix_event_replay":true,
   "outsider_event_denied":true,"unexpected_member_denied":true,"receipt_signature_verified":true,
   "provider_effect_id":pending.ID,"transaction_trust_required":true,"revoked_worker_denied_before_upload":true,"replacement_worker_reclaimed":true,"registry_epoch":2,"ambiguous_upload_blocked":true,"provider_acceptance_observed":true,"packet_sha256":digest(stored),"plaintext_bytes":len(plain),"packet_bytes":len(stored),"state":string(r.State),
  },"","  ");must(t,err)
  must(t,os.WriteFile(filepath.Join(out,"matrix-delivery-summary.json"),report,0600))
  must(t,os.WriteFile(filepath.Join(out,"synthetic-matrix-sealed-packet.json"),stored,0600))
  must(t,os.WriteFile(filepath.Join(out,"synthetic-matrix-verified-receipt.json"),ack.Proof,0600))
 }
 t.Log("actual guarded Matrix delivery, committed revocation before upload, replacement worker reclaim, verified receipt and replay PASS")
}
