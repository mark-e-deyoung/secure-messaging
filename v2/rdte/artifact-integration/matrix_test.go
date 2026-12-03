package artifactintegration

import (
 "bytes"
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
func TestMatrixArtifactDelivery(t *testing.T){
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
 _,store:=openStore(t,filepath.Join(t.TempDir(),"matrix.sqlite"))
 svc:=Service{Store:store,Trust:f.trust}
 id:=f.grant.Body.Message
 r,err:=svc.Submit(raw,"submit-1",f.now);checkState(t,r,err,core.Accepted,1)
 w:=newWorker(t,f,"worker-matrix")
 r,err=svc.ApplyWorker(w.Permit,w.command(t,"start","start",1,0,f.now.Add(60*time.Second).Unix()),f.now);checkState(t,r,err,core.Sending,2)
 stored,err:=svc.EffectPacket(w.Permit,w.command(t,"effect","effect",2,2,0),f.now);must(t,err)
 // Recheck local trusted configuration and exact joined membership before
 // external effect. This is a fixture check, not an atomic room-membership lock.
 must(t,exactMembers(room.ID,a,b))
 uri:=uploadCiphertext(t,a,stored)
 content:=map[string]any{"message_id":id,"uri":uri,"packet_sha256":digest(stored)}
 event:=sendEvent(t,a,room.ID,artifactEvent,"artifact-txn-1",content)
 if replay:=sendEvent(t,a,room.ID,artifactEvent,"artifact-txn-1",content);replay!=event{t.Fatal("Matrix transaction replay changed event")}
 r,err=svc.ApplyWorker(w.Permit,w.command(t,"sent","sent",2,2,0),f.now);checkState(t,r,err,core.Sent,3)
 status,_,err:=matrixCall("GET",roomPath(room.ID)+"/event/"+url.PathEscape(event),c.Token,"",nil);must(t,err)
 if status!=403&&status!=404{t.Fatalf("outsider room event status=%d",status)}
 must(t,exactMembers(room.ID,a,b))
 observed:=receiveEvent(t,b,room.ID,event,artifactEvent,a.ID)
 var ref struct{Message string `json:"message_id"`;URI string `json:"uri"`;SHA string `json:"packet_sha256"`}
 must(t,json.Unmarshal(observed.Content,&ref))
 if ref.Message!=id||ref.URI!=uri||ref.SHA!=digest(stored){t.Fatal("fixture locator mismatch")}
 received:=downloadCiphertext(t,b,ref.URI)
 if !bytes.Equal(received,stored)||digest(received)!=ref.SHA{t.Fatal("media bytes changed")}
 decoded,proof,err:=Receive(f.trust,received,f.identity,f.recipient,f.now);must(t,err)
 if !bytes.Equal(decoded,plain){t.Fatal("artifact roundtrip failed")}
 ackEvent:=sendEvent(t,b,room.ID,receiptEvent,"receipt-txn-1",map[string]any{"proof":proof})
 got:=receiveEvent(t,a,room.ID,ackEvent,receiptEvent,b.ID)
 var ack struct{Proof []byte `json:"proof"`}
 must(t,json.Unmarshal(got.Content,&ack))
 r,err=svc.Ack(id,"ack",3,ack.Proof,f.now);checkState(t,r,err,core.Acked,4)
 r,err=svc.Complete(id,"complete",4,f.now);checkState(t,r,err,core.Completed,5)
 // Additional joined account must cause the fixture admission check to fail.
 matrixJSON(t,"POST",roomPath(room.ID)+"/invite",a.Token,map[string]string{"user_id":c.ID},nil)
 matrixJSON(t,"POST","/_matrix/client/v3/join/"+url.PathEscape(room.ID),c.Token,map[string]any{},nil)
 if exactMembers(room.ID,a,b)==nil{t.Fatal("unexpected joined member accepted")}
 if out:=os.Getenv("SM_ARTIFACT_OUT");out!=""{
  must(t,os.MkdirAll(out,0700))
  report,err:=json.MarshalIndent(map[string]any{
   "qualification":"synthetic Matrix media / custom room events, application-layer age encryption",
   "room_e2ee":false,"actual_homeserver":true,"authenticated_media":true,"matrix_event_replay":true,
   "outsider_event_denied":true,"unexpected_member_denied":true,"receipt_signature_verified":true,
   "packet_sha256":digest(stored),"plaintext_bytes":len(plain),"packet_bytes":len(stored),"state":string(r.State),
  },"","  ");must(t,err)
  must(t,os.WriteFile(filepath.Join(out,"matrix-delivery-summary.json"),report,0600))
  must(t,os.WriteFile(filepath.Join(out,"synthetic-matrix-sealed-packet.json"),stored,0600))
  must(t,os.WriteFile(filepath.Join(out,"synthetic-matrix-verified-receipt.json"),ack.Proof,0600))
 }
 t.Log("actual Matrix authenticated media upload/download, signed artifact and receipt, event replay, outsider and extra-member denial PASS")
}
