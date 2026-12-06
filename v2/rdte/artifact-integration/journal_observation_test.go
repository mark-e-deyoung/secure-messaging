//go:build goolm && combined

package artifactintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "io"
 "net/url"
 "os"
 "path/filepath"
 "reflect"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 "maunium.net/go/mautrix/id"
 mf "secure-messaging-matrix-e2ee-rdte/fixture"
)

// Separate synthetic verifier. The journal supplies the exact media/wire
// and receipt binding; the caller supplies only trusted configuration and
// (for return) a candidate remote event ID. A member session is not separate
// provider enrollment. Never reuse this handoff as a production authority.
type journalObserverInput struct {
 Mode string
 AppPath string
 Message string
 Scope string
 ProviderTokenSHA string
 User matrixUser
 Room id.RoomID
 Pins []*id.Device
 CryptoPath string
 PickleKey []byte
 Trust Trust
 Registry policy.SignedRegistrySnapshot
 RegistryID string
 Issuer []byte
 ObserverKey ed25519.PrivateKey
 Now time.Time
 Event string
 Result string
}
type journalObserverResult struct {
 Media *SignedProviderObservation
 Return *SignedReturnWitness
 Proof []byte
}
func observeRefused(){os.Exit(74)}
func observerReadError(t *testing.T,err error){
 t.Helper()
 if errors.Is(err,core.ErrTrustRollback)||errors.Is(err,core.ErrTrustRequired)||errors.Is(err,policy.ErrRegistryDenied)||errors.Is(err,core.ErrConflict)||errors.Is(err,core.ErrEffect)||errors.Is(err,errDenied){observeRefused()}
 must(t,err)
}
func observerSession(t *testing.T,in journalObserverInput,pin *id.Device){
 t.Helper()
 var who struct{UserID string `json:"user_id"`;DeviceID string `json:"device_id"`}
 matrixJSON(t,"GET","/_matrix/client/v3/account/whoami",in.User.Token,nil,&who)
 if who.UserID!=in.User.ID||who.DeviceID!=in.User.Device||who.UserID!=string(pin.UserID)||who.DeviceID!=string(pin.DeviceID){observeRefused()}
 var members struct{Joined map[string]json.RawMessage `json:"joined"`}
 status,raw,err:=matrixCall("GET",roomPath(in.Room.String())+"/joined_members",in.User.Token,"",nil);must(t,err)
 if status!=200||json.Unmarshal(raw,&members)!=nil||len(members.Joined)!=2{observeRefused()}
 for _,p:=range in.Pins{if _,ok:=members.Joined[string(p.UserID)];!ok{observeRefused()}}
}
func journalObserverScope(t *testing.T,in journalObserverInput)string{
 t.Helper()
 a,b:=in.Pins[0],in.Pins[1]
 var parts []string
 switch in.Mode{
 case "media":parts=[]string{matrixOrigin,string(a.UserID),string(a.DeviceID),in.Room.String(),string(b.UserID),string(b.DeviceID),string(a.SigningKey),string(a.IdentityKey),string(b.SigningKey),string(b.IdentityKey),core.WireNativeMatrix,in.ProviderTokenSHA,core.MediaMatrixPreallocated}
 case "return":parts=[]string{matrixOrigin,string(b.UserID),string(b.DeviceID),in.Room.String(),string(a.UserID),string(a.DeviceID),string(b.SigningKey),string(b.IdentityKey),string(a.SigningKey),string(a.IdentityKey),"native-return-v1",in.ProviderTokenSHA}
 default:t.Fatal("unknown journal observation mode")
 }
 scope,err:=hashValue(parts);must(t,err);return scope
}
func TestJournalObserverChild(t *testing.T){
 if os.Getenv("SM_ROLE_CHILD")!="journal-observer"{t.Skip("subprocess only")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024+1));must(t,err)
 if len(raw)>64*1024{t.Fatal("oversized observer handoff")}
 var in journalObserverInput;must(t,json.Unmarshal(raw,&in))
 if len(in.Pins)!=2||in.Pins[0]==nil||in.Pins[1]==nil||len(in.ObserverKey)!=ed25519.PrivateKeySize||!sameKey(in.ObserverKey,in.Trust.Observer)||!validScope(in.ProviderTokenSHA){t.Fatal("invalid observer handoff")}
 if journalObserverScope(t,in)!=in.Scope{observeRefused()}
 db,store:=openStore(t,in.AppPath)
 v:=policy.RegistryVerifier{Registry:in.RegistryID,Issuer:in.Issuer,Checkpoints:store}
 svc:=Service{Store:store,Trust:in.Trust,Registry:&RegistryGate{Verifier:v,Snapshot:in.Registry,Clock:func()time.Time{return in.Now}}}
 var result journalObserverResult
 if in.Mode=="media"{
  observerSession(t,in,in.Pins[1])
  read:=func()(core.Record,core.ProviderEffect,[]byte){
   packet,err:=svc.stored(in.Message,in.Now);observerReadError(t,err)
   secured,err:=svc.guardedStore(packet,nil,in.Now,in.Scope);observerReadError(t,err)
   rec,exact,ok,err:=secured.ReadFixtureAuthorized(in.Message);observerReadError(t,err)
   if !ok||rec.State!=core.Sending||!bytes.Equal(exact,packet){observeRefused()}
   e,ok,err:=store.ReadFixtureEffect(rec.ID);must(t,err)
   if !ok||e.Scope!=in.Scope||e.Stage!=core.EffectMediaReserved||e.MediaMode!=core.MediaMatrixPreallocated||e.WireMode!=core.WireNativeMatrix||e.PacketSHA256!=digest(packet){observeRefused()}
   return rec,e,packet
  }
  rec,e,packet:=read()
  status,observed,err:=matrixCall("GET","/_matrix/client/v1/media/download/"+mediaPath(t,e.Media)+"?timeout_ms=0",in.User.Token,"",nil);must(t,err)
  if status==404||status==504{observeRefused()}
  if status!=200{t.Fatalf("unexpected media observer status %d",status)}
  if !bytes.Equal(observed,packet){observeRefused()}
  if _,err=Validate(in.Trust,observed,in.Now);err!=nil{observeRefused()}
  again,current,exact:=read()
  if again!=rec||current!=e||!bytes.Equal(exact,observed){observeRefused()}
  body:=ProviderObservation{EffectID:e.ID,Scope:e.Scope,PacketSHA256:e.PacketSHA256,Media:e.Media,WireSHA256:e.WireSHA256,Outcome:"media_verified",Issued:in.Now.Unix()}
  sig,err:=sign(in.ObserverKey,"provider-observation",body);must(t,err)
  result.Media=&SignedProviderObservation{body,sig}
 }else if in.Mode=="return"{
  if len(in.PickleKey)!=32||in.Event==""{t.Fatal("invalid reverse observation handoff")}
  observerSession(t,in,in.Pins[0])
  read:=func()(core.Record,core.ReturnPublication,[]byte,[]byte){
   secured,_,packet,err:=svc.returnStore(in.Message,in.Scope,in.Now);observerReadError(t,err)
   rec,exact,ok,err:=secured.ReadFixtureAuthorized(in.Message);observerReadError(t,err)
   if !ok||rec.State!=core.Sent||!bytes.Equal(packet,exact){observeRefused()}
   staged,wire,err:=svc.RecoverNativeReturn(in.Message,in.Scope,rec.Version,in.Now);observerReadError(t,err)
   if staged.PacketSHA256!=digest(packet)||staged.WireSHA256!=digest(wire)||staged.Scope!=in.Scope{observeRefused()}
   return rec,staged,wire,packet
  }
  rec,staged,wire,packet:=read()
  // Compare the entire decoded native content and remote identity before
  // any decryption. Wrong-direction or distinct reverse events cannot
  // produce an attestation, even if they are valid encrypted room events.
  status,body,err:=matrixCall("GET",roomPath(in.Room.String())+"/event/"+url.PathEscape(in.Event),in.User.Token,"",nil);must(t,err)
  var remote matrixEvent
  if status!=200||json.Unmarshal(body,&remote)!=nil||remote.EventID!=in.Event||remote.Sender!=string(in.Pins[1].UserID)||remote.Type!="m.room.encrypted"||(remote.RoomID!=""&&remote.RoomID!=in.Room.String()){observeRefused()}
  var expected,actual map[string]any
  must(t,json.Unmarshal(wire,&expected))
  if json.Unmarshal(remote.Content,&actual)!=nil||!reflect.DeepEqual(expected,actual){observeRefused()}
  ctx,cancel:=context.WithTimeout(context.Background(),35*time.Second);defer cancel()
  slot:=&publisherCustody{Path:in.CryptoPath,Key:in.PickleKey}
  endpoint:=resumePublisher(t,ctx,slot,in.User,in.Pins[0])
  mf.Must(t,mf.CheckRoom(ctx,endpoint,in.Room,in.Pins),"reverse observer current pins")
  ev:=mf.GetEncrypted(t,ctx,endpoint,in.Room,id.EventID(in.Event),in.Pins[1].UserID,in.Message)
  decoded:=mf.Decrypt(t,ctx,endpoint,in.Room,ev,in.Pins[1])
  var ack struct{Proof []byte}
  if json.Unmarshal([]byte(decoded),&ack)!=nil||digest(ack.Proof)!=staged.ProofSHA256||VerifyReceipt(in.Trust,packet,ack.Proof,in.Now)!=nil{observeRefused()}
  canonicalAck,err:=canonical(ack);must(t,err)
  if !bytes.Equal(canonicalAck,[]byte(decoded)){observeRefused()}
  again,current,exact,sealed:=read()
  if again!=rec||current!=staged||!bytes.Equal(wire,exact)||!bytes.Equal(packet,sealed){observeRefused()}
  bodyWitness:=ReturnWitness{Message:rec.ID,EffectID:staged.EffectID,Scope:staged.Scope,TxnID:staged.TxnID,WireSHA256:staged.WireSHA256,ProofSHA256:staged.ProofSHA256,RemoteID:in.Event,Issued:in.Now.Unix()}
  sig,err:=sign(in.ObserverKey,"return-witness",bodyWitness);must(t,err)
  result.Return=&SignedReturnWitness{bodyWitness,sig}
  result.Proof=ack.Proof
  mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist reverse verifier custody")
  endpoint.Machine.Destroy()
  must(t,slot.DB.Close());slot.DB=nil
 }else{t.Fatal("unknown observation role")}
 must(t,db.Close())
 out,err:=canonical(result);must(t,err)
 must(t,os.WriteFile(in.Result,out,0600))
 os.Exit(73)
}
func journalObserverChild(t *testing.T,ctx context.Context,in journalObserverInput,want int)journalObserverResult{
 t.Helper()
 in.Result=filepath.Join(t.TempDir(),"observed.json")
 roleChild(t,ctx,"TestJournalObserverChild","journal-observer",in,want)
 if want!=73{
  if _,err:=os.Stat(in.Result);!os.IsNotExist(err){t.Fatal("refused observer emitted proof")}
  return journalObserverResult{}
 }
 raw,err:=os.ReadFile(in.Result);must(t,err)
 var result journalObserverResult;must(t,json.Unmarshal(raw,&result));return result
}
func independentJournalMedia(t *testing.T,ctx context.Context,in journalObserverInput)SignedProviderObservation{
 t.Helper()
 wrong:=in;wrong.Scope=digest([]byte("wrong media scope"))
 journalObserverChild(t,ctx,wrong,74)
 wrong=in;wrong.User=loginFixture(t,"outsider")
 journalObserverChild(t,ctx,wrong,74)
 result:=journalObserverChild(t,ctx,in,73)
 if result.Media==nil||result.Return!=nil||len(result.Proof)!=0||!verify(in.Trust.Observer,"provider-observation",result.Media.Body,result.Media.Signature){t.Fatal("independent media proof invalid")}
 return *result.Media
}
func independentJournalReturn(t *testing.T,ctx context.Context,slot *publisherCustody,endpoint *mf.Endpoint,in journalObserverInput,old policy.SignedRegistrySnapshot,forward,decoy string)(*mf.Endpoint,SignedReturnWitness,[]byte){
 t.Helper()
 mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist sender custody")
 endpoint.Machine.Destroy()
 must(t,slot.DB.Close());slot.DB=nil
 in.CryptoPath=slot.Path;in.PickleKey=slot.Key
 in.User=matrixUser{string(endpoint.Client.UserID),endpoint.Client.AccessToken,string(endpoint.Client.DeviceID)}
 wrong:=in;wrong.Scope=digest([]byte("wrong return scope"))
 journalObserverChild(t,ctx,wrong,74)
 wrong=in;wrong.Registry=old
 journalObserverChild(t,ctx,wrong,74)
 wrong=in;wrong.Event=forward
 journalObserverChild(t,ctx,wrong,74)
 wrong=in;wrong.Event=decoy
 journalObserverChild(t,ctx,wrong,74)
 a,b:=journalObserverChild(t,ctx,in,73),journalObserverChild(t,ctx,in,73)
 if !reflect.DeepEqual(a,b)||a.Return==nil||a.Media!=nil||len(a.Proof)==0||!verify(in.Trust.Observer,"return-witness",a.Return.Body,a.Return.Signature){t.Fatal("independent reverse witness replay mismatch")}
 return resumePublisher(t,ctx,slot,in.User,in.Pins[0]),*a.Return,a.Proof
}
