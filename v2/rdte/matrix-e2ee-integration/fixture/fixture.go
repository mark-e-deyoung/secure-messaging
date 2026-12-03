// Package fixture is test support only for disposable isolated Matrix trials.
package fixture

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "net/http"
 "os"
 "strings"
 "testing"
 "time"

 "maunium.net/go/mautrix"
 "maunium.net/go/mautrix/crypto"
 "maunium.net/go/mautrix/event"
 "maunium.net/go/mautrix/id"
)

// Independent maintained SDK qualification. Direct in-process enrollment
// pins are synthetic out-of-band trust, not a production verification UX,
// cross-signing, authenticated credential issuance or durable key Store.
const origin="http://127.0.0.1:18008"
var errTrust=errors.New("fixture_room_or_device_trust_denied")
type Endpoint struct {
 Client *mautrix.Client
 Machine *crypto.OlmMachine
 Store crypto.Store
 since string
}
func Must(t *testing.T,err error,label string){
 t.Helper()
 // Do not echo SDK HTTP errors (they may include credential-bearing bodies).
 if err!=nil{t.Fatalf("%s failed (%T)",label,err)}
}
func LoginClient(t *testing.T,ctx context.Context,user,device string)*mautrix.Client{
 t.Helper()
 cli,err:=mautrix.NewClient(origin,"","");Must(t,err,"Client creation")
 cli.Client=&http.Client{Transport:&http.Transport{Proxy:nil},Timeout:15*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 password:=os.Getenv("SM_MATRIX_"+strings.ToUpper(user)+"_PASSWORD")
 if password==""{t.Fatal("synthetic Login material absent")}
 _,err=cli.Login(ctx,&mautrix.ReqLogin{Type:mautrix.AuthTypePassword,Identifier:mautrix.UserIdentifier{Type:mautrix.IdentifierTypeUser,User:user},Password:password,DeviceID:id.DeviceID(device),StoreCredentials:true})
 Must(t,err,"fixture Login")
 who,err:=cli.Whoami(ctx);Must(t,err,"whoami")
 if who.UserID!=id.UserID("@"+user+":fixture.invalid")||who.DeviceID!=id.DeviceID(device)||cli.UserID!=who.UserID||cli.DeviceID!=who.DeviceID{t.Fatal("device identity mismatch")}
 return cli
}
func Attach(t *testing.T,ctx context.Context,cli *mautrix.Client,store crypto.Store,fresh bool)*Endpoint{
 t.Helper()
 cli.StateStore=mautrix.NewMemoryStateStore()
 state,ok:=cli.StateStore.(crypto.StateStore);if !ok{t.Fatal("state store not crypto compatible")}
 existing,err:=store.GetAccount(ctx);Must(t,err,"stored crypto account")
 if fresh!=(existing==nil){t.Fatal("unexpected crypto account presence")}
 machine:=crypto.NewOlmMachine(cli,&cli.Log,store,state)
 machine.SendKeysMinTrust=id.TrustStateVerified
 machine.ShareKeysMinTrust=id.TrustStateVerified
 machine.DisableDecryptKeyFetching=true
 Must(t,machine.Load(ctx),"olm account")
 if fresh{Must(t,machine.ShareKeys(ctx,-1),"device and one-time key upload")}
 t.Cleanup(machine.Destroy)
 return &Endpoint{Client:cli,Machine:machine,Store:store}
}
func Login(t *testing.T,ctx context.Context,user,device string)*Endpoint{
 t.Helper()
 return Attach(t,ctx,LoginClient(t,ctx,user,device),crypto.NewMemoryStore(nil),true)
}
func(e *Endpoint)Sync(t *testing.T,ctx context.Context){
 t.Helper()
 result,err:=e.Client.SyncRequest(ctx,0,e.since,"",false,event.Presence(""))
 Must(t,err,"Sync")
 if result.NextBatch==""{t.Fatal("Sync cursor absent")}
 e.Machine.ProcessSyncResponse(ctx,result,e.since)
 e.since=result.NextBatch
}
func CheckRoom(ctx context.Context,e *Endpoint,room id.RoomID,pins []*id.Device)error{
 members,err:=e.Client.JoinedMembers(ctx,room);if err!=nil||len(members.Joined)!=len(pins){return errTrust}
 var encryption event.EncryptionEventContent
 if e.Client.StateEvent(ctx,room,event.StateEncryption,"",&encryption)!=nil||encryption.Algorithm!=id.AlgorithmMegolmV1{return errTrust}
 var history event.HistoryVisibilityEventContent
 if e.Client.StateEvent(ctx,room,event.StateHistoryVisibility,"",&history)!=nil||history.HistoryVisibility!=event.HistoryVisibilityJoined{return errTrust}
 users:=make([]id.UserID,0,len(pins))
 for _,pin:=range pins{
  if _,ok:=members.Joined[pin.UserID];!ok{return errTrust}
  users=append(users,pin.UserID)
 }
 devices,err:=e.Machine.FetchKeys(ctx,users,true);if err!=nil{return errTrust}
 // Require an exact pinned device set before marking any device verified.
 // The server alone is not the source of trust.
 for _,pin:=range pins{
  d:=devices[pin.UserID]
  got:=d[pin.DeviceID]
  if len(d)!=1||got==nil||got.Deleted||got.UserID!=pin.UserID||got.DeviceID!=pin.DeviceID||got.SigningKey!=pin.SigningKey||got.IdentityKey!=pin.IdentityKey{return errTrust}
 }
 for _,pin:=range pins{
  got:=*devices[pin.UserID][pin.DeviceID]
  got.Trust=id.TrustStateVerified
  if e.Store.PutDevice(ctx,pin.UserID,&got)!=nil{return errTrust}
 }
 return nil
}
// Encrypt returns the exact compact JSON native encrypted event content.
// Caller must durably stage these bytes before an idempotent provider send.
func Encrypt(t *testing.T,ctx context.Context,e *Endpoint,room id.RoomID,pins []*id.Device,body string)[]byte{
 t.Helper()
 Must(t,CheckRoom(ctx,e,room,pins),"verified room and exact device pins")
 users:=[]id.UserID{pins[0].UserID,pins[1].UserID}
 Must(t,e.Machine.ShareGroupSession(ctx,room,users),"Olm key sharing")
 enc,err:=e.Machine.EncryptMegolmEvent(ctx,room,event.EventMessage,&event.MessageEventContent{MsgType:event.MsgText,Body:body})
 Must(t,err,"Megolm encrypt")
 if enc.Algorithm!=id.AlgorithmMegolmV1{t.Fatal("unexpected algorithm")}
 raw,err:=json.Marshal(enc);Must(t,err,"encrypted content encode")
 if bytes.Contains(raw,[]byte(body)){t.Fatal("plaintext marker in encrypted content")}
 return raw
}
func Send(t *testing.T,ctx context.Context,e *Endpoint,room id.RoomID,pins []*id.Device,body,txn string)id.EventID{
 t.Helper()
 raw:=Encrypt(t,ctx,e,room,pins,body)
 result,err:=e.Client.SendMessageEvent(ctx,room,event.EventEncrypted,json.RawMessage(raw),mautrix.ReqSendEvent{TransactionID:txn})
 Must(t,err,"encrypted event send")
 if result.EventID==""{t.Fatal("encrypted event ID absent")}
 return result.EventID
}
func GetEncrypted(t *testing.T,ctx context.Context,e *Endpoint,room id.RoomID,eventID id.EventID,sender id.UserID,plain string)*event.Event{
 t.Helper()
 ev,err:=e.Client.GetEvent(ctx,room,eventID);Must(t,err,"read server encrypted event")
 if ev.Type.Type!=event.EventEncrypted.Type||ev.ID!=eventID||ev.Sender!=sender||(ev.RoomID!=""&&ev.RoomID!=room){t.Fatal("wire event binding mismatch")}
 raw,err:=json.Marshal(ev);Must(t,err,"wire event encode")
 if bytes.Contains(raw,[]byte(plain)){t.Fatal("server response contains plaintext marker")}
 ev.RoomID=room;ev.Type.Class=event.MessageEventType
 Must(t,ev.Content.ParseRaw(ev.Type),"parse encrypted event")
 return ev
}
func Decrypt(t *testing.T,ctx context.Context,e *Endpoint,room id.RoomID,ev *event.Event,pin *id.Device)string{
 t.Helper()
 // Sync only for to-device Olm key delivery. No automatic key-request
 // fallback is invoked, especially for unverified devices.
 for i:=0;i<12;i++{
  e.Sync(t,ctx)
  decoded,err:=e.Machine.DecryptMegolmEvent(ctx,ev)
  if err!=nil{time.Sleep(100*time.Millisecond);continue}
  tr:=decoded.Mautrix
  if decoded.Type.Type!=event.EventMessage.Type||decoded.RoomID!=room||decoded.Sender!=pin.UserID||
   tr.TrustState!=id.TrustStateVerified||tr.ForwardedKeys||!tr.WasEncrypted||
   tr.TrustSource==nil||tr.TrustSource.DeviceID!=pin.DeviceID||tr.TrustSource.SigningKey!=pin.SigningKey||tr.TrustSource.IdentityKey!=pin.IdentityKey{t.Fatal("decrypted event trust or content mismatch")}
  return decoded.Content.AsMessage().Body
 }
 t.Fatal("verified recipient could not decrypt");return ""
}
func DecryptVerified(t *testing.T,ctx context.Context,e *Endpoint,room id.RoomID,ev *event.Event,pin *id.Device,body string){
 t.Helper();if Decrypt(t,ctx,e,room,ev,pin)!=body{t.Fatal("decrypted body mismatch")}
}


func OpenPair(t *testing.T,ctx context.Context)(*Endpoint,*Endpoint,id.RoomID,[]*id.Device){
 return OpenPairWith(t,ctx,Login)
}
func OpenPairWith(t *testing.T,ctx context.Context,login func(*testing.T,context.Context,string,string)*Endpoint)(*Endpoint,*Endpoint,id.RoomID,[]*id.Device){
 t.Helper()
 a,b:=login(t,ctx,"sender","FIXTURE-E2EE-SENDER"),login(t,ctx,"recipient","FIXTURE-E2EE-RECIPIENT")
 ap,bp:=a.Machine.OwnIdentity(),b.Machine.OwnIdentity()
 pins:=[]*id.Device{ap,bp}
 empty:=""
 result,err:=a.Client.CreateRoom(ctx,&mautrix.ReqCreateRoom{Visibility:"private",Preset:"private_chat",Invite:[]id.UserID{bp.UserID},CreationContent:map[string]any{"m.federate":false},InitialState:[]*event.Event{
  {Type:event.StateEncryption,StateKey:&empty,Content:event.Content{Parsed:&event.EncryptionEventContent{Algorithm:id.AlgorithmMegolmV1}}},
  {Type:event.StateHistoryVisibility,StateKey:&empty,Content:event.Content{Parsed:&event.HistoryVisibilityEventContent{HistoryVisibility:event.HistoryVisibilityJoined}}},
 }})
 Must(t,err,"encrypted room creation");room:=result.RoomID
 if room==""{t.Fatal("room absent")}
 _,err=b.Client.JoinRoomByID(ctx,room);Must(t,err,"recipient join")
 Must(t,CheckRoom(ctx,a,room,pins),"sender pins")
 Must(t,CheckRoom(ctx,b,room,pins),"recipient pins")
 a.Sync(t,ctx);b.Sync(t,ctx)
 return a,b,room,pins
}
