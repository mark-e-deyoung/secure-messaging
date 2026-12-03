package matrixe2ee

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "maunium.net/go/mautrix"
 "maunium.net/go/mautrix/crypto"
 "maunium.net/go/mautrix/crypto/olm"
 "maunium.net/go/mautrix/event"
 "maunium.net/go/mautrix/id"
)

// Independent maintained SDK qualification. Direct in-process enrollment
// pins are synthetic out-of-band trust, not a production verification UX,
// cross-signing, authenticated credential issuance or durable key store.
const origin="http://127.0.0.1:18008"
var errTrust=errors.New("fixture_room_or_device_trust_denied")
type endpoint struct {
 client *mautrix.Client
 machine *crypto.OlmMachine
 store *crypto.MemoryStore
 since string
}
func must(t *testing.T,err error,label string){
 t.Helper()
 // Do not echo SDK HTTP errors (they may include credential-bearing bodies).
 if err!=nil{t.Fatalf("%s failed (%T)",label,err)}
}
func login(t *testing.T,ctx context.Context,user,device string)*endpoint{
 t.Helper()
 cli,err:=mautrix.NewClient(origin,"","");must(t,err,"client creation")
 cli.Client=&http.Client{Transport:&http.Transport{Proxy:nil},Timeout:15*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 password:=os.Getenv("SM_MATRIX_"+strings.ToUpper(user)+"_PASSWORD")
 if password==""{t.Fatal("synthetic login material absent")}
 _,err=cli.Login(ctx,&mautrix.ReqLogin{Type:mautrix.AuthTypePassword,Identifier:mautrix.UserIdentifier{Type:mautrix.IdentifierTypeUser,User:user},Password:password,DeviceID:id.DeviceID(device),StoreCredentials:true})
 must(t,err,"fixture login")
 who,err:=cli.Whoami(ctx);must(t,err,"whoami")
 if who.UserID!=id.UserID("@"+user+":fixture.invalid")||who.DeviceID!=id.DeviceID(device)||cli.UserID!=who.UserID||cli.DeviceID!=who.DeviceID{t.Fatal("device identity mismatch")}
 cli.StateStore=mautrix.NewMemoryStateStore()
 state,ok:=cli.StateStore.(crypto.StateStore);if !ok{t.Fatal("state store not crypto compatible")}
 mem:=crypto.NewMemoryStore(nil)
 machine:=crypto.NewOlmMachine(cli,&cli.Log,mem,state)
 machine.SendKeysMinTrust=id.TrustStateVerified
 machine.ShareKeysMinTrust=id.TrustStateVerified
 machine.DisableDecryptKeyFetching=true
 must(t,machine.Load(ctx),"olm account")
 must(t,machine.ShareKeys(ctx,-1),"device and one-time key upload")
 t.Cleanup(machine.Destroy)
 return &endpoint{client:cli,machine:machine,store:mem}
}
func(e *endpoint)sync(t *testing.T,ctx context.Context){
 t.Helper()
 result,err:=e.client.SyncRequest(ctx,0,e.since,"",false,event.Presence(""))
 must(t,err,"sync")
 if result.NextBatch==""{t.Fatal("sync cursor absent")}
 e.machine.ProcessSyncResponse(ctx,result,e.since)
 e.since=result.NextBatch
}
func checkRoom(ctx context.Context,e *endpoint,room id.RoomID,pins []*id.Device)error{
 members,err:=e.client.JoinedMembers(ctx,room);if err!=nil||len(members.Joined)!=len(pins){return errTrust}
 var encryption event.EncryptionEventContent
 if e.client.StateEvent(ctx,room,event.StateEncryption,"",&encryption)!=nil||encryption.Algorithm!=id.AlgorithmMegolmV1{return errTrust}
 var history event.HistoryVisibilityEventContent
 if e.client.StateEvent(ctx,room,event.StateHistoryVisibility,"",&history)!=nil||history.HistoryVisibility!=event.HistoryVisibilityJoined{return errTrust}
 users:=make([]id.UserID,0,len(pins))
 for _,pin:=range pins{
  if _,ok:=members.Joined[pin.UserID];!ok{return errTrust}
  users=append(users,pin.UserID)
 }
 devices,err:=e.machine.FetchKeys(ctx,users,true);if err!=nil{return errTrust}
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
  if e.store.PutDevice(ctx,pin.UserID,&got)!=nil{return errTrust}
 }
 return nil
}
func send(t *testing.T,ctx context.Context,e *endpoint,room id.RoomID,pins []*id.Device,body,txn string)id.EventID{
 t.Helper()
 must(t,checkRoom(ctx,e,room,pins),"verified room and exact device pins")
 users:=[]id.UserID{pins[0].UserID,pins[1].UserID}
 must(t,e.machine.ShareGroupSession(ctx,room,users),"Olm key sharing")
 enc,err:=e.machine.EncryptMegolmEvent(ctx,room,event.EventMessage,&event.MessageEventContent{MsgType:event.MsgText,Body:body})
 must(t,err,"Megolm encrypt")
 if enc.Algorithm!=id.AlgorithmMegolmV1{t.Fatal("unexpected algorithm")}
 // No automatic plaintext fallback: send only native encrypted event.
 raw,err:=json.Marshal(enc);must(t,err,"encrypted content encode")
 if bytes.Contains(raw,[]byte(body)){t.Fatal("plaintext marker in encrypted content")}
 result,err:=e.client.SendMessageEvent(ctx,room,event.EventEncrypted,enc,mautrix.ReqSendEvent{TransactionID:txn})
 must(t,err,"encrypted event send")
 if result.EventID==""{t.Fatal("encrypted event ID absent")}
 return result.EventID
}
func getEncrypted(t *testing.T,ctx context.Context,e *endpoint,room id.RoomID,eventID id.EventID,sender id.UserID,plain string)*event.Event{
 t.Helper()
 ev,err:=e.client.GetEvent(ctx,room,eventID);must(t,err,"read server encrypted event")
 if ev.Type.Type!=event.EventEncrypted.Type||ev.ID!=eventID||ev.Sender!=sender||(ev.RoomID!=""&&ev.RoomID!=room){t.Fatal("wire event binding mismatch")}
 raw,err:=json.Marshal(ev);must(t,err,"wire event encode")
 if bytes.Contains(raw,[]byte(plain)){t.Fatal("server response contains plaintext marker")}
 ev.RoomID=room;ev.Type.Class=event.MessageEventType
 must(t,ev.Content.ParseRaw(ev.Type),"parse encrypted event")
 return ev
}
func decryptVerified(t *testing.T,ctx context.Context,e *endpoint,room id.RoomID,ev *event.Event,pin *id.Device,body string){
 t.Helper()
 // Sync only for to-device Olm key delivery. No automatic key-request
 // fallback is invoked, especially for unverified devices.
 for i:=0;i<12;i++{
  e.sync(t,ctx)
  decoded,err:=e.machine.DecryptMegolmEvent(ctx,ev)
  if err!=nil{time.Sleep(100*time.Millisecond);continue}
  tr:=decoded.Mautrix
  if decoded.Type.Type!=event.EventMessage.Type||decoded.RoomID!=room||decoded.Sender!=pin.UserID||
   decoded.Content.AsMessage().Body!=body||tr.TrustState!=id.TrustStateVerified||tr.ForwardedKeys||!tr.WasEncrypted||
   tr.TrustSource==nil||tr.TrustSource.DeviceID!=pin.DeviceID||tr.TrustSource.SigningKey!=pin.SigningKey||tr.TrustSource.IdentityKey!=pin.IdentityKey{t.Fatal("decrypted event trust or content mismatch")}
  return
 }
 t.Fatal("verified recipient could not decrypt")
}
func TestNativeMatrixRoomEncryption(t *testing.T){
 if os.Getenv("SM_MATRIX_FIXTURE")!="1"{t.Skip("requires disposable Synapse")}
 if olm.Driver!="goolm"{t.Fatal("unexpected Olm backend; build with -tags=goolm")}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 a,b:=login(t,ctx,"sender","FIXTURE-E2EE-SENDER"),login(t,ctx,"recipient","FIXTURE-E2EE-RECIPIENT")
 ap,bp:=a.machine.OwnIdentity(),b.machine.OwnIdentity()
 pins:=[]*id.Device{ap,bp}
 empty:=""
 result,err:=a.client.CreateRoom(ctx,&mautrix.ReqCreateRoom{Visibility:"private",Preset:"private_chat",Invite:[]id.UserID{bp.UserID},CreationContent:map[string]any{"m.federate":false},InitialState:[]*event.Event{
  {Type:event.StateEncryption,StateKey:&empty,Content:event.Content{Parsed:&event.EncryptionEventContent{Algorithm:id.AlgorithmMegolmV1}}},
  {Type:event.StateHistoryVisibility,StateKey:&empty,Content:event.Content{Parsed:&event.HistoryVisibilityEventContent{HistoryVisibility:event.HistoryVisibilityJoined}}},
 }})
 must(t,err,"encrypted room creation");room:=result.RoomID
 if room==""{t.Fatal("room absent")}
 _,err=b.client.JoinRoomByID(ctx,room);must(t,err,"recipient join")
 must(t,checkRoom(ctx,a,room,pins),"sender pins")
 must(t,checkRoom(ctx,b,room,pins),"recipient pins")
 a.sync(t,ctx);b.sync(t,ctx)
 wrong:=*bp;wrong.IdentityKey=ap.IdentityKey
 if checkRoom(ctx,a,room,[]*id.Device{ap,&wrong})==nil{t.Fatal("substituted recipient key accepted")}
 body:="synthetic-native-room-e2ee-marker"
 eid:=send(t,ctx,a,room,pins,body,"fixture-e2ee-message")
 wire:=getEncrypted(t,ctx,b,room,eid,ap.UserID,body)
 decryptVerified(t,ctx,b,room,wire,ap,body)
 receipt:="synthetic-native-room-receipt:"+eid.String()
 rid:=send(t,ctx,b,room,pins,receipt,"fixture-e2ee-receipt")
 ack:=getEncrypted(t,ctx,a,room,rid,bp.UserID,receipt)
 decryptVerified(t,ctx,a,room,ack,bp,receipt)
 // A new device on the same account has server-side room access but
 // lacks the earlier Megolm keys and is not in the approved device set.
 extra:=login(t,ctx,"recipient","FIXTURE-E2EE-UNVERIFIED")
 extra.sync(t,ctx)
 if checkRoom(ctx,a,room,pins)==nil{t.Fatal("unapproved extra device accepted")}
 old:=getEncrypted(t,ctx,extra,room,eid,ap.UserID,body)
 if _,err=extra.machine.DecryptMegolmEvent(ctx,old);err==nil{t.Fatal("unapproved device decrypted prior event")}
 if out:=os.Getenv("SM_ARTIFACT_OUT");out!=""{
  must(t,os.MkdirAll(out,0700),"output directory")
  report,err:=json.MarshalIndent(map[string]any{"scope":"synthetic native Matrix room encryption, direct device pins","sdk":"mautrix v0.33.0","olm":"goolm","room_e2ee":true,"server_event_type":"m.room.encrypted","plaintext_marker_absent":true,"verified_recipient_decrypted":true,"encrypted_receipt_verified":true,"substituted_key_denied":true,"additional_device_denied":true,"unapproved_device_no_prior_session":true,"production_trust":false,"durable_crypto_store":false},"","  ");must(t,err,"summary encode")
  must(t,os.WriteFile(filepath.Join(out,"matrix-e2ee-summary.json"),report,0600),"summary output")
 }
 t.Log("native Olm/Megolm room message and encrypted receipt; exact device pins, substituted key and unapproved device denial PASS")
}
