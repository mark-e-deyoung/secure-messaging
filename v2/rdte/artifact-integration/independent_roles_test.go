//go:build goolm && combined

package artifactintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "reflect"
 "strings"
 "testing"
 "time"

 "filippo.io/age"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "maunium.net/go/mautrix/id"
 mf "secure-messaging-matrix-e2ee-rdte/fixture"
)

// Bounded synthetic role handoff. Only the recipient child gets the age
// identity and recipient signing key; only the observer child gets its key.
// The harness still supplies fixture custody and orchestrates restart.
type recipientProcessInput struct {
 CryptoPath string
 PickleKey []byte
 User matrixUser
 Pins []*id.Device
 Room id.RoomID
 Event id.EventID
 Message string
 EffectID string
 PacketSHA string
 Trust Trust
 AgeIdentity string
 RecipientKey ed25519.PrivateKey
 Now time.Time
 Result string
}
type recipientProcessResult struct {
 Receipt []byte
 PlainSHA string
 PacketSHA string
 URI string
}
type observerProcessInput struct {
 User matrixUser
 Room string
 Event string
 Sender string
 Effect core.ProviderEffect
 Wire []byte
 Trust Trust
 ObserverKey ed25519.PrivateKey
 Now time.Time
 Result string
}
func roleChild(t *testing.T,ctx context.Context,test,flag string,input any,wantExit int){
 t.Helper()
 raw,err:=json.Marshal(input);must(t,err)
 child:=exec.CommandContext(ctx,os.Args[0],"-test.run=^"+test+"$","-test.timeout=45s")
 child.Stdin=bytes.NewReader(raw)
 for _,v:=range os.Environ(){if !strings.HasPrefix(v,"SM_MATRIX_")&&!strings.HasPrefix(v,"SM_ROLE_CHILD=")&&!strings.HasPrefix(v,"SM_ARTIFACT_OUT="){child.Env=append(child.Env,v)}}
 child.Env=append(child.Env,"SM_ROLE_CHILD="+flag)
 output,err:=child.CombinedOutput()
 var exit *exec.ExitError
 if !errors.As(err,&exit)||exit.ExitCode()!=wantExit{t.Fatalf("role process did not reach expected boundary: %s (%T; output bytes=%d)",flag,err,len(output))}
}
func TestIndependentRecipientRoleChild(t *testing.T){
 if os.Getenv("SM_ROLE_CHILD")!="recipient"{t.Skip("subprocess only")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024));must(t,err)
 var in recipientProcessInput;must(t,json.Unmarshal(raw,&in))
 if len(in.Pins)!=2||len(in.PickleKey)!=32||len(in.RecipientKey)!=ed25519.PrivateKeySize||!sameKey(in.RecipientKey,in.Trust.Recipient){t.Fatal("invalid recipient handoff")}
 ctx,cancel:=context.WithTimeout(context.Background(),35*time.Second);defer cancel()
 slot:=&publisherCustody{Path:in.CryptoPath,Key:in.PickleKey}
 endpoint:=resumePublisher(t,ctx,slot,in.User,in.Pins[1])
 mf.Must(t,mf.CheckRoom(ctx,endpoint,in.Room,in.Pins),"fresh recipient pins")
 event:=mf.GetEncrypted(t,ctx,endpoint,in.Room,in.Event,in.Pins[0].UserID,in.Message)
 body:=mf.Decrypt(t,ctx,endpoint,in.Room,event,in.Pins[0])
 var ref struct{Message,URI,PacketSHA256,EffectID string}
 must(t,json.Unmarshal([]byte(body),&ref))
 if ref.Message!=in.Message||ref.EffectID!=in.EffectID||ref.PacketSHA256!=in.PacketSHA{t.Fatal("recipient binding mismatch")}
 packet:=downloadCiphertext(t,in.User,ref.URI)
 if digest(packet)!=in.PacketSHA{t.Fatal("recipient packet mismatch")}
 identity,err:=age.ParseHybridIdentity(in.AgeIdentity);must(t,err)
 plain,proof,err:=Receive(in.Trust,packet,identity,in.RecipientKey,in.Now);must(t,err)
 must(t,VerifyReceipt(in.Trust,packet,proof,in.Now))
 // Persist SDK session custody, but do not gracefully close process.
 mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist independently recovered crypto")
 result,err:=json.Marshal(recipientProcessResult{proof,digest(plain),digest(packet),ref.URI});must(t,err)
 must(t,os.WriteFile(in.Result,result,0600))
 os.Exit(73)
}
func TestIndependentObserverRoleChild(t *testing.T){
 if os.Getenv("SM_ROLE_CHILD")!="observer"{t.Skip("subprocess only")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024));must(t,err)
 var in observerProcessInput;must(t,json.Unmarshal(raw,&in))
 if len(in.ObserverKey)!=ed25519.PrivateKeySize||!sameKey(in.ObserverKey,in.Trust.Observer)||in.Effect.Stage!=core.EffectPublishPending||in.Effect.WireMode!=core.WireNativeMatrix{t.Fatal("invalid observer handoff")}
 var who struct{UserID string `json:"user_id"`;DeviceID string `json:"device_id"`}
 matrixJSON(t,"GET","/_matrix/client/v3/account/whoami",in.User.Token,nil,&who)
 if who.UserID!=in.User.ID||who.DeviceID!=in.User.Device{t.Fatal("observer session mismatch")}
 remote:=receiveEvent(t,in.User,in.Room,in.Event,"m.room.encrypted",in.Sender)
 var expected,actual map[string]any
 must(t,json.Unmarshal(in.Wire,&expected));must(t,json.Unmarshal(remote.Content,&actual))
 if digest(in.Wire)!=in.Effect.WireSHA256||!reflect.DeepEqual(expected,actual){os.Exit(74)}
 packet:=downloadCiphertext(t,in.User,in.Effect.Media)
 if digest(packet)!=in.Effect.PacketSHA256{os.Exit(74)}
 if _,err=Validate(in.Trust,packet,in.Now);err!=nil{os.Exit(74)}
 b:=ProviderObservation{EffectID:in.Effect.ID,Scope:in.Effect.Scope,PacketSHA256:in.Effect.PacketSHA256,Media:in.Effect.Media,RemoteID:in.Event,WireSHA256:in.Effect.WireSHA256,Outcome:"event_verified",Issued:in.Now.Unix()}
 sig,err:=sign(in.ObserverKey,"provider-observation",b);must(t,err)
 result,err:=json.Marshal(SignedProviderObservation{b,sig});must(t,err)
 must(t,os.WriteFile(in.Result,result,0600))
 os.Exit(73)
}
func independentRecipient(t *testing.T,ctx context.Context,slot *publisherCustody,endpoint *mf.Endpoint,in recipientProcessInput)(*mf.Endpoint,recipientProcessResult){
 t.Helper()
 mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist recipient custody before restart")
 endpoint.Machine.Destroy()
 must(t,slot.DB.Close());slot.DB=nil
 in.CryptoPath=slot.Path;in.PickleKey=slot.Key
 in.User=matrixUser{string(endpoint.Client.UserID),endpoint.Client.AccessToken,string(endpoint.Client.DeviceID)}
 run:=func()recipientProcessResult{
  in.Result=filepath.Join(t.TempDir(),"receipt.json")
  roleChild(t,ctx,"TestIndependentRecipientRoleChild","recipient",in,73)
  raw,err:=os.ReadFile(in.Result);must(t,err)
  var r recipientProcessResult;must(t,json.Unmarshal(raw,&r))
  if r.PacketSHA!=in.PacketSHA||len(r.Receipt)==0{t.Fatal("recipient process result mismatch")}
  return r
 }
 a,b:=run(),run()
 if !reflect.DeepEqual(a,b){t.Fatal("fresh recipient restart changed receipt or hash")}
 return resumePublisher(t,ctx,slot,in.User,in.Pins[1]),b
}
func independentObserver(t *testing.T,ctx context.Context,in observerProcessInput)SignedProviderObservation{
 t.Helper()
 for _,which:=range []string{"wire","packet"}{
  wrong:=in;wrong.Result=filepath.Join(t.TempDir(),"denied.json")
  if which=="wire"{wrong.Effect.WireSHA256=digest([]byte("wrong wire"))}else{wrong.Effect.PacketSHA256=digest([]byte("wrong packet"))}
  roleChild(t,ctx,"TestIndependentObserverRoleChild","observer",wrong,74)
  if _,err:=os.Stat(wrong.Result);!os.IsNotExist(err){t.Fatal("denied observer produced proof")}
 }
 in.Result=filepath.Join(t.TempDir(),"accepted.json")
 roleChild(t,ctx,"TestIndependentObserverRoleChild","observer",in,73)
 raw,err:=os.ReadFile(in.Result);must(t,err)
 var proof SignedProviderObservation;must(t,json.Unmarshal(raw,&proof))
 if !verify(in.Trust.Observer,"provider-observation",proof.Body,proof.Signature){t.Fatal("independent observer signature invalid")}
 return proof
}
