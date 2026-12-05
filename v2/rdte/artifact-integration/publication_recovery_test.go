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
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "maunium.net/go/mautrix/id"
 mf "secure-messaging-matrix-e2ee-rdte/fixture"
)

// Separate fresh worker process. No caller-supplied fence, event ID,
// transaction ID, expected wire hash, packet, or plaintext. Only the
// existing signed worker delegation and synthetic trusted SDK custody.
type publicationInput struct {
 AppPath string
 CryptoPath string
 PickleKey []byte
 User matrixUser
 Room id.RoomID
 Pins []*id.Device
 Trust Trust
 Registry policy.SignedRegistrySnapshot
 RegistryID string
 Issuer []byte
 Now time.Time
 Permit SignedWorkerGrant
 WorkerKey ed25519.PrivateKey
 Mode string
 Result string
}
type publicationResult struct {
 Event string
 Fence uint64
 EffectID string
 WireSHA string
}
func TestPublicationRecoveryChild(t *testing.T){
 if os.Getenv("SM_ROLE_CHILD")!="publication"{t.Skip("subprocess only")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024+1));must(t,err)
 if len(raw)>64*1024{t.Fatal("oversized worker handoff")}
 var in publicationInput;must(t,json.Unmarshal(raw,&in))
 if len(in.Pins)!=2||in.Pins[0]==nil||in.Pins[1]==nil||len(in.PickleKey)!=32||
  len(in.WorkerKey)!=ed25519.PrivateKeySize||in.User.ID!=string(in.Pins[0].UserID)||in.User.Device!=string(in.Pins[0].DeviceID){t.Fatal("invalid worker handoff")}
 ap,bp:=in.Pins[0],in.Pins[1]
 scope,err:=hashValue([]string{matrixOrigin,in.User.ID,in.User.Device,in.Room.String(),string(bp.UserID),string(bp.DeviceID),string(ap.SigningKey),string(ap.IdentityKey),string(bp.SigningKey),string(bp.IdentityKey),core.WireNativeMatrix,digest([]byte(in.User.Token)),core.MediaMatrixPreallocated});must(t,err)
 if in.Permit.Body.ProviderScope!=scope{t.Fatal("worker provider scope mismatch")}
 _,store:=openStore(t,in.AppPath)
 v:=policy.RegistryVerifier{Registry:in.RegistryID,Issuer:in.Issuer,Checkpoints:store}
 svc:=Service{Store:store,Trust:in.Trust,Registry:&RegistryGate{Verifier:v,Snapshot:in.Registry,Clock:func()time.Time{return in.Now}}}
 plan,err:=svc.RecoverPendingPublication(in.Permit,in.WorkerKey,in.Now)
 if in.Mode=="revoked"{
  if !errors.Is(err,policy.ErrRegistryDenied)||len(plan.Wire)!=0{t.Fatal("revoked publication recovery not refused")}
  os.Exit(77)
 }
 must(t,err)
 if in.Mode=="claim"{
  if !plan.Reclaimed{t.Fatal("fresh replacement did not claim expired lease")}
  os.Exit(73)
 }
 if in.Mode!="send"&&in.Mode!="replay"{t.Fatal("unknown recovery mode")}
 if plan.Reclaimed{t.Fatal("replacement lease did not survive process restart")}
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 slot:=&publisherCustody{Path:in.CryptoPath,Key:in.PickleKey}
 endpoint:=resumePublisher(t,ctx,slot,in.User,ap)
 mf.Must(t,mf.CheckRoom(ctx,endpoint,in.Room,in.Pins),"recovered worker pins")
 // Revalidate the authoritative lease/trust after the room check; this
 // does not claim atomic authorization of a later external network effect.
 confirmed,err:=svc.RecoverPendingPublication(in.Permit,in.WorkerKey,in.Now);must(t,err)
 if confirmed.Effect!=plan.Effect||confirmed.Fence!=plan.Fence||confirmed.Reclaimed||!bytes.Equal(confirmed.Wire,plan.Wire){t.Fatal("worker plan changed")}
 event:=publishStaged(t,in.User,in.Room.String(),confirmed.Effect.ID,confirmed.Wire)
 result,err:=canonical(publicationResult{event,confirmed.Fence,confirmed.Effect.ID,digest(confirmed.Wire)});must(t,err)
 // A witness is for the independent experiment oracle only. No local
 // provider acceptance transition. Later child receives no previous result.
 must(t,os.WriteFile(in.Result,result,0600))
 if in.Mode=="send"{os.Exit(74)}
 os.Exit(76)
}
func runPublicationChild(t *testing.T,ctx context.Context,in publicationInput,mode string,want int)publicationResult{
 t.Helper()
 in.Mode=mode;in.Result=filepath.Join(t.TempDir(),"provider-observation.json")
 roleChild(t,ctx,"TestPublicationRecoveryChild","publication",in,want)
 if mode=="claim"||mode=="revoked"{
  if _,err:=os.Stat(in.Result);!os.IsNotExist(err){t.Fatal("claim or denial emitted provider effect")}
  return publicationResult{}
 }
 raw,err:=os.ReadFile(in.Result);must(t,err)
 var result publicationResult;must(t,json.Unmarshal(raw,&result))
 if result.Event==""||result.Fence==0||!validScope(result.EffectID)||!validScope(result.WireSHA){t.Fatal("invalid publication observation")}
 return result
}
func independentPublicationRecovery(t *testing.T,ctx context.Context,slot *publisherCustody,endpoint *mf.Endpoint,in publicationInput,former fixtureWorker,replacement fixtureWorker)publicationResult{
 t.Helper()
 mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist worker crypto custody")
 endpoint.Machine.Destroy()
 must(t,slot.DB.Close());slot.DB=nil
 in.CryptoPath=slot.Path;in.PickleKey=slot.Key
 in.User=matrixUser{string(endpoint.Client.UserID),endpoint.Client.AccessToken,string(endpoint.Client.DeviceID)}
 in.Permit=former.Permit;in.WorkerKey=former.Key
 runPublicationChild(t,ctx,in,"revoked",77)
 in.Permit=replacement.Permit;in.WorkerKey=replacement.Key
 runPublicationChild(t,ctx,in,"claim",73)
 a:=runPublicationChild(t,ctx,in,"send",74)
 b:=runPublicationChild(t,ctx,in,"replay",76)
 if a!=b{t.Fatal("independent publication restart changed remote transaction")}
 return b
}
