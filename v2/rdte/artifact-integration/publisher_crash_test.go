//go:build goolm && combined

package artifactintegration

import (
 "bytes"
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 "maunium.net/go/mautrix"
 "maunium.net/go/mautrix/crypto/olm"
 "maunium.net/go/mautrix/id"
 mf "secure-messaging-matrix-e2ee-rdte/fixture"
)
type publisherCustody struct{Path string;Key []byte;DB *sql.DB}
type publisherInput struct{
 Mode string
 AppPath string
 CryptoPath string
 PickleKey []byte
 User matrixUser
 Trust Trust
 Registry policy.SignedRegistrySnapshot
 RegistryID string
 Issuer []byte
 Now time.Time
 Room id.RoomID
 Pins []*id.Device
 Permit SignedWorkerGrant
 Command SignedWorkerCommand
 Message string
 ReturnScope string
 Version uint64
 ExpectedTxn string
 ExpectedWire string
 Witness string
}
func resumePublisher(t *testing.T,ctx context.Context,slot *publisherCustody,u matrixUser,pin *id.Device)*mf.Endpoint{
 t.Helper()
 cli,err:=mautrix.NewClient(matrixOrigin,id.UserID(u.ID),u.Token);mf.Must(t,err,"publisher client")
 cli.DeviceID=id.DeviceID(u.Device)
 cli.Client=&http.Client{Transport:&http.Transport{Proxy:nil},Timeout:15*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 who,err:=cli.Whoami(ctx);mf.Must(t,err,"publisher whoami")
 if who.UserID!=pin.UserID||who.DeviceID!=pin.DeviceID||cli.UserID!=pin.UserID||cli.DeviceID!=pin.DeviceID{t.Fatal("restored publisher device mismatch")}
 db,store:=openCryptoFixture(t,ctx,slot.Path,cli.DeviceID,slot.Key);slot.DB=db
 e:=mf.Attach(t,ctx,cli,store,false)
 own:=e.Machine.OwnIdentity()
 if own.UserID!=pin.UserID||own.DeviceID!=pin.DeviceID||own.IdentityKey!=pin.IdentityKey||own.SigningKey!=pin.SigningKey{t.Fatal("restored publisher keys changed")}
 return e
}
func interruptPublisher(t *testing.T,ctx context.Context,slot *publisherCustody,endpoint *mf.Endpoint,in publisherInput)string{
 t.Helper()
 mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist staged crypto session")
 endpoint.Machine.Destroy()
 must(t,slot.DB.Close());slot.DB=nil
 in.CryptoPath=slot.Path;in.PickleKey=slot.Key
 in.User=matrixUser{string(endpoint.Client.UserID),endpoint.Client.AccessToken,string(endpoint.Client.DeviceID)}
 in.Witness=filepath.Join(t.TempDir(),"remote-event-id")
 raw,err:=json.Marshal(in);must(t,err)
 child:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestNativePublisherCrashChild$","-test.timeout=60s")
 child.Stdin=bytes.NewReader(raw)
 for _,v:=range os.Environ(){if !strings.HasPrefix(v,"SM_MATRIX_")&&!strings.HasPrefix(v,"SM_NATIVE_PUBLISHER_CHILD=")&&!strings.HasPrefix(v,"SM_ARTIFACT_OUT="){child.Env=append(child.Env,v)}}
 child.Env=append(child.Env,"SM_NATIVE_PUBLISHER_CHILD=1")
 output,err:=child.CombinedOutput()
 var exit *exec.ExitError
 if !errors.As(err,&exit)||exit.ExitCode()!=73{t.Fatalf("publisher interruption did not reach remote effect boundary: %T, output bytes=%d",err,len(output))}
 if _,err=os.Stat(in.Witness);err!=nil{t.Fatal("remote observation witness absent")}
 return in.Witness
}
// Real separate publisher process. Its input is a bounded synthetic test
// handoff on stdin. The witness is test-only and cannot drive recovery.
// Child does not receive proposed wire bytes or a previous remote event ID.
// No graceful child shutdown after actual server response.
func TestNativePublisherCrashChild(t *testing.T){
 if os.Getenv("SM_NATIVE_PUBLISHER_CHILD")!="1"{t.Skip("subprocess only")}
 if olm.Driver!="goolm"{t.Fatal("wrong crypto backend")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024));must(t,err)
 var in publisherInput;must(t,json.Unmarshal(raw,&in))
 if len(in.Pins)!=2||(in.Mode!="forward"&&in.Mode!="return")||len(in.PickleKey)!=32{t.Fatal("invalid fixture handoff")}
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 pin:=in.Pins[0];if in.Mode=="return"{pin=in.Pins[1]}
 slot:=&publisherCustody{Path:in.CryptoPath,Key:in.PickleKey}
 endpoint:=resumePublisher(t,ctx,slot,in.User,pin)
 _,store:=openStore(t,in.AppPath)
 v:=policy.RegistryVerifier{Registry:in.RegistryID,Issuer:in.Issuer,Checkpoints:store}
 svc:=Service{Store:store,Trust:in.Trust,Registry:&RegistryGate{Verifier:v,Snapshot:in.Registry,Clock:func()time.Time{return in.Now}}}
 var txn string;var wire []byte
 if in.Mode=="forward"{
  e,b,err:=svc.RecoverEncryptedProviderPublish(in.Permit,in.Command,in.Now);must(t,err)
  txn=e.ID;wire=b
 }else{
  e,b,err:=svc.RecoverNativeReturn(in.Message,in.ReturnScope,in.Version,in.Now);must(t,err)
  txn=e.TxnID;wire=b
 }
 if txn!=in.ExpectedTxn||digest(wire)!=in.ExpectedWire{t.Fatal("recovered publisher binding mismatch")}
 mf.Must(t,mf.CheckRoom(ctx,endpoint,in.Room,in.Pins),"fresh process device pins")
 remote:=publishStaged(t,in.User,in.Room.String(),txn,wire)
 must(t,os.WriteFile(in.Witness,[]byte(remote),0600))
 // No local acceptance/ACK mutation, DB Close, crypto Flush or deferred
 // cleanup. Recovery must rely on the committed staged journal.
 os.Exit(73)
}
