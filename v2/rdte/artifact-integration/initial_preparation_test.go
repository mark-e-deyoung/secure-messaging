//go:build goolm && combined

package artifactintegration

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 mf "secure-messaging-matrix-e2ee-rdte/fixture"
)

type initialWorkerResult struct {
 Allocation allocationFaultWitness
 UploadStatus int
}

func TestInitialPreparationChild(t *testing.T){
 if os.Getenv("SM_ROLE_CHILD")!="initial-preparation"{t.Skip("subprocess only")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024+1));must(t,err)
 if len(raw)>64*1024{t.Fatal("oversized fixture handoff")}
 var in publicationInput;must(t,json.Unmarshal(raw,&in))
 if len(in.Pins)!=2||in.Pins[0]==nil||in.Pins[1]==nil||len(in.PickleKey)!=32||
  in.User.ID!=string(in.Pins[0].UserID)||in.User.Device!=string(in.Pins[0].DeviceID){t.Fatal("invalid fixture scope")}
 ap,bp:=in.Pins[0],in.Pins[1]
 scope,err:=hashValue([]string{matrixOrigin,in.User.ID,in.User.Device,in.Room.String(),string(bp.UserID),string(bp.DeviceID),string(ap.SigningKey),string(ap.IdentityKey),string(bp.SigningKey),string(bp.IdentityKey),core.WireNativeMatrix,digest([]byte(in.User.Token)),core.MediaMatrixPreallocated});must(t,err)
 if in.Permit.Body.ProviderScope!=scope{t.Fatal("worker scope mismatch")}
 _,store:=openStore(t,in.AppPath)
 v:=policy.RegistryVerifier{Registry:in.RegistryID,Issuer:in.Issuer,Checkpoints:store}
 svc:=Service{Store:store,Trust:in.Trust,Registry:&RegistryGate{Verifier:v,Snapshot:in.Registry,Clock:func()time.Time{return in.Now}}}
 plan,err:=svc.PrepareInitialNativeWork(in.Permit,in.WorkerKey,in.Now)
 if in.Mode=="hold"{
  if !errors.Is(err,ErrPublicationHeld){t.Fatal("nonrecoverable initial stage not held")}
  os.Exit(77)
 }
 must(t,err)
 if in.Mode=="claim"{
  if !plan.Claimed||plan.Effect.Stage!=core.EffectIntent{t.Fatal("initial claim not derived")}
  os.Exit(73)
 }
 if plan.Claimed{t.Fatal("initial lease was not resumed")}
 ctx,cancel:=context.WithTimeout(context.Background(),35*time.Second);defer cancel()
 slot:=&publisherCustody{Path:in.CryptoPath,Key:in.PickleKey}
 endpoint:=resumePublisher(t,ctx,slot,in.User,ap)
 mf.Must(t,mf.CheckRoom(ctx,endpoint,in.Room,in.Pins),"initial worker room pins")
 confirmed,err:=svc.PrepareInitialNativeWork(in.Permit,in.WorkerKey,in.Now);must(t,err)
 if confirmed!=plan{t.Fatal("initial plan changed")}
 cmd,err:=publicationCommand(in.Permit,in.WorkerKey,"effect",plan.Fence,plan.Fence,0);must(t,err)
 var result initialWorkerResult
 switch in.Mode{
 case "allocate":
  if plan.Effect.Stage!=core.EffectIntent{t.Fatal("unexpected allocation stage")}
  unknown,err:=svc.ReserveProviderAllocation(in.Permit,cmd,in.Now);must(t,err)
  if unknown.Stage!=core.EffectAllocationUnknown||unknown.Media!=""{t.Fatal("allocation reservation not durable")}
  matrixJSON(t,"POST","/_matrix/media/v1/create",in.User.Token,map[string]any{},&result.Allocation)
  _=mediaPath(t,result.Allocation.URI)
  if result.Allocation.Expires<=time.Now().UnixMilli(){t.Fatal("invalid provider deadline")}
 case "upload":
  if plan.Effect.Stage!=core.EffectMediaReserved{t.Fatal("unexpected upload stage")}
  e,packet,err:=svc.RecoverPreallocatedProviderUpload(in.Permit,cmd,in.Now);must(t,err)
  if e!=plan.Effect||digest(packet)!=e.PacketSHA256||e.AllocationExpiresMS<=time.Now().UnixMilli(){t.Fatal("upload authorization changed")}
  status,reply,err:=matrixCall("PUT","/_matrix/media/v3/upload/"+mediaPath(t,e.Media),in.User.Token,"application/octet-stream",packet);must(t,err)
  if status==409{
   var failure struct{Code string `json:"errcode"`};must(t,json.Unmarshal(reply,&failure))
   if failure.Code!="M_CANNOT_OVERWRITE_MEDIA"{t.Fatal("unexpected upload conflict")}
  }else if status!=200{t.Fatalf("unexpected upload status %d",status)}
  result.UploadStatus=status
 case "stage":
  if plan.Effect.Stage!=core.EffectMediaReady{t.Fatal("unexpected staging state")}
  e:=plan.Effect
  content,err:=canonical(struct{Message,URI,PacketSHA256,EffectID string}{e.Message,e.Media,e.PacketSHA256,e.ID});must(t,err)
  wire:=mf.Encrypt(t,ctx,endpoint,in.Room,in.Pins,string(content))
  // Persist the advanced native session before committing a publishable
  // ciphertext. An interruption before stage can waste an index, not reuse it.
  mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist staging session")
  staged,err:=svc.StageEncryptedProviderPublish(in.Permit,cmd,wire,in.Now);must(t,err)
  if staged.Stage!=core.EffectPublishPending||staged.WireSHA256!=digest(wire){t.Fatal("stage not durable")}
  os.Exit(76)
 default:t.Fatal("unknown initial role operation")
 }
 mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist initial worker custody")
 report,err:=canonical(result);must(t,err)
 must(t,os.WriteFile(in.Result,report,0600))
 os.Exit(74)
}

func initialChild(t *testing.T,ctx context.Context,in publicationInput,mode string,want int)initialWorkerResult{
 t.Helper()
 in.Mode=mode;in.Result=filepath.Join(t.TempDir(),"observed.json")
 roleChild(t,ctx,"TestInitialPreparationChild","initial-preparation",in,want)
 if want!=74{
  if _,err:=os.Stat(in.Result);!os.IsNotExist(err){t.Fatal("unexpected provider response handoff")}
  return initialWorkerResult{}
 }
 raw,err:=os.ReadFile(in.Result);must(t,err)
 var out initialWorkerResult;must(t,json.Unmarshal(raw,&out))
 return out
}

type initialWorkerOutcome struct{
 Intent,Reserved,Ready,Staged core.ProviderEffect
 Packet,Clear,Wire []byte
}
func independentInitialPreparation(t *testing.T,ctx context.Context,slot *publisherCustody,endpoint *mf.Endpoint,in publicationInput,f fixture,w fixtureWorker,recipient matrixUser,svc Service,expectedPacket []byte)initialWorkerOutcome{
 t.Helper()
 mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist initial sender custody")
 endpoint.Machine.Destroy()
 must(t,slot.DB.Close());slot.DB=nil
 in.CryptoPath=slot.Path;in.PickleKey=slot.Key
 in.User=matrixUser{string(endpoint.Client.UserID),endpoint.Client.AccessToken,string(endpoint.Client.DeviceID)}
 in.Permit=w.Permit;in.WorkerKey=w.Key
 var out initialWorkerOutcome
 initialChild(t,ctx,in,"claim",73)
 db,store:=openStore(t,in.AppPath);svc.Store=store
 record,ok,err:=store.Read(f.grant.Body.Message);must(t,err)
 if !ok||record.State!=core.Sending||record.Version!=2{t.Fatal("initial claim absent")}
 out.Intent,ok,err=store.ReadFixtureEffect(record.ID);must(t,err)
 if !ok||out.Intent.Stage!=core.EffectIntent||out.Intent.PacketSHA256!=digest(expectedPacket){t.Fatal("initial intent absent")}
 must(t,db.Close())
 observed:=initialChild(t,ctx,in,"allocate",74)
 if observed.Allocation.URI==""||observed.UploadStatus!=0{t.Fatal("allocation response absent")}
 // Explicitly test the unknown state without feeding the response to the
 // restarted worker. Positive continuation below needs the separately
 // admitted observed response; no automatic recovery of a lost create.
 initialChild(t,ctx,in,"hold",77)
 db,store=openStore(t,in.AppPath);svc.Store=store
 unknown,ok,err:=store.ReadFixtureEffect(record.ID);must(t,err)
 if !ok||unknown.Stage!=core.EffectAllocationUnknown||unknown.Media!=""||unknown.ID!=out.Intent.ID{t.Fatal("unknown create hold changed")}
 status,_,err:=matrixCall("GET","/_matrix/client/v1/media/download/"+mediaPath(t,observed.Allocation.URI)+"?timeout_ms=0",recipient.Token,"",nil);must(t,err)
 if status!=404&&status!=504{t.Fatalf("unexpected pending media status %d",status)}
 cmd,err:=publicationCommand(w.Permit,w.Key,"effect",record.Version,record.Version,0);must(t,err)
 // This is the harness verifier of a trusted observed response, not a
 // provider-native independent allocation ownership proof.
 proof:=observerProof(t,f,unknown,observed.Allocation.URI,"","allocation_verified",in.Now)
 proof.Body.AllocationExpiresMS=observed.Allocation.Expires
 proof.Signature,err=sign(f.observer,"provider-observation",proof.Body);must(t,err)
 out.Reserved,err=svc.RecordProviderAllocation(w.Permit,cmd,proof,in.Now);must(t,err)
 must(t,db.Close())
 first:=initialChild(t,ctx,in,"upload",74)
 again:=initialChild(t,ctx,in,"upload",74)
 if first.UploadStatus!=200||again.UploadStatus!=409{t.Fatal("same-address native upload replay mismatch")}
 db,store=openStore(t,in.AppPath);svc.Store=store
 current,ok,err:=store.ReadFixtureEffect(record.ID);must(t,err)
 if !ok||current!=out.Reserved{t.Fatal("upload worker advanced journal without observer")}
 out.Packet=downloadCiphertext(t,recipient,current.Media)
 if !bytes.Equal(out.Packet,expectedPacket){t.Fatal("recipient media readback mismatch")}
 out.Ready,err=svc.RecordProviderMedia(w.Permit,cmd,observerProof(t,f,current,current.Media,"","media_verified",in.Now),in.Now);must(t,err)
 must(t,db.Close())
 initialChild(t,ctx,in,"stage",76)
 initialChild(t,ctx,in,"hold",77)
 db,store=openStore(t,in.AppPath);svc.Store=store
 out.Staged,out.Wire,err=svc.RecoverEncryptedProviderPublish(w.Permit,cmd,in.Now);must(t,err)
 if out.Staged.ID!=out.Intent.ID||out.Staged.Media!=out.Reserved.Media||out.Staged.WireSHA256!=digest(out.Wire){t.Fatal("staged recovery mismatch")}
 out.Clear,err=canonical(struct{Message,URI,PacketSHA256,EffectID string}{out.Staged.Message,out.Staged.Media,out.Staged.PacketSHA256,out.Staged.ID});must(t,err)
 must(t,db.Close())
 return out
}
