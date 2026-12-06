//go:build goolm && combined

package artifactintegration

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "syscall"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 "maunium.net/go/mautrix/crypto"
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
 // The exact same custody-first path is executed for a live competing
 // replacement and for a replacement after actual holder death.
 if in.Mode=="takeover-claim"||in.Mode=="takeover-revoked"{
  owner,err:=acquireNativeCryptoCustody(in.CryptoPath)
  if errors.Is(err,ErrCryptoCustodyBusy){os.Exit(78)}
  must(t,err)
  defer owner.Close()
  plan,err:=svc.RecoverInitialNativeWork(in.Permit,in.WorkerKey,in.Now)
  if in.Mode=="takeover-revoked"{
   if !errors.Is(err,policy.ErrRegistryDenied){t.Fatal("revoked initial worker not refused")}
   os.Exit(77)
  }
  must(t,err)
  if !plan.Claimed||plan.Effect.Stage!=core.EffectMediaReady{t.Fatal("initial takeover was not derived")}
  os.Exit(73)
 }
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
 if in.Mode=="contend"{
  if plan.Effect.Stage!=core.EffectMediaReady{t.Fatal("contender did not derive same live media-ready plan")}
  owner,err:=acquireNativeCryptoCustody(in.CryptoPath)
  if owner!=nil{_ = owner.Close()}
  if !errors.Is(err,ErrCryptoCustodyBusy){t.Fatal("same-permit contender did not observe exclusive custody")}
  os.Exit(78)
 }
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
 case "stage","stage-holder":
  if plan.Effect.Stage!=core.EffectMediaReady{t.Fatal("unexpected staging state")}
  e:=plan.Effect
  content,err:=canonical(struct{Message,URI,PacketSHA256,EffectID string}{e.Message,e.Media,e.PacketSHA256,e.ID});must(t,err)
  wire:=mf.Encrypt(t,ctx,endpoint,in.Room,in.Pins,string(content))
  // Persist the advanced native session before committing a publishable
  // ciphertext. An interruption before stage can waste an index, not reuse it.
  mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist staging session")
  if in.Mode=="stage-holder"{
   witness:=nativeStageWitness(t,wire)
   raw,err:=canonical(witness);must(t,err)
   must(t,os.WriteFile(in.Result+".pending",raw,0600))
   must(t,os.Rename(in.Result+".pending",in.Result))
   // The independent parent kills this real process while it still
   // holds the native DB inode lock. No publication or journal commit.
   time.Sleep(20*time.Second)
   t.Fatal("custody holder was not terminated")
  }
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

type stageCustodyWitness struct{
 SessionHash string
 Index uint
 WireSHA string
}
func nativeStageWitness(t *testing.T,wire []byte)stageCustodyWitness{
 t.Helper()
 var event struct{Session string `json:"session_id"`;Cipher string `json:"ciphertext"`}
 must(t,json.Unmarshal(wire,&event))
 if event.Session==""||event.Cipher==""{t.Fatal("missing native session or ciphertext")}
 index,err:=crypto.ParseMegolmMessageIndex([]byte(event.Cipher));must(t,err)
 return stageCustodyWitness{digest([]byte(event.Session)),index,digest(wire)}
}
func competeNativeCustody(t *testing.T,ctx context.Context,in publicationInput,whileHeld func(publicationInput))stageCustodyWitness{
 t.Helper()
 in.Mode="stage-holder";in.Result=filepath.Join(t.TempDir(),"abandoned-index.json")
 raw,err:=canonical(in);must(t,err)
 child:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestInitialPreparationChild$","-test.timeout=40s")
 child.Stdin=bytes.NewReader(raw);child.Stdout=io.Discard;child.Stderr=io.Discard
 for _,v:=range os.Environ(){if !strings.HasPrefix(v,"SM_MATRIX_")&&!strings.HasPrefix(v,"SM_ROLE_CHILD=")&&!strings.HasPrefix(v,"SM_ARTIFACT_OUT="){child.Env=append(child.Env,v)}}
 child.Env=append(child.Env,"SM_ROLE_CHILD=initial-preparation")
 must(t,child.Start())
 done:=make(chan error,1);go func(){done<-child.Wait()}()
 waited:=false
 defer func(){if !waited{_ = child.Process.Kill();<-done}}()
 until:=time.Now().Add(10*time.Second)
 for {
  if _,err:=os.Stat(in.Result);err==nil{break}else if !os.IsNotExist(err){t.Fatal("invalid custody witness")}
  select{case <-done:waited=true;t.Fatal("holder exited before ready");default:}
  if time.Now().After(until){t.Fatal("holder did not reach persisted index boundary")}
  time.Sleep(20*time.Millisecond)
 }
 initialChild(t,ctx,in,"contend",78)
 if whileHeld!=nil{whileHeld(in)}
 select{case <-done:waited=true;t.Fatal("holder exited before explicit kill");default:}
 must(t,child.Process.Kill())
 err=<-done;waited=true
 var exit *exec.ExitError
 if !errors.As(err,&exit){t.Fatal("holder did not terminate abruptly")}
 status,ok:=exit.Sys().(syscall.WaitStatus)
 if !ok||!status.Signaled()||status.Signal()!=syscall.SIGKILL{t.Fatal("holder termination not SIGKILL")}
 raw,err=os.ReadFile(in.Result);must(t,err)
 var witness stageCustodyWitness;must(t,json.Unmarshal(raw,&witness))
 if !validScope(witness.SessionHash)||!validScope(witness.WireSHA){t.Fatal("invalid abandoned index witness")}
 return witness
}
type initialWorkerOutcome struct{
 Intent,Reserved,Ready,Staged core.ProviderEffect
 Packet,Clear,Wire []byte
 Abandoned,Committed stageCustodyWitness
 Fence uint64
 Active fixtureWorker
 Registry policy.SignedRegistrySnapshot
}
func independentInitialPreparation(t *testing.T,ctx context.Context,slot *publisherCustody,endpoint *mf.Endpoint,in publicationInput,f fixture,w fixtureWorker,recipient matrixUser,svc Service,expectedPacket []byte,exclusive bool,takeover func(publicationInput)publicationInput,mediaObservation bool)initialWorkerOutcome{
 t.Helper()
 mf.Must(t,endpoint.Machine.FlushStore(ctx),"persist initial sender custody")
 endpoint.Machine.Destroy()
 must(t,slot.DB.Close());slot.DB=nil
 in.CryptoPath=slot.Path;in.PickleKey=slot.Key
 in.User=matrixUser{string(endpoint.Client.UserID),endpoint.Client.AccessToken,string(endpoint.Client.DeviceID)}
 in.Permit=w.Permit;in.WorkerKey=w.Key
 var out initialWorkerOutcome
 out.Active=w;out.Registry=in.Registry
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
 mediaObserver:=journalObserverInput{Mode:"media",AppPath:in.AppPath,Message:record.ID,Scope:w.Permit.Body.ProviderScope,ProviderTokenSHA:digest([]byte(in.User.Token)),User:recipient,Room:in.Room,Pins:in.Pins,Trust:f.trust,Registry:in.Registry,RegistryID:in.RegistryID,Issuer:in.Issuer,ObserverKey:f.observer,Now:in.Now}
 if mediaObservation{
  // Real pending reservation has no bytes yet: no signed media proof.
  journalObserverChild(t,ctx,mediaObserver,74)
 }
 first:=initialChild(t,ctx,in,"upload",74)
 again:=initialChild(t,ctx,in,"upload",74)
 if first.UploadStatus!=200||again.UploadStatus!=409{t.Fatal("same-address native upload replay mismatch")}
 db,store=openStore(t,in.AppPath);svc.Store=store
 current,ok,err:=store.ReadFixtureEffect(record.ID);must(t,err)
 if !ok||current!=out.Reserved{t.Fatal("upload worker advanced journal without observer")}
 out.Packet=downloadCiphertext(t,recipient,current.Media)
 if !bytes.Equal(out.Packet,expectedPacket){t.Fatal("recipient media readback mismatch")}
 if mediaObservation{
  observation:=independentJournalMedia(t,ctx,mediaObserver)
  out.Ready,err=svc.RecordProviderMedia(w.Permit,cmd,observation,in.Now);must(t,err)
 }else{
  out.Ready,err=svc.RecordProviderMedia(w.Permit,cmd,observerProof(t,f,current,current.Media,"","media_verified",in.Now),in.Now);must(t,err)
 }
 must(t,db.Close())
 if exclusive{
  var replacement publicationInput
  var whileHeld func(publicationInput)
  if takeover!=nil{
   whileHeld=func(held publicationInput){
    replacement=takeover(held)
    initialChild(t,ctx,replacement,"takeover-claim",78)
    db,store:=openStore(t,in.AppPath);defer db.Close()
    r,ok,err:=store.Read(record.ID);must(t,err)
    if !ok||r!=record{t.Fatal("live native custody contender mutated fence")}
    e,ok,err:=store.ReadFixtureEffect(record.ID);must(t,err)
    if !ok||e!=out.Ready{t.Fatal("live custody contender mutated effect")}
    var receipts int;must(t,db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts))
    if receipts!=2{t.Fatal("live custody contender created receipt")}
   }
  }
  out.Abandoned=competeNativeCustody(t,ctx,in,whileHeld)
  db,store=openStore(t,in.AppPath);svc.Store=store
  held,ok,err:=store.ReadFixtureEffect(record.ID);must(t,err)
  if !ok||held!=out.Ready{t.Fatal("abandoned encryption changed canonical journal")}
  var wireRows int;must(t,db.QueryRow("SELECT COUNT(*) FROM sm_wire_events").Scan(&wireRows))
  if wireRows!=0{t.Fatal("abandoned ciphertext became publishable")}
  must(t,db.Close())
  if takeover!=nil{
   former:=in;former.Now=replacement.Now;former.Registry=replacement.Registry
   initialChild(t,ctx,former,"takeover-revoked",77)
   initialChild(t,ctx,replacement,"takeover-claim",73)
   in=replacement
   db,store=openStore(t,in.AppPath);svc.Store=store
   r,ok,err:=store.Read(record.ID);must(t,err)
   if !ok||r.State!=core.Sending||r.Version!=record.Version+1{t.Fatal("native takeover fence absent")}
   gate:=*svc.Registry;gate.Snapshot=in.Registry;gate.Clock=func()time.Time{return in.Now};svc.Registry=&gate
   if _,err=svc.PrepareEncryptedPreallocatedProviderEffect(w.Permit,cmd,in.Now);!errors.Is(err,policy.ErrRegistryDenied){t.Fatal("old permit retained effect access")}
   record=r
   var receipts int;must(t,db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts))
   if receipts!=3{t.Fatal("native takeover did not create exactly one claim receipt")}
   must(t,db.Close())
   out.Active=fixtureWorker{in.Permit,in.WorkerKey};out.Registry=in.Registry
   cmd,err=publicationCommand(in.Permit,in.WorkerKey,"effect",record.Version,record.Version,0);must(t,err)
  }
 }
 out.Fence=record.Version
 initialChild(t,ctx,in,"stage",76)
 initialChild(t,ctx,in,"hold",77)
 db,store=openStore(t,in.AppPath);svc.Store=store
 out.Staged,out.Wire,err=svc.RecoverEncryptedProviderPublish(in.Permit,cmd,in.Now);must(t,err)
 if out.Staged.ID!=out.Intent.ID||out.Staged.Media!=out.Reserved.Media||out.Staged.WireSHA256!=digest(out.Wire){t.Fatal("staged recovery mismatch")}
 if exclusive{
  out.Committed=nativeStageWitness(t,out.Wire)
  if out.Committed.SessionHash!=out.Abandoned.SessionHash||out.Committed.Index!=out.Abandoned.Index+1||out.Committed.WireSHA==out.Abandoned.WireSHA{t.Fatal("native persisted index did not advance exactly once")}
 }
 out.Clear,err=canonical(struct{Message,URI,PacketSHA256,EffectID string}{out.Staged.Message,out.Staged.Media,out.Staged.PacketSHA256,out.Staged.ID});must(t,err)
 must(t,db.Close())
 return out
}
