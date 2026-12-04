//go:build linux

package artifactintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "math/rand"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

type allocationFaultInput struct{
 Path string
 Boundary string
 Witness string
 Sender matrixUser
 Trust Trust
 Registry policy.SignedRegistrySnapshot
 Issuer []byte
 Now time.Time
 Permit SignedWorkerGrant
 Command SignedWorkerCommand
}
type allocationFaultWitness struct{
 URI string `json:"content_uri"`
 Expires int64 `json:"unused_expires_at"`
}
type allocationFaultRow struct{
 Boundary string `json:"boundary"`
 Bytes int `json:"bytes"`
 ExitCode int `json:"exit_code"`
 Held bool `json:"held"`
 GenericDenied bool `json:"generic_denied"`
 LegacyDenied bool `json:"legacy_denied"`
 WitnessPresent bool `json:"witness_present"`
 PendingStatus int `json:"pending_status"`
 Passed bool `json:"passed"`
}

func TestCanonicalAllocationFaultChild(t *testing.T){
 if os.Getenv("SM_ALLOCATION_CHILD")!="1"{t.Skip("subprocess only")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024));must(t,err)
 var in allocationFaultInput;must(t,json.Unmarshal(raw,&in))
 _,store:=openStore(t,in.Path)
 v:=policy.RegistryVerifier{Registry:"synthetic-allocation-fault",Issuer:in.Issuer,Checkpoints:store}
 svc:=Service{Store:store,Trust:in.Trust,Registry:&RegistryGate{Verifier:v,Snapshot:in.Registry,Clock:func()time.Time{return in.Now}}}
 var who struct{UserID string `json:"user_id"`;DeviceID string `json:"device_id"`}
 matrixJSON(t,"GET","/_matrix/client/v3/account/whoami",in.Sender.Token,nil,&who)
 if who.UserID!=in.Sender.ID||who.DeviceID!=in.Sender.Device{t.Fatal("allocation actor scope changed")}
 e,err:=svc.ReserveProviderAllocation(in.Permit,in.Command,in.Now);must(t,err)
 if e.Stage!=core.EffectAllocationUnknown||e.Media!=""{t.Fatal("allocation reservation not durable")}
 if in.Boundary=="before_create"{os.Exit(73)}
 if in.Boundary!="after_create_response"{t.Fatal("invalid fault boundary")}
 var w allocationFaultWitness
 matrixJSON(t,"POST","/_matrix/media/v1/create",in.Sender.Token,map[string]any{},&w)
 _=mediaPath(t,w.URI)
 if w.Expires<=time.Now().UnixMilli(){t.Fatal("invalid provider deadline")}
 // Test-only witness. No payload upload and no journal completion.
 // The recovering actor is not given this response or locator.
 raw,err=json.Marshal(w);must(t,err)
 must(t,os.WriteFile(in.Witness,raw,0600))
 os.Exit(73)
}

func TestCanonicalAllocationFaults(t *testing.T){
 if os.Getenv("SM_MATRIX_FIXTURE")!="1"{t.Skip("requires disposable Synapse")}
 block,err:=strconv.Atoi(os.Getenv("SM_ALLOCATION_BLOCK"));must(t,err)
 source,out:=os.Getenv("GITHUB_SHA"),os.Getenv("SM_ARTIFACT_OUT")
 if block<1||block>2||len(source)!=40||out==""{t.Fatal("missing source/block/output")}
 a,b:=loginFixture(t,"sender"),loginFixture(t,"recipient")
 cells:=[]allocationFaultRow{}
 for _,boundary:=range []string{"before_create","after_create_response"}{for _,size:=range []int{4096,262144}{cells=append(cells,allocationFaultRow{Boundary:boundary,Bytes:size})}}
 seed:=int64(261222+block)
 rng:=rand.New(rand.NewSource(seed));rng.Shuffle(len(cells),func(i,j int){cells[i],cells[j]=cells[j],cells[i]})
 defer func(){
  raw,err:=json.MarshalIndent(map[string]any{"version":"sm-alpha22-allocation-fault-v1","source_commit":source,"block":block,"seed":seed,"trials":cells},"","  ");must(t,err)
  must(t,os.MkdirAll(out,0700));must(t,os.WriteFile(filepath.Join(out,"allocation-fault-trials.json"),raw,0600))
 }()
 for i:=range cells{
  row:=&cells[i]
  row.Passed=t.Run(fmt.Sprintf("%02d-%s-%d",i+1,row.Boundary,row.Bytes),func(t *testing.T){
   f:=newFixture(t);packet,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader(bytes.Repeat([]byte{0x41},row.Bytes)),f.now);must(t,err)
   scope,err:=hashValue([]string{matrixOrigin,a.ID,a.Device,b.ID,b.Device,core.MediaMatrixPreallocated,digest([]byte(a.Token))});must(t,err)
   w:=newScopedWorker(t,f,"allocation-worker",scope)
   dir:=t.TempDir();path:=filepath.Join(dir,"journal.sqlite");db,store:=openStore(t,path)
   pub,priv:=key(t)
   clock:=func()time.Time{return f.now}
   v:=policy.RegistryVerifier{Registry:"synthetic-allocation-fault",Issuer:pub,Checkpoints:store}
   snap:=policy.RegistrySnapshot{Registry:v.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:f.now.Add(-time.Second).Unix(),Expires:f.now.Add(4*time.Minute).Unix()}
   raw,err:=policy.RegistrySigningBytes(snap);must(t,err)
   signed:=policy.SignedRegistrySnapshot{Body:snap,Signature:ed25519.Sign(priv,raw)}
   guard,err:=v.Authorize(signed,[]string{"grant:"+f.grant.Body.ID},clock);must(t,err)
   must(t,store.RequireFixtureTrust(guard.Scope))
   svc:=Service{Store:store,Trust:f.trust,Registry:&RegistryGate{Verifier:v,Snapshot:signed,Clock:clock}}
   r,err:=svc.Submit(packet,"submit-fault",f.now);checkState(t,r,err,core.Accepted,1)
   r,err=svc.ApplyWorker(w.Permit,w.command(t,"start-fault","start",1,0,f.now.Add(60*time.Second).Unix()),f.now);checkState(t,r,err,core.Sending,2)
   c:=w.command(t,"effect-fault","effect",2,2,0)
   intent,err:=svc.PreparePreallocatedProviderEffect(w.Permit,c,f.now);must(t,err)
   must(t,db.Close())
   in:=allocationFaultInput{Path:path,Boundary:row.Boundary,Witness:filepath.Join(dir,"response-witness"),Sender:a,Trust:f.trust,Registry:signed,Issuer:pub,Now:f.now,Permit:w.Permit,Command:c}
   raw,err=json.Marshal(in);must(t,err)
   ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second);defer cancel()
   child:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestCanonicalAllocationFaultChild$","-test.timeout=20s")
   child.Stdin=bytes.NewReader(raw)
   for _,env:=range os.Environ(){if !strings.HasPrefix(env,"SM_MATRIX_")&&!strings.HasPrefix(env,"SM_ALLOCATION_CHILD=")&&!strings.HasPrefix(env,"SM_ARTIFACT_OUT="){child.Env=append(child.Env,env)}}
   child.Env=append(child.Env,"SM_ALLOCATION_CHILD=1")
   output,err:=child.CombinedOutput();var exit *exec.ExitError
   if !errors.As(err,&exit)||exit.ExitCode()!=73{t.Fatalf("allocation child failed to reach boundary: %T, output bytes=%d",err,len(output))}
   row.ExitCode=exit.ExitCode()
   _,store=openStore(t,path);svc.Store=store
   recovered,ok,err:=store.ReadFixtureEffect(f.grant.Body.Message);must(t,err)
   if !ok||recovered.ID!=intent.ID||recovered.PacketSHA256!=digest(packet)||recovered.Stage!=core.EffectAllocationUnknown||recovered.Media!=""{t.Fatal("invalid recovered journal")}
   if _,err=svc.ReserveProviderAllocation(w.Permit,c,f.now);!errors.Is(err,core.ErrAmbiguous){t.Fatalf("unknown create repeated %v",err)}
   if _,p,err:=svc.RecoverPreallocatedProviderUpload(w.Permit,c,f.now);err==nil||p!=nil{t.Fatal("unknown create released packet")}
   row.Held=true
   if p,err:=svc.EffectPacket(w.Permit,c,f.now);err==nil||p!=nil{t.Fatal("generic packet bypass")}
   row.GenericDenied=true
   if _,p,err:=svc.ReserveProviderUpload(w.Permit,c,f.now);err==nil||p!=nil{t.Fatal("legacy upload bypass")}
   row.LegacyDenied=true
   // Only the test oracle now reads the witness; it never drives recovery.
   raw,err=os.ReadFile(in.Witness)
   if row.Boundary=="before_create"{if !os.IsNotExist(err){t.Fatal("unexpected response witness")};return}
   must(t,err)
   var witness allocationFaultWitness;must(t,json.Unmarshal(raw,&witness))
   row.WitnessPresent=true
   status,_,err:=matrixCall("GET","/_matrix/client/v1/media/download/"+mediaPath(t,witness.URI)+"?timeout_ms=1000",b.Token,"",nil);must(t,err)
   row.PendingStatus=status
   if status!=404&&status!=504{t.Fatalf("unexpected empty media response %d",status)}
  })
 }
}
