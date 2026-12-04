//go:build linux

package sqliteintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 crand "crypto/rand"
 "crypto/sha256"
 "database/sql"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "math/rand"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strconv"
 "strings"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 "github.com/mattn/go-sqlite3"
)

const faultID="doe-fault-fixture"
var faultTime=time.Unix(1000,0)
var faultForward=[]byte("opaque native forward fault fixture")
var faultReturn=[]byte("opaque native return fault fixture")
var faultProof=[]byte("trusted synthetic recipient proof")
var faultSender=core.Principal{ID:"demo-sender",Role:"sender"}
var faultWorker=core.Principal{ID:"demo-worker",Role:"worker"}
var faultRecipient=core.Principal{ID:"demo-recipient",Role:"recipient"}
type faultCell struct{
 Phase string `json:"phase"`
 Interruption string `json:"interruption"`
 Epoch string `json:"epoch"`
}
type faultInput struct{
 Cell faultCell
 Path string
 Issuer []byte
 Snapshot policy.SignedRegistrySnapshot
 Scope string
 Reverse string
 Acceptance core.ProviderAcceptance
 Return core.ReturnObservation
}
type faultResult struct{
 Order int `json:"order"`
 Cell faultCell `json:"cell"`
 ExitCode int `json:"exit_code"`
 ChildNS int64 `json:"child_ns"`
 RecoveryNS int64 `json:"recovery_ns"`
 Atomic bool `json:"atomic"`
 Replay bool `json:"replay"`
 StaleDenied bool `json:"stale_denied"`
 Integrity bool `json:"integrity"`
 Passed bool `json:"passed"`
}
func faultMust(t *testing.T,err error){t.Helper();if err!=nil{t.Fatal(err)}}
func faultHash(b []byte)string{h:=sha256.Sum256(b);return hex.EncodeToString(h[:])}
func faultGuard(t *testing.T,s *core.SQLite,in faultInput)*core.SQLite{
 t.Helper()
 v:=policy.RegistryVerifier{Registry:"fault-doe",Issuer:ed25519.PublicKey(in.Issuer),Checkpoints:s}
 g,err:=v.Authorize(in.Snapshot,[]string{"grant:fixture","provider:"+in.Scope,"provider:"+in.Reverse},func()time.Time{return faultTime});faultMust(t,err)
 guarded,err:=s.WithFixtureTrust(g);faultMust(t,err)
 return guarded
}
func faultSigned(t *testing.T,key ed25519.PrivateKey,b policy.RegistrySnapshot)policy.SignedRegistrySnapshot{
 t.Helper();raw,err:=policy.RegistrySigningBytes(b);faultMust(t,err)
 return policy.SignedRegistrySnapshot{Body:b,Signature:ed25519.Sign(key,raw)}
}
func faultSetup(t *testing.T,cell faultCell,path string)(faultInput,ed25519.PrivateKey){
 t.Helper()
 db,s:=open(t,path);defer db.Close()
 pub,priv,err:=ed25519.GenerateKey(crand.Reader);faultMust(t,err)
 in:=faultInput{Cell:cell,Path:path,Issuer:pub,Scope:faultHash([]byte("fault-forward")),Reverse:faultHash([]byte("fault-return"))}
 in.Snapshot=faultSigned(t,priv,policy.RegistrySnapshot{Registry:"fault-doe",Audience:policy.RegistryAudience,Epoch:1,NotBefore:990,Expires:1100})
 v:=policy.RegistryVerifier{Registry:"fault-doe",Issuer:pub,Checkpoints:s}
 g,err:=v.Authorize(in.Snapshot,[]string{"grant:fixture","provider:"+in.Scope,"provider:"+in.Reverse},func()time.Time{return faultTime});faultMust(t,err)
 faultMust(t,s.RequireFixtureTrust(g.Scope))
 s,err=s.WithFixtureTrust(g);faultMust(t,err)
 cmd:=core.Command{ID:faultID,OpID:"submit",Action:"submit"}
 b,err:=s.BindFixtureData(cmd,core.BoundSealed,[]byte("opaque synthetic packet"));faultMust(t,err)
 _,err=(core.Engine{Store:b}).Apply(faultSender,cmd);faultMust(t,err)
 start:=core.Command{ID:faultID,OpID:"start",Action:"start",Expected:1}
 l,err:=s.BindFixtureLease(start,core.LeaseRequest{Owner:"worker-a",Until:1060},faultTime);faultMust(t,err)
 _,err=(core.Engine{Store:l}).Apply(faultWorker,start);faultMust(t,err)
 e,err:=s.PrepareFixtureEncryptedEffect(faultID,"worker-a",2,faultTime,in.Scope);faultMust(t,err)
 _,err=s.ReserveFixtureUpload(faultID,"worker-a",2,faultTime,in.Scope);faultMust(t,err)
 media:="fixture://"+e.ID
 _,err=s.RecordFixtureMedia(faultID,"worker-a",2,faultTime,in.Scope,media);faultMust(t,err)
 if cell.Phase=="forward_stage"{return in,priv}
 pending,err:=s.StageFixtureEncryptedPublish(faultID,"worker-a",2,faultTime,in.Scope,faultForward);faultMust(t,err)
 in.Acceptance=core.ProviderAcceptance{EffectID:pending.ID,Scope:in.Scope,PacketSHA256:pending.PacketSHA256,Media:media,RemoteID:"fixture-event",Observation:[]byte("trusted synthetic observation"),WireSHA256:pending.WireSHA256}
 if cell.Phase=="provider_accept"{return in,priv}
 accept:=in;accept.Cell.Phase="provider_accept"
 faultMust(t,faultApply(s,accept))
 ret,err:=s.StageFixtureNativeReturn(faultID,in.Reverse,3,faultHash(faultProof),faultReturn);faultMust(t,err)
 in.Return=core.ReturnObservation{TxnID:ret.TxnID,Scope:in.Reverse,WireSHA256:ret.WireSHA256,ProofSHA256:ret.ProofSHA256,RemoteID:"fixture-return",Attestation:[]byte("trusted synthetic return observation")}
 return in,priv
}
func faultApply(s *core.SQLite,in faultInput)error{
 switch in.Cell.Phase{
 case "forward_stage":
  _,err:=s.StageFixtureEncryptedPublish(faultID,"worker-a",2,faultTime,in.Scope,faultForward);return err
 case "provider_accept":
  c:=core.Command{ID:faultID,OpID:"sent",Action:"sent",Expected:2}
  b,err:=s.BindFixtureAcceptance(c,core.LeaseRequest{Owner:"worker-a",Fence:2},faultTime,in.Acceptance);if err!=nil{return err}
  _,err=(core.Engine{Store:b}).Apply(faultWorker,c);return err
 case "return_ack":
  c:=core.Command{ID:faultID,OpID:"ack",Action:"ack",Expected:3}
  b,err:=s.BindFixtureNativeAck(c,faultProof,in.Return);if err!=nil{return err}
  _,err=(core.Engine{Store:b}).Apply(faultRecipient,c);return err
 default:return core.ErrInput
 }
}
// Exact fixture process stop after actual SQLite writes but before commit,
// via an isolated TEMP trigger. No production code crash hooks added.
func TestDOE004Child(t *testing.T){
 if os.Getenv("SM_DOE004_CHILD")!="1"{t.Skip("subprocess only")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024));faultMust(t,err)
 var in faultInput;faultMust(t,json.Unmarshal(raw,&in))
 sql.Register("sm_fault_sqlite",&sqlite3.SQLiteDriver{ConnectHook:func(conn *sqlite3.SQLiteConn)error{
  return conn.RegisterFunc("sm_fixture_interrupt",func()int{os.Exit(73);return 0},false)
 }})
 u:=url.URL{Scheme:"file",Path:filepath.ToSlash(in.Path)}
 q:=u.Query();q.Set("_busy_timeout","15000");q.Set("_journal_mode","WAL");q.Set("_synchronous","FULL");q.Set("_txlock","immediate");u.RawQuery=q.Encode()
 db,err:=sql.Open("sm_fault_sqlite",u.String());faultMust(t,err);db.SetMaxOpenConns(1)
 s,err:=core.NewSQLite(db);faultMust(t,err)
 guarded:=faultGuard(t,s,in)
 if in.Cell.Interruption=="inside_transaction"{
  trigger:="CREATE TEMP TRIGGER fixture_stop AFTER INSERT ON sm_receipts BEGIN SELECT sm_fixture_interrupt(); END"
  if in.Cell.Phase=="forward_stage"{trigger="CREATE TEMP TRIGGER fixture_stop AFTER INSERT ON sm_wire_events BEGIN SELECT sm_fixture_interrupt(); END"}
  _,err=db.Exec(trigger);faultMust(t,err)
 }
 faultMust(t,faultApply(guarded,in))
 if in.Cell.Interruption=="after_commit"{os.Exit(74)}
 t.Fatal("transaction interruption hook not reached")
}
func faultOracle(t *testing.T,db *sql.DB,s *core.SQLite,in faultInput,committed bool){
 t.Helper()
 expectedState:=core.Sending;version:=uint64(2);stage:=core.EffectMediaReady
 wires,receipts,providers,acks,leases,returns,witnesses:=0,2,0,0,1,0,0
 if in.Cell.Phase!="forward_stage"||committed{stage=core.EffectPublishPending;wires=1}
 if in.Cell.Phase=="return_ack"||(in.Cell.Phase=="provider_accept"&&committed){expectedState=core.Sent;version=3;stage=core.EffectAccepted;receipts=3;providers=1;leases=0}
 if in.Cell.Phase=="return_ack"{returns=1;if committed{expectedState=core.Acked;version=4;receipts=4;acks=1;witnesses=1}}
 record,ok,err:=s.Read(faultID);faultMust(t,err)
 if !ok||record.State!=expectedState||record.Version!=version{t.Fatalf("state %+v want %s/%d",record,expectedState,version)}
 e,ok,err:=s.ReadFixtureEffect(faultID);faultMust(t,err)
 if !ok||e.Stage!=stage{t.Fatalf("effect stage %s want %s",e.Stage,stage)}
 for _,x:=range []struct{q string;n int}{
  {"SELECT COUNT(*) FROM sm_wire_events",wires},{"SELECT COUNT(*) FROM sm_receipts",receipts},{"SELECT COUNT(*) FROM sm_bound_data WHERE kind='verified_provider_acceptance'",providers},{"SELECT COUNT(*) FROM sm_bound_data WHERE kind='verified_receipt'",acks},{"SELECT COUNT(*) FROM sm_worker_leases",leases},{"SELECT COUNT(*) FROM sm_return_events",returns},{"SELECT COUNT(*) FROM sm_return_events WHERE observation IS NOT NULL",witnesses},
 }{var n int;faultMust(t,db.QueryRow(x.q).Scan(&n));if n!=x.n{t.Fatalf("atomic oracle %s got %d want %d",x.q,n,x.n)}}
 if wires==1{var got []byte;faultMust(t,db.QueryRow("SELECT value FROM sm_wire_events WHERE id=?",faultID).Scan(&got));if !bytes.Equal(got,faultForward)||e.WireSHA256!=faultHash(got){t.Fatal("forward wire mismatch")}}
 if returns==1{var got []byte;faultMust(t,db.QueryRow("SELECT value FROM sm_return_events WHERE id=?",faultID).Scan(&got));if !bytes.Equal(got,faultReturn){t.Fatal("return wire mismatch")}}
 if acks==1{got,ok,err:=s.ReadBoundData(faultID,core.BoundReceipt);faultMust(t,err);if !ok||!bytes.Equal(got,faultProof){t.Fatal("receipt mismatch")}}
 var integrity string;faultMust(t,db.QueryRow("PRAGMA integrity_check").Scan(&integrity));if integrity!="ok"{t.Fatal("SQLite integrity check failed")}
}
func TestDOE004FaultBoundaries(t *testing.T){
 textBlock:=os.Getenv("SM_DOE004_BLOCK");if textBlock==""{t.Skip("explicit DOE only")}
 block,err:=strconv.Atoi(textBlock);faultMust(t,err)
 if block<1||block>4||runtime.GOMAXPROCS(0)!=2{t.Fatal("invalid DOE block or runtime")}
 design,err:=os.ReadFile("../doe/fault_design.json");faultMust(t,err)
 source,out:=os.Getenv("GITHUB_SHA"),os.Getenv("SM_DOE004_OUT")
 if len(source)!=40||out==""{t.Fatal("source and output required")}
 cells:=[]faultCell{}
 for _,phase:=range []string{"forward_stage","provider_accept","return_ack"}{for _,stop:=range []string{"inside_transaction","after_commit"}{for _,epoch:=range []string{"same","advanced"}{cells=append(cells,faultCell{phase,stop,epoch})}}}
 seed:=int64(261204+block);rng:=rand.New(rand.NewSource(seed));rng.Shuffle(len(cells),func(i,j int){cells[i],cells[j]=cells[j],cells[i]})
 results:=[]faultResult{}
 defer func(){
  raw,err:=json.MarshalIndent(map[string]any{"version":"sm-doe-004-v1","design_sha256":faultHash(design),"source_commit":source,"block":block,"seed":seed,"go_version":runtime.Version(),"goos":runtime.GOOS,"goarch":runtime.GOARCH,"cpus":runtime.NumCPU(),"gomaxprocs":runtime.GOMAXPROCS(0),"trials":results},"","  ");faultMust(t,err)
  faultMust(t,os.MkdirAll(out,0700));faultMust(t,os.WriteFile(filepath.Join(out,"fault-trials.json"),raw,0600))
 }()
 for i,cell:=range cells{
  row:=faultResult{Order:i+1,Cell:cell}
  row.Passed=t.Run(fmt.Sprintf("%02d-%s-%s-%s",i+1,cell.Phase,cell.Interruption,cell.Epoch),func(t *testing.T){
   path:=filepath.Join(t.TempDir(),"fault.sqlite")
   in,key:=faultSetup(t,cell,path)
   raw,err:=json.Marshal(in);faultMust(t,err)
   ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
   child:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestDOE004Child$")
   child.Stdin=bytes.NewReader(raw)
   for _,v:=range os.Environ(){if !strings.HasPrefix(v,"SM_DOE004_CHILD="){child.Env=append(child.Env,v)}}
   child.Env=append(child.Env,"SM_DOE004_CHILD=1")
   start:=time.Now();output,err:=child.CombinedOutput();row.ChildNS=time.Since(start).Nanoseconds()
   var ex *exec.ExitError
   if !errors.As(err,&ex){t.Fatalf("child did not exit at injected boundary: %v",err)}
   row.ExitCode=ex.ExitCode();want:=73;if cell.Interruption=="after_commit"{want=74}
   if row.ExitCode!=want{t.Fatalf("exit %d want %d: %s",row.ExitCode,want,output)}
   begin:=time.Now()
   db,s:=open(t,path);defer db.Close()
   faultOracle(t,db,s,in,cell.Interruption=="after_commit");row.Atomic=true
   stale:=faultGuard(t,s,in)
   if cell.Epoch=="advanced"{
    next:=in.Snapshot.Body;next.Epoch=2;next.Revoked=[]string{"grant:unrelated-fixture"}
    in.Snapshot=faultSigned(t,key,next)
    fresh:=faultGuard(t,s,in)
    if err=faultApply(stale,in);!errors.Is(err,core.ErrTrustRollback){t.Fatalf("stale epoch accepted: %v",err)}
    row.StaleDenied=true;stale=fresh
   }
   faultMust(t,faultApply(stale,in))
   faultMust(t,faultApply(stale,in))
   row.Replay=true
   faultOracle(t,db,s,in,true);row.Integrity=true
   row.RecoveryNS=time.Since(begin).Nanoseconds()
  })
  results=append(results,row)
 }
}
