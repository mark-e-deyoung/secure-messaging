package sqliteintegration

import (
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

func scopeDigest(s string)string{h:=sha256.Sum256([]byte(s));return hex.EncodeToString(h[:])}
func fixtureProviderAcceptance(t *testing.T,s *core.SQLite,id,owner string,fence uint64,now time.Time)core.ProviderAcceptance{
 t.Helper()
 scope:=scopeDigest("trusted fixture scope")
 e,err:=s.PrepareFixtureEffect(id,owner,fence,now,scope);if err!=nil{t.Fatal(err)}
 if _,err=s.ReserveFixtureUpload(id,owner,fence,now,scope);err!=nil{t.Fatal(err)}
 if _,err=s.ReserveFixtureUpload(id,owner,fence,now,scope);!errors.Is(err,core.ErrAmbiguous){t.Fatalf("duplicate reservation %v",err)}
 media:="fixture://"+e.ID
 if _,err=s.RecordFixtureMedia(id,owner,fence,now,scope,media);err!=nil{t.Fatal(err)}
 pending,err:=s.PrepareFixturePublish(id,owner,fence,now,scope);if err!=nil{t.Fatal(err)}
 return core.ProviderAcceptance{EffectID:pending.ID,Scope:scope,PacketSHA256:pending.PacketSHA256,Media:media,RemoteID:"fixture-event-"+pending.ID,Observation:[]byte("trusted synthetic external observation")}
}
func TestProviderJournalAtomicAcceptance(t *testing.T){
 path:=filepath.Join(t.TempDir(),"provider.sqlite")
 db,s:=open(t,path)
 sender:=core.Principal{ID:"demo-sender",Role:"sender"}
 worker:=core.Principal{ID:"demo-worker",Role:"worker"}
 cmd:=core.Command{ID:"provider-fixture",OpID:"submit",Action:"submit"}
 b,err:=s.BindFixtureData(cmd,core.BoundSealed,[]byte("opaque synthetic packet"));if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:b}).Apply(sender,cmd);err!=nil{t.Fatal(err)}
 now:=time.Unix(1000,0)
 start:=core.Command{ID:cmd.ID,OpID:"start",Action:"start",Expected:1}
 l,err:=s.BindFixtureLease(start,core.LeaseRequest{Owner:"worker-a",Until:1030},now);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:l}).Apply(worker,start);err!=nil{t.Fatal(err)}
 scope:=scopeDigest("original verified session")
 e,err:=s.PrepareFixtureEffect(cmd.ID,"worker-a",2,now,scope);if err!=nil{t.Fatal(err)}
 if _,err=s.PrepareFixtureEffect(cmd.ID,"worker-a",2,now,scopeDigest("changed session"));!errors.Is(err,core.ErrConflict){t.Fatalf("changed scope %v",err)}
 if _,err=s.ReserveFixtureUpload(cmd.ID,"worker-a",2,now,scope);err!=nil{t.Fatal(err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 db,s=open(t,path)
 recovered,ok,err:=s.ReadFixtureEffect(cmd.ID);if err!=nil||!ok||recovered.ID!=e.ID||recovered.Stage!=core.EffectUploadUnknown{t.Fatalf("recovered %+v %v",recovered,err)}
 if _,err=s.ReserveFixtureUpload(cmd.ID,"worker-a",2,now,scope);!errors.Is(err,core.ErrAmbiguous){t.Fatalf("uncertain upload replay %v",err)}
 media:="fixture://"+e.ID
 if _,err=s.RecordFixtureMedia(cmd.ID,"worker-a",2,now,scope,media);err!=nil{t.Fatal(err)}
 if _,err=s.RecordFixtureMedia(cmd.ID,"worker-a",2,now,scope,"fixture://changed");!errors.Is(err,core.ErrConflict){t.Fatalf("changed media %v",err)}
 pending,err:=s.PrepareFixturePublish(cmd.ID,"worker-a",2,now,scope);if err!=nil{t.Fatal(err)}
 again,err:=s.PrepareFixturePublish(cmd.ID,"worker-a",2,now,scope);if err!=nil||again!=pending{t.Fatalf("stable publish %+v %v",again,err)}
 finish:=core.Command{ID:cmd.ID,OpID:"sent",Action:"sent",Expected:2}
 req:=core.LeaseRequest{Owner:"worker-a",Fence:2}
 plain,err:=s.BindFixtureLease(finish,req,now);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:plain}).Apply(worker,finish);!errors.Is(err,core.ErrDenied){t.Fatalf("bare finish %v",err)}
 proof:=core.ProviderAcceptance{EffectID:e.ID,Scope:scope,PacketSHA256:e.PacketSHA256,Media:media,RemoteID:"fixture-event-"+e.ID,Observation:[]byte("trusted synthetic observation")}
 bad:=proof;bad.Media="fixture://changed"
 bind,err:=s.BindFixtureAcceptance(finish,req,now,bad);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:bind}).Apply(worker,finish);!errors.Is(err,core.ErrEffect){t.Fatalf("wrong binding %v",err)}
 bind,err=s.BindFixtureAcceptance(finish,req,now,proof);if err!=nil{t.Fatal(err)}
 if _,err=db.Exec("CREATE TRIGGER reject_provider_state BEFORE INSERT ON sm_receipts BEGIN SELECT RAISE(ABORT, 'fixture_abort'); END");err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:bind}).Apply(worker,finish);err==nil{t.Fatal("failed receipt returned success")}
 current,ok,err:=s.ReadFixtureEffect(cmd.ID);if err!=nil||!ok||current!=pending{t.Fatalf("partial effect %+v %v",current,err)}
 if _,ok,err=s.ReadBoundData(cmd.ID,core.BoundProvider);err!=nil||ok{t.Fatalf("partial provider proof %v %v",ok,err)}
 if _,err=db.Exec("DROP TRIGGER reject_provider_state");err!=nil{t.Fatal(err)}
 final,err:=(core.Engine{Store:bind}).Apply(worker,finish);if err!=nil||final.State!=core.Sent||final.Version!=3{t.Fatalf("finish %+v %v",final,err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 _,s=open(t,path)
 bind,err=s.BindFixtureAcceptance(finish,req,now,proof);if err!=nil{t.Fatal(err)}
 replay,err:=(core.Engine{Store:bind}).Apply(worker,finish);if err!=nil||replay!=final{t.Fatalf("replay %+v %v",replay,err)}
 bad=proof;bad.Observation=[]byte("changed observation")
 bind,err=s.BindFixtureAcceptance(finish,req,now,bad);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:bind}).Apply(worker,finish);!errors.Is(err,core.ErrConflict){t.Fatalf("changed receipt replay %v",err)}
 current,ok,err=s.ReadFixtureEffect(cmd.ID);if err!=nil||!ok||current.Stage!=core.EffectAccepted||current.RemoteID!=proof.RemoteID{t.Fatalf("accepted effect %+v %v",current,err)}
}
