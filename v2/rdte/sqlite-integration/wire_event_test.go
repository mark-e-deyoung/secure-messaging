package sqliteintegration

import (
 "bytes"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

func TestNativeWireJournalAtomicRecovery(t *testing.T){
 path:=filepath.Join(t.TempDir(),"wire.sqlite")
 db,s:=open(t,path)
 sender:=core.Principal{ID:"demo-sender",Role:"sender"}
 worker:=core.Principal{ID:"demo-worker",Role:"worker"}
 cmd:=core.Command{ID:"wire-fixture",OpID:"submit",Action:"submit"}
 b,err:=s.BindFixtureData(cmd,core.BoundSealed,[]byte("opaque synthetic packet"));if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:b}).Apply(sender,cmd);err!=nil{t.Fatal(err)}
 now:=time.Unix(1000,0)
 start:=core.Command{ID:cmd.ID,OpID:"start",Action:"start",Expected:1}
 l,err:=s.BindFixtureLease(start,core.LeaseRequest{Owner:"worker-a",Until:1010},now);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:l}).Apply(worker,start);err!=nil{t.Fatal(err)}
 scope:=scopeDigest("synthetic native wire")
 e,err:=s.PrepareFixtureEncryptedEffect(cmd.ID,"worker-a",2,now,scope);if err!=nil{t.Fatal(err)}
 if _,err=s.PrepareFixtureEffect(cmd.ID,"worker-a",2,now,scope);!errors.Is(err,core.ErrConflict){t.Fatalf("mode downgrade %v",err)}
 if _,err=s.ReserveFixtureUpload(cmd.ID,"worker-a",2,now,scope);err!=nil{t.Fatal(err)}
 media:="fixture://"+e.ID
 ready,err:=s.RecordFixtureMedia(cmd.ID,"worker-a",2,now,scope,media);if err!=nil{t.Fatal(err)}
 if _,err=s.PrepareFixturePublish(cmd.ID,"worker-a",2,now,scope);!errors.Is(err,core.ErrEffect){t.Fatalf("stage bypass %v",err)}
 if _,_,err=s.RecoverFixtureEncryptedPublish(cmd.ID,"worker-a",2,now,scope);!errors.Is(err,core.ErrEffect){t.Fatalf("premature recovery %v",err)}
 // Opaque bytes at store boundary, not a native encryption test.
 wire:=[]byte("{\"algorithm\":\"synthetic\",\"ciphertext\":\"fixture-only\"}")
 if _,err=db.Exec("CREATE TRIGGER reject_wire_stage BEFORE UPDATE ON sm_provider_effects BEGIN SELECT RAISE(ABORT, 'fixture_abort'); END");err!=nil{t.Fatal(err)}
 if _,err=s.StageFixtureEncryptedPublish(cmd.ID,"worker-a",2,now,scope,wire);err==nil{t.Fatal("failed stage returned success")}
 current,ok,err:=s.ReadFixtureEffect(cmd.ID);if err!=nil||!ok||current!=ready{t.Fatalf("partial journal %+v %v",current,err)}
 var count int
 if err=db.QueryRow("SELECT COUNT(*) FROM sm_wire_events").Scan(&count);err!=nil||count!=0{t.Fatalf("partial staged bytes %d %v",count,err)}
 if _,err=db.Exec("DROP TRIGGER reject_wire_stage");err!=nil{t.Fatal(err)}
 pending,err:=s.StageFixtureEncryptedPublish(cmd.ID,"worker-a",2,now,scope,wire);if err!=nil||pending.WireSHA256!=scopeDigest(string(wire)){t.Fatalf("stage %+v %v",pending,err)}
 if _,err=s.StageFixtureEncryptedPublish(cmd.ID,"worker-a",2,now,scope,[]byte("changed"));!errors.Is(err,core.ErrConflict){t.Fatalf("changed stage %v",err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 db,s=open(t,path)
 after:=time.Unix(1010,0)
 if _,_,err=s.RecoverFixtureEncryptedPublish(cmd.ID,"worker-a",2,after,scope);!errors.Is(err,core.ErrLease){t.Fatalf("expired recover %v",err)}
 reclaim:=core.Command{ID:cmd.ID,OpID:"reclaim",Action:"reclaim",Expected:2}
 l,err=s.BindFixtureLease(reclaim,core.LeaseRequest{Owner:"worker-b",Until:1040},after);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:l}).Apply(worker,reclaim);err!=nil{t.Fatal(err)}
 recovered,got,err:=s.RecoverFixtureEncryptedPublish(cmd.ID,"worker-b",3,after,scope)
 if err!=nil||recovered!=pending||!bytes.Equal(got,wire){t.Fatalf("recover %+v %v",recovered,err)}
 if _,_,err=s.RecoverFixtureEncryptedPublish(cmd.ID,"worker-a",2,after,scope);!errors.Is(err,core.ErrLease){t.Fatalf("stale worker %v",err)}
 if _,_,err=s.RecoverFixtureEncryptedPublish(cmd.ID,"worker-b",3,after,scopeDigest("wrong scope"));!errors.Is(err,core.ErrConflict){t.Fatalf("wrong scope %v",err)}
 finish:=core.Command{ID:cmd.ID,OpID:"finish",Action:"sent",Expected:3}
 req:=core.LeaseRequest{Owner:"worker-b",Fence:3}
 proof:=core.ProviderAcceptance{EffectID:pending.ID,Scope:scope,PacketSHA256:pending.PacketSHA256,Media:media,RemoteID:"fixture-event",Observation:[]byte("trusted synthetic observation"),WireSHA256:pending.WireSHA256}
 accept:=func(p core.ProviderAcceptance)(core.Record,error){
  bound,err:=s.BindFixtureAcceptance(finish,req,after,p);if err!=nil{return core.Record{},err}
  return (core.Engine{Store:bound}).Apply(worker,finish)
 }
 wrong:=proof;wrong.WireSHA256=""
 if _,err=accept(wrong);!errors.Is(err,core.ErrEffect){t.Fatalf("missing wire digest %v",err)}
 if _,err=db.Exec("UPDATE sm_wire_events SET value=? WHERE id=?",[]byte("corrupted"),cmd.ID);err!=nil{t.Fatal(err)}
 if _,_,err=s.RecoverFixtureEncryptedPublish(cmd.ID,"worker-b",3,after,scope);!errors.Is(err,core.ErrEffect){t.Fatalf("corrupt bytes recovery %v",err)}
 if _,err=accept(proof);!errors.Is(err,core.ErrEffect){t.Fatalf("corrupt bytes accepted %v",err)}
 if _,err=db.Exec("UPDATE sm_wire_events SET value=? WHERE id=?",wire,cmd.ID);err!=nil{t.Fatal(err)}
 final,err:=accept(proof);if err!=nil||final.State!=core.Sent||final.Version!=4{t.Fatalf("finish %+v %v",final,err)}
 replay,err:=accept(proof);if err!=nil||replay!=final{t.Fatalf("acceptance replay %+v %v",replay,err)}
}
func TestNativeWireSchemaDowngradeRefused(t *testing.T){
 db,_:=open(t,filepath.Join(t.TempDir(),"legacy.sqlite"))
 if _,err:=db.Exec("UPDATE sm_schema SET version=1 WHERE id=1");err!=nil{t.Fatal(err)}
 if _,err:=core.NewSQLite(db);err==nil{t.Fatal("legacy schema silently admitted")}
 var version int
 if err:=db.QueryRow("SELECT version FROM sm_schema WHERE id=1").Scan(&version);err!=nil||version!=1{t.Fatalf("legacy version modified %d %v",version,err)}
}
