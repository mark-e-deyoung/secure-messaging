package sqliteintegration

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

func TestCanonicalPreallocatedMediaJournal(t *testing.T){
 path:=filepath.Join(t.TempDir(),"media.sqlite")
 db,s:=open(t,path)
 sender:=core.Principal{ID:"demo-sender",Role:"sender"}
 worker:=core.Principal{ID:"demo-worker",Role:"worker"}
 now:=time.Unix(1000,0)
 id,owner,scope:="media-fixture","worker-a",scopeDigest("synthetic verified scope")
 packet:=[]byte("opaque synthetic packet")
 submit:=core.Command{ID:id,OpID:"submit",Action:"submit"}
 b,err:=s.BindFixtureData(submit,core.BoundSealed,packet);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:b}).Apply(sender,submit);err!=nil{t.Fatal(err)}
 start:=core.Command{ID:id,OpID:"start",Action:"start",Expected:1}
 l,err:=s.BindFixtureLease(start,core.LeaseRequest{Owner:owner,Until:1030},now);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:l}).Apply(worker,start);err!=nil{t.Fatal(err)}
 e,err:=s.PrepareFixturePreallocatedEffect(id,owner,2,now,scope);if err!=nil||e.MediaMode!=core.MediaMatrixPreallocated||e.Stage!=core.EffectIntent{t.Fatalf("intent %+v %v",e,err)}
 media:="mxc://fixture.invalid/media_1";expiry:=now.Add(5*time.Second).UnixMilli()
 if _,err=s.RecordFixtureAllocation(id,owner,2,now,scope,media,expiry);!errors.Is(err,core.ErrEffect){t.Fatalf("no reserve %v",err)}
 if _,err=s.PrepareFixtureEffect(id,owner,2,now,scope);!errors.Is(err,core.ErrConflict){t.Fatalf("legacy prepare %v",err)}
 if _,err=s.ReserveFixtureUpload(id,owner,2,now,scope);!errors.Is(err,core.ErrEffect){t.Fatalf("legacy upload %v",err)}
 if raw,err:=s.ReadLeasedFixtureData(id,owner,2,now);!errors.Is(err,core.ErrEffect)||raw!=nil{t.Fatalf("generic leased bypass %v",err)}
 unknown,err:=s.ReserveFixtureAllocation(id,owner,2,now,scope);if err!=nil||unknown.Stage!=core.EffectAllocationUnknown{t.Fatalf("reserve %+v %v",unknown,err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 db,s=open(t,path)
 if _,err=s.ReserveFixtureAllocation(id,owner,2,now,scope);!errors.Is(err,core.ErrAmbiguous){t.Fatalf("unknown create repeated %v",err)}
 if _,raw,err:=s.RecoverFixturePreallocatedUpload(id,owner,2,now,scope);err==nil||raw!=nil{t.Fatal("bytes released before locator commit")}
 if _,err=s.RecordFixtureMedia(id,owner,2,now,scope,media);!errors.Is(err,core.ErrEffect){t.Fatalf("unallocated media %v",err)}
 for _,bad:=range []string{"https://fixture.invalid/media_1","mxc://fixture.invalid/a/b","mxc://fixture.invalid/%61","mxc://fixture.invalid/a?x=1","mxc://fixture.invalid/a#x","mxc://user@fixture.invalid/a","mxc://fixture.invalid/.."}{
  if _,err=s.RecordFixtureAllocation(id,owner,2,now,scope,bad,expiry);!errors.Is(err,core.ErrInput){t.Fatalf("invalid locator %q %v",bad,err)}
 }
 if _,err=s.RecordFixtureAllocation(id,owner,2,now,scope,media,now.UnixMilli());!errors.Is(err,core.ErrAmbiguous){t.Fatalf("expired allocation %v",err)}
 reserved,err:=s.RecordFixtureAllocation(id,owner,2,now,scope,media,expiry);if err!=nil||reserved.Stage!=core.EffectMediaReserved||reserved.Media!=media{t.Fatalf("locator %+v %v",reserved,err)}
 again,err:=s.RecordFixtureAllocation(id,owner,2,now,scope,media,expiry);if err!=nil||again!=reserved{t.Fatalf("repeat %+v %v",again,err)}
 if _,err=s.RecordFixtureAllocation(id,owner,2,now,scope,"mxc://fixture.invalid/media_2",expiry);!errors.Is(err,core.ErrConflict){t.Fatalf("changed locator %v",err)}
 if _,err=s.RecordFixtureAllocation(id,owner,2,now,scope,media,expiry+1);!errors.Is(err,core.ErrConflict){t.Fatalf("changed expiry %v",err)}
 if _,err=s.PrepareFixturePublish(id,owner,2,now,scope);!errors.Is(err,core.ErrEffect){t.Fatalf("unverified publish %v",err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 _,s=open(t,path)
 got,raw,err:=s.RecoverFixturePreallocatedUpload(id,owner,2,now,scope);if err!=nil||got!=reserved||!bytes.Equal(raw,packet){t.Fatalf("recovery %+v %v",got,err)}
 if _,raw,err=s.RecoverFixturePreallocatedUpload(id,owner,2,now.Add(5*time.Second),scope);!errors.Is(err,core.ErrAmbiguous)||raw!=nil{t.Fatalf("expired retry %v",err)}
 if _,raw,err=s.RecoverFixturePreallocatedUpload(id,owner,1,now,scope);!errors.Is(err,core.ErrLease)||raw!=nil{t.Fatalf("stale fence %v",err)}
 if _,raw,err=s.RecoverFixturePreallocatedUpload(id,owner,2,now,scopeDigest("other scope"));!errors.Is(err,core.ErrConflict)||raw!=nil{t.Fatalf("changed scope %v",err)}
 if _,err=s.RecordFixtureMedia(id,owner,2,now,scope,"mxc://fixture.invalid/media_2");!errors.Is(err,core.ErrConflict){t.Fatalf("wrong observed media %v",err)}
 verified,err:=s.RecordFixtureMedia(id,owner,2,now,scope,media);if err!=nil||verified.Stage!=core.EffectMediaReady{t.Fatalf("verified %+v %v",verified,err)}
 pending,err:=s.PrepareFixturePublish(id,owner,2,now,scope);if err!=nil||pending.Stage!=core.EffectPublishPending||pending.Media!=media{t.Fatalf("publish %+v %v",pending,err)}
}

func TestV4MigrationRejectsSealedV3(t *testing.T){
 path:=filepath.Join(t.TempDir(),"sealed-v3.sqlite")
 db,s:=open(t,path)
 cmd:=core.Command{ID:"sealed-fixture",OpID:"submit",Action:"submit"}
 b,err:=s.BindFixtureData(cmd,core.BoundSealed,[]byte("opaque synthetic"));if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:b}).Apply(core.Principal{ID:"demo-sender",Role:"sender"},cmd);err!=nil{t.Fatal(err)}
 if _,err=db.Exec("UPDATE sm_schema SET version=3 WHERE id=1");err!=nil{t.Fatal(err)}
 if err=core.MigrateFixtureSQLite3To4(db);!errors.Is(err,core.ErrMigration){t.Fatalf("active migration %v",err)}
 var version,count int
 if err=db.QueryRow("SELECT version FROM sm_schema WHERE id=1").Scan(&version);err!=nil||version!=3{t.Fatalf("partial version %d %v",version,err)}
 if err=db.QueryRow("SELECT COUNT(*) FROM sm_bound_data").Scan(&count);err!=nil||count!=1{t.Fatal("sealed bytes changed")}
 if _,err=core.NewSQLite(db);err==nil{t.Fatal("automatic migration")}
}

func TestPreallocatedFinalClockGuard(t *testing.T){
 _,s:=open(t,filepath.Join(t.TempDir(),"clock.sqlite"))
 pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
 now:=time.Unix(1000,0)
 calls:=0;cross:=false
 clock:=func()time.Time{if cross{calls++;if calls>=3{return now.Add(500*time.Millisecond)}};return now}
 verifier:=policy.RegistryVerifier{Registry:"fixture-media-clock",Issuer:pub,Checkpoints:s}
 snapshot:=policy.RegistrySnapshot{Registry:verifier.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:990,Expires:1100}
 raw,err:=policy.RegistrySigningBytes(snapshot);if err!=nil{t.Fatal(err)}
 guard,err:=verifier.Authorize(policy.SignedRegistrySnapshot{Body:snapshot,Signature:ed25519.Sign(priv,raw)},[]string{"grant:fixture"},clock);if err!=nil{t.Fatal(err)}
 if err=s.RequireFixtureTrust(guard.Scope);err!=nil{t.Fatal(err)}
 s,err=s.WithFixtureTrust(guard);if err!=nil{t.Fatal(err)}
 id,owner,scope:="clock-media","worker-a",scopeDigest("clock fixture")
 c:=core.Command{ID:id,OpID:"submit",Action:"submit"}
 b,err:=s.BindFixtureData(c,core.BoundSealed,[]byte("opaque synthetic"));if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:b}).Apply(core.Principal{ID:"demo-sender",Role:"sender"},c);err!=nil{t.Fatal(err)}
 start:=core.Command{ID:id,OpID:"start",Action:"start",Expected:1}
 l,err:=s.BindFixtureLease(start,core.LeaseRequest{Owner:owner,Until:1030},now);if err!=nil{t.Fatal(err)}
 if _,err=(core.Engine{Store:l}).Apply(core.Principal{ID:"demo-worker",Role:"worker"},start);err!=nil{t.Fatal(err)}
 if _,err=s.PrepareFixtureEncryptedPreallocatedEffect(id,owner,2,now,scope);err!=nil{t.Fatal(err)}
 if _,err=s.PrepareFixtureEncryptedEffect(id,owner,2,now,scope);!errors.Is(err,core.ErrConflict){t.Fatalf("native mode switch %v",err)}
 if _,err=s.ReserveFixtureAllocation(id,owner,2,now,scope);err!=nil{t.Fatal(err)}
 media:="mxc://fixture.invalid/media_clock"
 expiry:=now.Add(500*time.Millisecond).UnixMilli()
 cross=true
 if _,err=s.RecordFixtureAllocation(id,owner,2,now,scope,media,expiry);!errors.Is(err,core.ErrAmbiguous){t.Fatalf("allocation final expiry %v",err)}
 e,ok,err:=s.ReadFixtureEffect(id);if err!=nil||!ok||e.Stage!=core.EffectAllocationUnknown||e.Media!=""{t.Fatalf("partial allocation %+v %v",e,err)}
 cross=false;calls=0
 if _,err=s.RecordFixtureAllocation(id,owner,2,now,scope,media,expiry);err!=nil{t.Fatal(err)}
 cross=true
 if _,raw,err:=s.RecoverFixturePreallocatedUpload(id,owner,2,now,scope);!errors.Is(err,core.ErrAmbiguous)||raw!=nil{t.Fatalf("recovery final expiry %v",err)}
 if raw,err:=s.ReadLeasedFixtureData(id,owner,2,now);!errors.Is(err,core.ErrEffect)||raw!=nil{t.Fatalf("raw read bypass %v",err)}
 cross=false
 if _,err=s.RecordFixtureMedia(id,owner,2,now,scope,media);err!=nil{t.Fatal(err)}
 if _,err=s.PrepareFixturePublish(id,owner,2,now,scope);!errors.Is(err,core.ErrEffect){t.Fatalf("plain publish bypass %v",err)}
 if _,err=s.StageFixtureEncryptedPublish(id,owner,2,now,scope,[]byte("opaque encrypted fixture wire"));err!=nil{t.Fatal(err)}
}
