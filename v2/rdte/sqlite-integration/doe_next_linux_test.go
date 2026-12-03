//go:build linux

package sqliteintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "errors"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 "github.com/mark-e-deyoung/secure-messaging/v2/rdte/doe"
)

func TestDOEWriter(t *testing.T){
 doe.RunNext(t,"writer",func(t *testing.T,c doe.Cell,n int)doe.NextTrial{
  path:=filepath.Join(t.TempDir(),"doe.sqlite")
  db,a:=open(t,path);defer db.Close()
  db2,b:=open(t,path);defer db2.Close()
  handles:=[]*core.SQLite{a,b}
  now:=time.Unix(1000,0);clock:=func()time.Time{return now}
  pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
  snapshot:=policy.RegistrySnapshot{Registry:"synthetic-doe",Audience:policy.RegistryAudience,Epoch:1,NotBefore:990,Expires:1100}
  raw,err:=policy.RegistrySigningBytes(snapshot);if err!=nil{t.Fatal(err)}
  signed:=policy.SignedRegistrySnapshot{Body:snapshot,Signature:ed25519.Sign(priv,raw)}
  subject:=[]string{"grant:synthetic-doe"}
  v:=policy.RegistryVerifier{Registry:snapshot.Registry,Issuer:pub,Checkpoints:a}
  guard,err:=v.Authorize(signed,subject,clock);if err!=nil{t.Fatal(err)}
  if err=a.RequireFixtureTrust(guard.Scope);err!=nil{t.Fatal(err)}
  payload:=bytes.Repeat([]byte{0x7d},c["bytes"])
  principal:=core.Principal{ID:"demo-sender",Role:"sender"}
  var queue *core.WriterQueue
  if c["queue"]==1{queue,err=core.NewWriterQueue(8);if err!=nil{t.Fatal(err)};defer queue.Close()}
  apply:=func(s *core.SQLite,cmd core.Command)core.WriteResult{
   // Both conditions verify the same signed registry and execute the same
   // protected transaction. Queueing never pre-authorizes a future write.
   run:=func()(core.Record,error){
    v:=policy.RegistryVerifier{Registry:snapshot.Registry,Issuer:pub,Checkpoints:s}
    g,err:=v.Authorize(signed,subject,clock);if err!=nil{return core.Record{},err}
    secured,err:=s.WithFixtureTrust(g);if err!=nil{return core.Record{},err}
    bound,err:=secured.BindFixtureData(cmd,core.BoundSealed,payload);if err!=nil{return core.Record{},err}
    return (core.Engine{Store:bound}).Apply(principal,cmd)
   }
   if queue!=nil{return queue.Do(context.Background(),run)}
   rec,err:=run();return core.WriteResult{Record:rec,Err:err}
  }
  warm:=core.Command{ID:"warmup",OpID:"warmup",Action:"submit"}
  if got:=apply(a,warm);got.Err!=nil{t.Fatal("warmup failed",got.Err)}
  waits:=make([]int64,n)
  trial:=doe.MeasureNext(t,func()doe.NextTrial{
   work:=doe.Work(n,c["concurrency"],func(worker,i int)doe.Row{
    row:=doe.Row{PacketBytes:len(payload)}
    cmd:=core.Command{ID:doe.Label(i),OpID:doe.Label(i),Action:"submit"}
    begin:=time.Now();first:=apply(handles[i%2],cmd);row.Phase1NS=time.Since(begin).Nanoseconds()
    waits[i]=first.Wait.Nanoseconds()
    if first.Err!=nil||first.Record.State!=core.Accepted||first.Record.Version!=1{row.Error="submit_failed";return row}
    begin=time.Now();replay:=apply(handles[(i+1)%2],cmd);row.Phase2NS=time.Since(begin).Nanoseconds()
    waits[i]+=replay.Wait.Nanoseconds()
    if replay.Err!=nil||replay.Record!=first.Record{row.Error="replay_failed"}
    return row
   })
   rows:=make([]doe.NextRow,n);for i,row:=range work.Rows{rows[i]=doe.NextRow{Row:row,QueueWaitNS:waits[i]}}
   return doe.NextTrial{WallNS:work.WallNS,Rows:rows}
  })
  // Independent state/receipt and sealed-byte oracle, outside timing.
  for i:=0;i<n;i++{
   id:=doe.Label(i);r,ok,err:=b.Read(id)
   if err!=nil||!ok||r.State!=core.Accepted||r.Version!=1{trial.CheckError="state_mismatch";break}
   got,ok,err:=b.ReadBoundData(id,core.BoundSealed)
   if err!=nil||!ok||!bytes.Equal(got,payload){trial.CheckError="sealed_bytes_mismatch";break}
  }
  var records,receipts int
  if db.QueryRow("SELECT COUNT(*) FROM sm_records").Scan(&records)!=nil||db.QueryRow("SELECT COUNT(*) FROM sm_receipts").Scan(&receipts)!=nil||records!=n+1||receipts!=n+1{trial.CheckError="row_count_mismatch"}
  var integrity string
  if db.QueryRow("PRAGMA integrity_check").Scan(&integrity)!=nil||integrity!="ok"{trial.CheckError="integrity_failed"}
  return trial
 })
}

// Queue admission is not authority: an already waiting callback must not
// use the old snapshot after a newer revocation commits on another handle.
func TestWriterQueueRevocationAndRollback(t *testing.T){
 path:=filepath.Join(t.TempDir(),"queue.sqlite")
 db,s:=open(t,path)
 _,second:=open(t,path)
 pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
 v:=policy.RegistryVerifier{Registry:"synthetic-queue",Issuer:pub,Checkpoints:second}
 now:=time.Unix(1000,0);clock:=func()time.Time{return now}
 b:=policy.RegistrySnapshot{Registry:v.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:990,Expires:1100}
 signed:=func(b policy.RegistrySnapshot)policy.SignedRegistrySnapshot{
  raw,err:=policy.RegistrySigningBytes(b);if err!=nil{t.Fatal(err)}
  return policy.SignedRegistrySnapshot{Body:b,Signature:ed25519.Sign(priv,raw)}
 }
 one:=signed(b)
 g,err:=v.Authorize(one,[]string{"grant:old"},clock);if err!=nil{t.Fatal(err)}
 if err=s.RequireFixtureTrust(g.Scope);err!=nil{t.Fatal(err)}
 q,err:=core.NewWriterQueue(8);if err!=nil{t.Fatal(err)}
 entered,release:=make(chan struct{}),make(chan struct{})
 first,stale:=make(chan core.WriteResult,1),make(chan core.WriteResult,1)
 go func(){first<-q.Do(context.Background(),func()(core.Record,error){close(entered);<-release;return core.Record{},nil})}()
 <-entered
 principal:=core.Principal{ID:"demo-sender",Role:"sender"}
 command:=core.Command{ID:"queued-fixture",OpID:"submit",Action:"submit"}
 apply:=func(g core.TrustUse)(core.Record,error){
  bound,err:=s.WithFixtureTrust(g);if err!=nil{return core.Record{},err}
  return (core.Engine{Store:bound}).Apply(principal,command)
 }
 // Authorize before enqueue as an intentionally stale guard. Even this
 // incorrect outer preflight cannot pass the protected transaction.
 go func(){stale<-q.Do(context.Background(),func()(core.Record,error){return apply(g)})}()
 deadline:=time.Now().Add(2*time.Second)
 for q.Pending()!=1{
  if time.Now().After(deadline){close(release);q.Close();t.Fatal("stale callback not queued")}
  time.Sleep(time.Millisecond)
 }
 b.Epoch=2;b.Revoked=[]string{"grant:old"};two:=signed(b)
 observeErr:=v.Observe(two,[]string{"grant:old"},now)
 close(release);<-first
 denied:=<-stale
 defer q.Close()
 if !errors.Is(observeErr,policy.ErrRegistryDenied)||!errors.Is(denied.Err,core.ErrTrustRollback){t.Fatalf("revocation/queued denial %v %v",observeErr,denied.Err)}
 if _,ok,err:=s.Read(command.ID);err!=nil||ok{t.Fatalf("stale record %v %v",ok,err)}
 fresh,err:=v.Authorize(two,[]string{"grant:new"},clock);if err!=nil{t.Fatal(err)}
 if _,err=db.Exec("CREATE TRIGGER reject_queue_receipt BEFORE INSERT ON sm_receipts BEGIN SELECT RAISE(ABORT, 'fixture_abort'); END");err!=nil{t.Fatal(err)}
 if got:=q.Do(context.Background(),func()(core.Record,error){return apply(fresh)});got.Err==nil{t.Fatal("failed receipt returned success")}
 if _,ok,err:=s.Read(command.ID);ok||err!=nil{t.Fatalf("partial queued record %v %v",ok,err)}
 if _,err=db.Exec("DROP TRIGGER reject_queue_receipt");err!=nil{t.Fatal(err)}
 got:=q.Do(context.Background(),func()(core.Record,error){return apply(fresh)})
 if got.Err!=nil||got.Record.Version!=1{t.Fatalf("retry %+v",got)}
 replay:=q.Do(context.Background(),func()(core.Record,error){return apply(fresh)})
 if replay.Err!=nil||replay.Record!=got.Record{t.Fatalf("replay %+v",replay)}
}
