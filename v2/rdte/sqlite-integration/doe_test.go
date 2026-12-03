package sqliteintegration

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "path/filepath"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 "github.com/mark-e-deyoung/secure-messaging/v2/rdte/doe"
)

// Synthetic opaque bytes, not a cryptography test. The negative control
// lacks registry enforcement and is never a production candidate.
func TestDOEStorage(t *testing.T){
 doe.Run(t,"storage",func(t *testing.T,c doe.Cell,n int)doe.Trial{
  path:=filepath.Join(t.TempDir(),"doe.sqlite")
  db,a:=open(t,path);defer db.Close()
  db2,b:=open(t,path);defer db2.Close()
  handles:=[]*core.SQLite{a,b}
  now:=time.Unix(1000,0)
  clock:=func()time.Time{return now}
  pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
  snapshot:=policy.RegistrySnapshot{Registry:"synthetic-doe",Audience:policy.RegistryAudience,Epoch:1,NotBefore:990,Expires:1100}
  raw,err:=policy.RegistrySigningBytes(snapshot);if err!=nil{t.Fatal(err)}
  signed:=policy.SignedRegistrySnapshot{Body:snapshot,Signature:ed25519.Sign(priv,raw)}
  subject:=[]string{"grant:synthetic-doe"}
  if c["guarded"]==1{
   v:=policy.RegistryVerifier{Registry:snapshot.Registry,Issuer:pub,Checkpoints:a}
   guard,err:=v.Authorize(signed,subject,clock);if err!=nil{t.Fatal(err)}
   if err=a.RequireFixtureTrust(guard.Scope);err!=nil{t.Fatal(err)}
  }
  payload:=bytes.Repeat([]byte{0x7d},c["bytes"])
  principal:=core.Principal{ID:"demo-sender",Role:"sender"}
  apply:=func(s *core.SQLite,cmd core.Command)(core.Record,error){
   if c["guarded"]==1{
    v:=policy.RegistryVerifier{Registry:snapshot.Registry,Issuer:pub,Checkpoints:s}
    g,err:=v.Authorize(signed,subject,clock);if err!=nil{return core.Record{},err}
    s,err=s.WithFixtureTrust(g);if err!=nil{return core.Record{},err}
   }
   bound,err:=s.BindFixtureData(cmd,core.BoundSealed,payload);if err!=nil{return core.Record{},err}
   return (core.Engine{Store:bound}).Apply(principal,cmd)
  }
  // One warmup on each independent database, excluded by design.
  warm:=core.Command{ID:"warmup",OpID:"warmup",Action:"submit"}
  if _,err=apply(a,warm);err!=nil{t.Fatal("storage warmup failed")}
  trial:=doe.Work(n,c["concurrency"],func(worker,i int)doe.Row{
   row:=doe.Row{PacketBytes:len(payload)}
   s:=handles[i%len(handles)]
   cmd:=core.Command{ID:doe.Label(i),OpID:doe.Label(i),Action:"submit"}
   begin:=time.Now();first,err:=apply(s,cmd);row.Phase1NS=time.Since(begin).Nanoseconds()
   if err!=nil||first.State!=core.Accepted||first.Version!=1{row.Error="submit_failed";return row}
   begin=time.Now();replay,err:=apply(handles[(i+1)%len(handles)],cmd);row.Phase2NS=time.Since(begin).Nanoseconds()
   if err!=nil||replay!=first{row.Error="replay_failed"}
   return row
  })
  // Independent untimed correctness oracle; no performance credit for
  // a partial cell or unexpected stored record/byte/receipt count.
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
