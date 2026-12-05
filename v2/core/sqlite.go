package core

import (
 "bytes"
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "fmt"
 "time"
)

// SQLite is a metadata and sealed-fixture-byte RDTE store. The host supplies a registered,
// qualified database/sql driver and an isolated local database. Only caller-verified ciphertext and signed receipt bytes may be bound to
// fixture operations; never pass plaintext or credentials.
// Production storage encryption, schema migration and recovery are separate gates.
type SQLite struct { db *sql.DB; trust *TrustUse }
// Version 4 adds versioned preallocated-media effect intent. Old writers
// must not bypass its invariants. Migration requires explicit admission.
const schemaVersion = 4

func NewSQLite(db *sql.DB) (*SQLite,error) {
 if db==nil {return nil,ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
 defer cancel()
 tx,err:=db.BeginTx(ctx,nil)
 if err!=nil {return nil,err}
 defer tx.Rollback()
 for _,q:=range []string{
  "CREATE TABLE IF NOT EXISTS sm_schema (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL)",
  "INSERT INTO sm_schema(id,version) VALUES(1,4) ON CONFLICT(id) DO NOTHING",
 } {if _,err=tx.ExecContext(ctx,q);err!=nil{return nil,err}}
 var version int
 if err=tx.QueryRowContext(ctx,"SELECT version FROM sm_schema WHERE id=1").Scan(&version);err!=nil{return nil,err}
 if version!=schemaVersion{return nil,fmt.Errorf("unsupported_store_schema")}
 for _,q:=range []string{
  "CREATE TABLE IF NOT EXISTS sm_records (id TEXT PRIMARY KEY NOT NULL, record BLOB NOT NULL)",
  "CREATE TABLE IF NOT EXISTS sm_receipts (principal TEXT NOT NULL, operation TEXT NOT NULL, command BLOB NOT NULL, result BLOB NOT NULL, PRIMARY KEY(principal,operation))",
  "CREATE TABLE IF NOT EXISTS sm_bound_data (id TEXT NOT NULL, kind TEXT NOT NULL, value BLOB NOT NULL, PRIMARY KEY(id,kind))",
  "CREATE TABLE IF NOT EXISTS sm_worker_leases (id TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL, fence INTEGER NOT NULL, expires INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS sm_lease_operations (principal TEXT NOT NULL, operation TEXT NOT NULL, request BLOB NOT NULL, PRIMARY KEY(principal,operation))",
  "CREATE TABLE IF NOT EXISTS sm_provider_effects (id TEXT PRIMARY KEY NOT NULL, record BLOB NOT NULL)",
  "CREATE TABLE IF NOT EXISTS sm_wire_events (id TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL)",
  returnEventDDL,
  "CREATE TABLE IF NOT EXISTS sm_trust_checkpoints (scope TEXT PRIMARY KEY NOT NULL, record BLOB NOT NULL)",
  "CREATE TABLE IF NOT EXISTS sm_trust_requirement (id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL)",
 } {if _,err=tx.ExecContext(ctx,q);err!=nil{return nil,err}}
 if err=tx.Commit();err!=nil{return nil,err}
 return &SQLite{db:db},nil
}

type rowQueryer interface { QueryRowContext(context.Context,string,...any)*sql.Row }

func sqliteRead(ctx context.Context,q rowQueryer,id string)(Record,bool,error){
 var raw []byte
 err:=q.QueryRowContext(ctx,"SELECT record FROM sm_records WHERE id=?",id).Scan(&raw)
 if errors.Is(err,sql.ErrNoRows){return Record{},false,nil}
 if err!=nil{return Record{},false,err}
 var r Record
 if err=json.Unmarshal(raw,&r);err!=nil{return Record{},false,fmt.Errorf("corrupt_store_record: %w",err)}
 if r.ID!=id||r.Version==0{return Record{},false,fmt.Errorf("corrupt_store_record")}
 return r,true,nil
}
func (s *SQLite) Read(id string)(Record,bool,error){
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
 defer cancel()
 return sqliteRead(ctx,s.db,id)
}

// BoundKind identifies opaque bytes admitted by a higher-level verifier.
// The storage layer cannot determine whether bytes are encrypted or signatures
// are authentic; never expose BindFixtureData directly to an untrusted caller.
type BoundKind string
const (
 BoundSealed BoundKind = "sealed_artifact"
 BoundReceipt BoundKind = "verified_receipt"
 BoundProvider BoundKind = "verified_provider_acceptance"
 maxBoundData = 2 * 1024 * 1024
)
type boundStore struct {
 store *SQLite
 cmd Command
 kind BoundKind
 data []byte
 returnProof *ReturnObservation
}
func (s *SQLite) BindFixtureData(cmd Command,kind BoundKind,data []byte)(Store,error){
 if cmd.Validate()!=nil||len(data)==0||len(data)>maxBoundData||
  !((kind==BoundSealed&&cmd.Action=="submit")||(kind==BoundReceipt&&cmd.Action=="ack")) {
  return nil,ErrInput
 }
 return &boundStore{store:s,cmd:cmd,kind:kind,data:append([]byte(nil),data...)},nil
}
func(b *boundStore) Read(id string)(Record,bool,error){return b.store.Read(id)}
func(b *boundStore) Apply(key OperationKey,cmd Command,decide func(Record,bool)(Record,error))(Record,error){
 if cmd!=b.cmd{return Record{},ErrDenied}
 return b.store.apply(key,cmd,decide,b.kind,b.data,nil,b.returnProof)
}
func readBound(ctx context.Context,q rowQueryer,id string,kind BoundKind)([]byte,bool,error){
 var raw []byte
 err:=q.QueryRowContext(ctx,"SELECT value FROM sm_bound_data WHERE id=? AND kind=?",id,string(kind)).Scan(&raw)
 if errors.Is(err,sql.ErrNoRows){return nil,false,nil}
 if err!=nil{return nil,false,err}
 if len(raw)==0||len(raw)>maxBoundData{return nil,false,fmt.Errorf("corrupt_bound_data")}
 return raw,true,nil
}
func(s *SQLite) ReadBoundData(id string,kind BoundKind)([]byte,bool,error){
 if !validID(id)||(kind!=BoundSealed&&kind!=BoundReceipt&&kind!=BoundProvider){return nil,false,ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
 defer cancel()
 return readBound(ctx,s.db,id,kind)
}
func (s *SQLite) Apply(key OperationKey,cmd Command,decide func(Record,bool)(Record,error))(Record,error){
 return s.apply(key,cmd,decide,"",nil,nil,nil)
}
func (s *SQLite) apply(key OperationKey,cmd Command,decide func(Record,bool)(Record,error),kind BoundKind,data []byte,lease *leaseInput,returnProof *ReturnObservation)(Record,error){
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
 defer cancel()
 tx,err:=s.db.BeginTx(ctx,nil)
 if err!=nil{return Record{},err}
 defer tx.Rollback()

 // First statement is a write, not a read. SQLite acquires its writer
 // reservation before we read receipts or records; no read-to-write
 // snapshot upgrade. A busy/timeout/commit error is NOT acceptance.
 result,err:=tx.ExecContext(ctx,"UPDATE sm_schema SET version=version WHERE id=1 AND version=?",schemaVersion)
 if err!=nil{return Record{},err}
 n,err:=result.RowsAffected()
 if err!=nil{return Record{},err}
 if n!=1{return Record{},fmt.Errorf("unsupported_store_schema")}
 trustedNow,err:=s.checkTrust(ctx,tx);if err!=nil{return Record{},err}
 if lease!=nil&&!trustedNow.IsZero(){copyLease:=*lease;copyLease.Now=trustedNow.Unix();lease=&copyLease}

 // A sealed submission/ack must be replayed with exactly the original bound
 // bytes. A metadata-only call cannot bypass that requirement. The higher
 // layer verifies policy and signatures before constructing a bound Store.
 var expectedKind BoundKind
 switch cmd.Action {case "submit":expectedKind=BoundSealed;case "ack":expectedKind=BoundReceipt;case "sent":expectedKind=BoundProvider}
 var existingBound []byte
 var hasBound bool
 if expectedKind!=""{
  existingBound,hasBound,err=readBound(ctx,tx,cmd.ID,expectedKind)
  if err!=nil{return Record{},err}
  if hasBound&&(kind!=expectedKind||!bytes.Equal(existingBound,data)){return Record{},ErrConflict}
 }
 if cmd.Action=="ack"{
  _,hasSealed,e:=readBound(ctx,tx,cmd.ID,BoundSealed)
  if e!=nil{return Record{},e}
  if hasSealed&&kind!=BoundReceipt{return Record{},ErrDenied}
  if !hasSealed&&kind==BoundReceipt{return Record{},ErrDenied}
  if err=s.checkReturnAck(ctx,tx,cmd,data,returnProof);err!=nil{return Record{},err}
 }else if returnProof!=nil{return Record{},ErrDenied}
 if workerAction(cmd.Action){
  _,sealed,e:=readBound(ctx,tx,cmd.ID,BoundSealed)
  if e!=nil{return Record{},e}
  // Sealed records require the lease-aware path. Metadata-only fixtures
  // retain their original contract; reclaim is never a bare transition.
  if sealed!=(lease!=nil)||(!sealed&&cmd.Action=="reclaim"){return Record{},ErrDenied}
  if sealed&&cmd.Action=="sent"&&kind!=BoundProvider{return Record{},ErrDenied}
 } else if lease!=nil{return Record{},ErrDenied}
 var original,receipt []byte
 err=tx.QueryRowContext(ctx,"SELECT command,result FROM sm_receipts WHERE principal=? AND operation=?",key.Principal,key.Operation).Scan(&original,&receipt)
 if err==nil{
  var prior Command
  var r Record
  if e:=json.Unmarshal(original,&prior);e!=nil{return Record{},fmt.Errorf("corrupt_store_command: %w",e)}
  if prior!=cmd||(kind!=""&&!hasBound){return Record{},ErrConflict}
  if e:=checkLeaseReplay(ctx,tx,key,lease);e!=nil{return Record{},e}
  if e:=json.Unmarshal(receipt,&r);e!=nil{return Record{},fmt.Errorf("corrupt_store_receipt: %w",e)}
  if r.ID!=cmd.ID||r.Version==0{return Record{},fmt.Errorf("corrupt_store_receipt")}
  if _,e:=s.checkTrust(ctx,tx);e!=nil{return Record{},e}
  if e:=tx.Commit();e!=nil{return Record{},e}
  return r,nil
 }
 if !errors.Is(err,sql.ErrNoRows){return Record{},err}
 if hasBound{return Record{},ErrConflict}
 current,exists,err:=sqliteRead(ctx,tx,cmd.ID)
 if err!=nil{return Record{},err}
 var leaseDeadline int64
 if lease!=nil{
  if err=checkLeaseTransition(ctx,tx,cmd,current,exists,*lease);err!=nil{return Record{},err}
  if claimAction(cmd.Action){leaseDeadline=lease.Request.Until}else{prior,ok,e:=readLease(ctx,tx,cmd.ID);if e!=nil{return Record{},e};if !ok{return Record{},ErrLease};leaseDeadline=prior.Expires}
 }
 if kind==BoundProvider{if err=checkProviderAcceptance(ctx,tx,cmd.ID,data);err!=nil{return Record{},err}}
 next,err:=decide(current,exists)
 if err!=nil{return Record{},err}
 if next.ID!=cmd.ID||next.Version==0{return Record{},ErrInput}
 rb,err:=json.Marshal(next);if err!=nil{return Record{},err}
 cb,err:=json.Marshal(cmd);if err!=nil{return Record{},err}
 if _,err=tx.ExecContext(ctx,"INSERT INTO sm_records(id,record) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record",cmd.ID,rb);err!=nil{return Record{},err}
 if kind!=""{
  if _,err=tx.ExecContext(ctx,"INSERT INTO sm_bound_data(id,kind,value) VALUES(?,?,?)",cmd.ID,string(kind),data);err!=nil{return Record{},err}
 }
 if lease!=nil{if err=commitLease(ctx,tx,key,cmd,next,*lease);err!=nil{return Record{},err}}
 if kind==BoundProvider{if err=commitProviderAcceptance(ctx,tx,cmd.ID,data);err!=nil{return Record{},err}}
 if returnProof!=nil{if err=commitReturnAck(ctx,tx,cmd.ID,*returnProof);err!=nil{return Record{},err}}
 if _,err=tx.ExecContext(ctx,"INSERT INTO sm_receipts(principal,operation,command,result) VALUES(?,?,?,?)",key.Principal,key.Operation,cb,rb);err!=nil{return Record{},err}
 finalNow,err:=s.checkTrust(ctx,tx);if err!=nil{return Record{},err}
 if leaseDeadline>0&&!finalNow.IsZero()&&finalNow.Unix()>=leaseDeadline{return Record{},ErrLease}
 if lease!=nil&&lease.Initial!=nil{
  if finalNow.IsZero(){return Record{},ErrTrustRequired}
  if err=checkInitialReclaim(ctx,tx,cmd.ID,*lease,finalNow);err!=nil{return Record{},err}
 }
 if err=tx.Commit();err!=nil{return Record{},err}
 return next,nil
}
var _ Store = (*SQLite)(nil)
