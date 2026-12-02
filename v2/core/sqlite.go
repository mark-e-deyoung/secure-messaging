package core

import (
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "fmt"
 "time"
)

// SQLite is a metadata-only RDTE store. The host supplies a registered,
// qualified database/sql driver and an isolated local database. No payloads,
// credentials or secret-bearing identifiers may be passed to this fixture.
// Production storage encryption, schema migration and recovery are separate gates.
type SQLite struct { db *sql.DB }
const schemaVersion = 1

func NewSQLite(db *sql.DB) (*SQLite,error) {
 if db==nil {return nil,ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
 defer cancel()
 tx,err:=db.BeginTx(ctx,nil)
 if err!=nil {return nil,err}
 defer tx.Rollback()
 for _,q:=range []string{
  "CREATE TABLE IF NOT EXISTS sm_schema (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL)",
  "INSERT INTO sm_schema(id,version) VALUES(1,1) ON CONFLICT(id) DO NOTHING",
 } {if _,err=tx.ExecContext(ctx,q);err!=nil{return nil,err}}
 var version int
 if err=tx.QueryRowContext(ctx,"SELECT version FROM sm_schema WHERE id=1").Scan(&version);err!=nil{return nil,err}
 if version!=schemaVersion{return nil,fmt.Errorf("unsupported_store_schema")}
 for _,q:=range []string{
  "CREATE TABLE IF NOT EXISTS sm_records (id TEXT PRIMARY KEY NOT NULL, record BLOB NOT NULL)",
  "CREATE TABLE IF NOT EXISTS sm_receipts (principal TEXT NOT NULL, operation TEXT NOT NULL, command BLOB NOT NULL, result BLOB NOT NULL, PRIMARY KEY(principal,operation))",
 } {if _,err=tx.ExecContext(ctx,q);err!=nil{return nil,err}}
 if err=tx.Commit();err!=nil{return nil,err}
 return &SQLite{db},nil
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

func (s *SQLite) Apply(key OperationKey,cmd Command,decide func(Record,bool)(Record,error))(Record,error){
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

 var original,receipt []byte
 err=tx.QueryRowContext(ctx,"SELECT command,result FROM sm_receipts WHERE principal=? AND operation=?",key.Principal,key.Operation).Scan(&original,&receipt)
 if err==nil{
  var prior Command
  var r Record
  if e:=json.Unmarshal(original,&prior);e!=nil{return Record{},fmt.Errorf("corrupt_store_command: %w",e)}
  if prior!=cmd{return Record{},ErrConflict}
  if e:=json.Unmarshal(receipt,&r);e!=nil{return Record{},fmt.Errorf("corrupt_store_receipt: %w",e)}
  if r.ID!=cmd.ID||r.Version==0{return Record{},fmt.Errorf("corrupt_store_receipt")}
  if e:=tx.Commit();e!=nil{return Record{},e}
  return r,nil
 }
 if !errors.Is(err,sql.ErrNoRows){return Record{},err}
 current,exists,err:=sqliteRead(ctx,tx,cmd.ID)
 if err!=nil{return Record{},err}
 next,err:=decide(current,exists)
 if err!=nil{return Record{},err}
 if next.ID!=cmd.ID||next.Version==0{return Record{},ErrInput}
 rb,err:=json.Marshal(next);if err!=nil{return Record{},err}
 cb,err:=json.Marshal(cmd);if err!=nil{return Record{},err}
 if _,err=tx.ExecContext(ctx,"INSERT INTO sm_records(id,record) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record",cmd.ID,rb);err!=nil{return Record{},err}
 if _,err=tx.ExecContext(ctx,"INSERT INTO sm_receipts(principal,operation,command,result) VALUES(?,?,?,?)",key.Principal,key.Operation,cb,rb);err!=nil{return Record{},err}
 if err=tx.Commit();err!=nil{return Record{},err}
 return next,nil
}
var _ Store = (*SQLite)(nil)
