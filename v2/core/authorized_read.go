package core

import (
 "context"
 "time"
)

// ReadFixtureAuthorized returns one consistent protected record and sealed
// packet to a trusted service adapter. Never expose the packet or guard to
// an untrusted status client. A current registry guard is mandatory.
func(s *SQLite)ReadFixtureAuthorized(id string)(Record,[]byte,bool,error){
 if s==nil||s.db==nil||s.trust==nil||!validID(id){return Record{},nil,false,ErrTrustRequired}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return Record{},nil,false,err};defer tx.Rollback()
 result,err:=tx.ExecContext(ctx,"UPDATE sm_schema SET version=version WHERE id=1 AND version=?",schemaVersion)
 if err!=nil{return Record{},nil,false,err}
 n,err:=result.RowsAffected();if err!=nil||n!=1{return Record{},nil,false,ErrTrustRequired}
 if _,err=s.checkTrust(ctx,tx);err!=nil{return Record{},nil,false,err}
 r,ok,err:=sqliteRead(ctx,tx,id);if err!=nil{return Record{},nil,false,err}
 raw,sealed,err:=readBound(ctx,tx,id,BoundSealed);if err!=nil{return Record{},nil,false,err}
 if ok!=sealed{return Record{},nil,false,ErrTrustRequired}
 if _,err=s.checkTrust(ctx,tx);err!=nil{return Record{},nil,false,err}
 if err=tx.Commit();err!=nil{return Record{},nil,false,err}
 return r,raw,ok,nil
}
