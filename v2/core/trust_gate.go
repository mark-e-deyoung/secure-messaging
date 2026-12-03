package core

import (
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "sort"
 "strings"
 "time"
)

// TrustUse is an internal, trusted-service guard, never a caller assertion.
// Its scope/epoch/digest and expiry come from independently verified evidence.
// The clock function is supplied by the host. This is a fixture contract, not
// a credential or issuer. A protected database durably requires this guard.
type TrustUse struct {
 Scope string
 Epoch uint64
 Digest string
 NotBefore int64
 Expires int64
 Subjects []string
 Clock func()time.Time
}
var ErrTrustRequired=errors.New("transaction_trust_required")
func validTrustUse(g TrustUse)bool{
 if !digestOK(g.Scope)||!digestOK(g.Digest)||g.Epoch==0||g.Epoch>MaxVersion||g.NotBefore<=0||g.Expires<=g.NotBefore||g.Clock==nil||len(g.Subjects)==0||len(g.Subjects)>32{return false}
 for _,s:=range g.Subjects{if !validID(s)||!strings.Contains(s,":"){return false}}
 return true
}
func(s *SQLite)WithFixtureTrust(g TrustUse)(*SQLite,error){
 if !validTrustUse(g){return nil,ErrInput}
 g.Subjects=append([]string(nil),g.Subjects...)
 return &SQLite{db:s.db,trust:&g},nil
}
func requiredScope(ctx context.Context,tx *sql.Tx)(string,bool,error){
 var scope string
 err:=tx.QueryRowContext(ctx,"SELECT scope FROM sm_trust_requirement WHERE id=1").Scan(&scope)
 if errors.Is(err,sql.ErrNoRows){return "",false,nil}
 if err!=nil{return "",false,err}
 if !digestOK(scope){return "",false,ErrTrustRequired}
 return scope,true,nil
}
func checkpoint(ctx context.Context,tx *sql.Tx,scope string)(TrustObservation,error){
 var raw []byte
 err:=tx.QueryRowContext(ctx,"SELECT record FROM sm_trust_checkpoints WHERE scope=?",scope).Scan(&raw)
 if errors.Is(err,sql.ErrNoRows){return TrustObservation{},ErrTrustRequired}
 if err!=nil{return TrustObservation{},err}
 var o TrustObservation
 if len(raw)>256*1024||json.Unmarshal(raw,&o)!=nil||!validObservation(o)||o.Scope!=scope{return TrustObservation{},ErrTrustRollback}
 return o,nil
}
// RequireFixtureTrust pins one registry scope for a fresh database. There is
// deliberately no disable/switch API. A pre-existing metadata or sealed
// database needs a separately reviewed migration. Repeated same-scope
// setup is a no-op, not an authorization to change trust roots.
func(s *SQLite)RequireFixtureTrust(scope string)error{
 if !digestOK(scope){return ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
 result,err:=tx.ExecContext(ctx,"UPDATE sm_schema SET version=version WHERE id=1 AND version=?",schemaVersion)
 if err!=nil{return err};n,err:=result.RowsAffected();if err!=nil||n!=1{return ErrTrustRequired}
 old,exists,err:=requiredScope(ctx,tx);if err!=nil{return err}
 if exists{if old!=scope{return ErrTrustRequired};return tx.Commit()}
 if _,err=checkpoint(ctx,tx,scope);err!=nil{return err}
 var count int
 if err=tx.QueryRowContext(ctx,"SELECT COUNT(*) FROM sm_records").Scan(&count);err!=nil{return err}
 if count!=0{return ErrTrustRequired}
 if _,err=tx.ExecContext(ctx,"INSERT INTO sm_trust_requirement(id,scope) VALUES(1,?)",scope);err!=nil{return err}
 return tx.Commit()
}
// Must run inside the same writer transaction as the protected operation.
// A concurrent newer revocation linearizes before or after this operation;
// a previously authorized snapshot cannot pass after the newer one commits.
// Legacy unprotected fixtures remain explicitly unqualified.
func(s *SQLite)checkTrust(ctx context.Context,tx *sql.Tx)(time.Time,error){
 scope,required,err:=requiredScope(ctx,tx);if err!=nil{return time.Time{},err}
 if !required{if s.trust!=nil{return time.Time{},ErrTrustRequired};return time.Time{},nil}
 if s.trust==nil||s.trust.Scope!=scope||!validTrustUse(*s.trust){return time.Time{},ErrTrustRequired}
 g:=s.trust
 now:=g.Clock()
 if now.IsZero()||now.Unix()<g.NotBefore||now.Unix()>=g.Expires{return time.Time{},ErrTrustRequired}
 o,err:=checkpoint(ctx,tx,scope);if err!=nil{return time.Time{},err}
 if o.Epoch!=g.Epoch||o.Digest!=g.Digest||now.Unix()<o.Observed{return time.Time{},ErrTrustRollback}
 for _,subject:=range g.Subjects{if i:=sort.SearchStrings(o.Revoked,subject);i<len(o.Revoked)&&o.Revoked[i]==subject{return time.Time{},ErrTrustRequired}}
 if now.Unix()>o.Observed{
  o.Observed=now.Unix()
  raw,err:=json.Marshal(o);if err!=nil{return time.Time{},err}
  if _,err=tx.ExecContext(ctx,"UPDATE sm_trust_checkpoints SET record=? WHERE scope=?",raw,scope);err!=nil{return time.Time{},err}
 }
 return now,nil
}
