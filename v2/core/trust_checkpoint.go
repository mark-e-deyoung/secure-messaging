package core

import (
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "sort"
 "time"
)

// TrustObservation contains only public trust metadata. Signature and
// issuer verification must be performed by the trusted outer consumer.
// This high-water mark protects against replay through this database;
// it cannot protect an externally rolled-back copy of the database.
var ErrTrustRollback=errors.New("trust_checkpoint_rollback_or_equivocation")
type TrustObservation struct {
 Scope string
 Epoch uint64
 Digest string
 Observed int64
 Revoked []string
}
func validObservation(o TrustObservation)bool{
 if !digestOK(o.Scope)||!digestOK(o.Digest)||o.Epoch==0||o.Epoch>MaxVersion||o.Observed<=0||len(o.Revoked)>1024||!sort.StringsAreSorted(o.Revoked){return false}
 for i,s:=range o.Revoked{if !validID(s)||(i>0&&s==o.Revoked[i-1]){return false}}
 return true
}
func cumulative(old,next []string)bool{
 for _,s:=range old{if i:=sort.SearchStrings(next,s);i==len(next)||next[i]!=s{return false}}
 return true
}
// ObserveFixtureTrustCheckpoint is intentionally a separate admission
// primitive. The production integration must bind the accepted snapshot
// epoch to the state/effect transaction and an independently trusted clock.
func(s *SQLite)ObserveFixtureTrustCheckpoint(o TrustObservation)error{
 if !validObservation(o){return ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
 result,err:=tx.ExecContext(ctx,"UPDATE sm_schema SET version=version WHERE id=1 AND version=?",schemaVersion)
 if err!=nil{return err};n,err:=result.RowsAffected();if err!=nil||n!=1{return ErrTrustRollback}
 var raw []byte
 err=tx.QueryRowContext(ctx,"SELECT record FROM sm_trust_checkpoints WHERE scope=?",o.Scope).Scan(&raw)
 if err==nil{
  var prior TrustObservation
  if len(raw)>256*1024||json.Unmarshal(raw,&prior)!=nil||!validObservation(prior)||prior.Scope!=o.Scope{return ErrTrustRollback}
  if o.Observed<prior.Observed||o.Epoch<prior.Epoch||(o.Epoch==prior.Epoch&&o.Digest!=prior.Digest)||!cumulative(prior.Revoked,o.Revoked){return ErrTrustRollback}
  if o.Epoch==prior.Epoch&&(len(o.Revoked)!=len(prior.Revoked)||!cumulative(o.Revoked,prior.Revoked)){return ErrTrustRollback}
 }else if !errors.Is(err,sql.ErrNoRows){return err}
 raw,err=json.Marshal(o);if err!=nil{return err}
 if _,err=tx.ExecContext(ctx,"INSERT INTO sm_trust_checkpoints(scope,record) VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET record=excluded.record",o.Scope,raw);err!=nil{return err}
 return tx.Commit()
}
