package core

import (
 "bytes"
 "context"
 "database/sql"
 "time"
)

// WireNativeMatrix declares immutable encrypted-event staging as a
// required effect invariant. The trusted adapter verifies the actual
// protocol/ciphertext; the Store cannot infer encryption from opaque bytes.
const WireNativeMatrix="matrix-native-encrypted-v1"
const maxWireEvent=64*1024

func(s *SQLite)PrepareFixtureEncryptedEffect(id,owner string,fence uint64,now time.Time,scope string)(ProviderEffect,error){
 return s.effectMutation(id,owner,fence,now,scope,func(e ProviderEffect,exists bool)(ProviderEffect,error){
  if exists&&(e.WireMode!=WireNativeMatrix||e.MediaMode!=""){return ProviderEffect{},ErrConflict}
  e.WireMode=WireNativeMatrix;return e,nil
 })
}
func readWire(ctx context.Context,q rowQueryer,e ProviderEffect)([]byte,error){
 if e.WireMode!=WireNativeMatrix||!digestOK(e.WireSHA256){return nil,ErrEffect}
 var raw []byte
 if err:=q.QueryRowContext(ctx,"SELECT value FROM sm_wire_events WHERE id=?",e.Message).Scan(&raw);err!=nil{return nil,err}
 if len(raw)==0||len(raw)>maxWireEvent||shaHex(raw)!=e.WireSHA256{return nil,ErrEffect}
 return raw,nil
}
// StageFixtureEncryptedPublish commits exact wire bytes and their digest
// in the same writer transaction as the journal's publish-pending stage.
// Never send a caller's proposed bytes before this returns successfully.
func(s *SQLite)StageFixtureEncryptedPublish(id,owner string,fence uint64,now time.Time,scope string,wire []byte)(ProviderEffect,error){
 if len(wire)==0||len(wire)>maxWireEvent{return ProviderEffect{},ErrInput}
 wire=append([]byte(nil),wire...)
 return s.effectMutationTx(id,owner,fence,now,scope,func(ctx context.Context,tx *sql.Tx,e ProviderEffect,exists bool)(ProviderEffect,error){
  if !exists||e.WireMode!=WireNativeMatrix{return ProviderEffect{},ErrEffect}
  if e.Stage==EffectPublishPending{
   old,err:=readWire(ctx,tx,e);if err!=nil{return ProviderEffect{},err}
   if !bytes.Equal(old,wire){return ProviderEffect{},ErrConflict};return e,nil
  }
  if e.Stage!=EffectMediaReady{return ProviderEffect{},ErrEffect}
  if _,err:=tx.ExecContext(ctx,"INSERT INTO sm_wire_events(id,value) VALUES(?,?)",id,wire);err!=nil{return ProviderEffect{},err}
  e.Stage=EffectPublishPending;e.WireSHA256=shaHex(wire);return e,nil
 })
}
// RecoverFixtureEncryptedPublish returns only committed exact bytes while
// current lease, immutable effect scope and trust are valid. No regeneration,
// plaintext fallback, or re-encryption on retry is authorized here.
func(s *SQLite)RecoverFixtureEncryptedPublish(id,owner string,fence uint64,now time.Time,scope string)(ProviderEffect,[]byte,error){
 var wire []byte
 effect,err:=s.effectMutationTx(id,owner,fence,now,scope,func(ctx context.Context,tx *sql.Tx,e ProviderEffect,exists bool)(ProviderEffect,error){
  if !exists||e.Stage!=EffectPublishPending{return ProviderEffect{},ErrEffect}
  var err error
  wire,err=readWire(ctx,tx,e);if err!=nil{return ProviderEffect{},err}
  return e,nil
 })
 if err!=nil{return ProviderEffect{},nil,err}
 return effect,wire,nil
}
