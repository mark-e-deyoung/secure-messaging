package core

import (
 "bytes"
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "time"
)

// This is a trusted protocol adapter boundary, not a network API. A native
// return publication is bound to the accepted forward effect and exact
// verified receipt digest. Only opaque encrypted wire bytes are staged.
// The outer service verifies receipt and observer signatures.
const returnEventDDL="CREATE TABLE IF NOT EXISTS sm_return_events (id TEXT PRIMARY KEY NOT NULL, record BLOB NOT NULL, value BLOB NOT NULL, observation BLOB)"
type ReturnPublication struct{
 Message string
 EffectID string
 ForwardScope string
 Scope string
 PacketSHA256 string
 ForwardWireSHA256 string
 ProofSHA256 string
 WireSHA256 string
 TxnID string
 RemoteID string
}
type ReturnObservation struct{
 TxnID string
 Scope string
 WireSHA256 string
 ProofSHA256 string
 RemoteID string
 Attestation []byte
}
func returnTxn(e ProviderEffect,scope,proof string)string{
 return shaHex([]byte("sm-native-return-v1\x00"+e.ID+"\x00"+e.WireSHA256+"\x00"+scope+"\x00"+proof))
}
func returnMatches(r ReturnPublication,e ProviderEffect)bool{
 return e.WireMode==WireNativeMatrix&&e.Stage==EffectAccepted&&r.Message==e.Message&&r.EffectID==e.ID&&r.ForwardScope==e.Scope&&
  r.PacketSHA256==e.PacketSHA256&&r.ForwardWireSHA256==e.WireSHA256&&digestOK(r.Scope)&&digestOK(r.ProofSHA256)&&digestOK(r.WireSHA256)&&
  r.TxnID==returnTxn(e,r.Scope,r.ProofSHA256)&&(r.RemoteID==""||locatorOK(r.RemoteID))
}
func readReturn(ctx context.Context,q rowQueryer,e ProviderEffect)(ReturnPublication,[]byte,[]byte,bool,error){
 var raw,wire,observed []byte
 err:=q.QueryRowContext(ctx,"SELECT record,value,observation FROM sm_return_events WHERE id=?",e.Message).Scan(&raw,&wire,&observed)
 if errors.Is(err,sql.ErrNoRows){return ReturnPublication{},nil,nil,false,nil}
 if err!=nil{return ReturnPublication{},nil,nil,false,err}
 var r ReturnPublication
 if len(raw)>8192||json.Unmarshal(raw,&r)!=nil||!returnMatches(r,e)||len(wire)==0||len(wire)>maxWireEvent||shaHex(wire)!=r.WireSHA256||
  (r.RemoteID==""&&len(observed)!=0)||(r.RemoteID!=""&&len(observed)==0)||len(observed)>16384{return ReturnPublication{},nil,nil,false,ErrEffect}
 return r,wire,observed,true,nil
}
func(s *SQLite)returnMutation(id,scope string,version uint64,fn func(context.Context,*sql.Tx,ProviderEffect)(ReturnPublication,[]byte,error))(ReturnPublication,[]byte,error){
 if !validID(id)||!digestOK(scope)||version==0||version>MaxVersion{return ReturnPublication{},nil,ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return ReturnPublication{},nil,err};defer tx.Rollback()
 result,err:=tx.ExecContext(ctx,"UPDATE sm_schema SET version=version WHERE id=1 AND version=?",schemaVersion)
 if err!=nil{return ReturnPublication{},nil,err};n,err:=result.RowsAffected();if err!=nil||n!=1{return ReturnPublication{},nil,ErrEffect}
 // Native return operations require a protected database and the current
 // service-derived provider subjects, even in this bounded fixture.
 if _,err=s.checkTrust(ctx,tx);err!=nil{return ReturnPublication{},nil,err}
 if s.trust==nil{return ReturnPublication{},nil,ErrTrustRequired}
 record,ok,err:=sqliteRead(ctx,tx,id);if err!=nil{return ReturnPublication{},nil,err}
 if !ok||record.State!=Sent||record.Version!=version{return ReturnPublication{},nil,ErrVersion}
 e,ok,err:=readEffect(ctx,tx,id);if err!=nil{return ReturnPublication{},nil,err}
 if !ok||e.WireMode!=WireNativeMatrix||e.Stage!=EffectAccepted{return ReturnPublication{},nil,ErrEffect}
 if !includesSubject(s.trust.Subjects,"provider:"+scope)||!includesSubject(s.trust.Subjects,"provider:"+e.Scope){return ReturnPublication{},nil,ErrTrustRequired}
 if _,err=readWire(ctx,tx,e);err!=nil{return ReturnPublication{},nil,err}
 r,wire,err:=fn(ctx,tx,e);if err!=nil{return ReturnPublication{},nil,err}
 if !returnMatches(r,e)||r.Scope!=scope{return ReturnPublication{},nil,ErrEffect}
 if _,err=s.checkTrust(ctx,tx);err!=nil{return ReturnPublication{},nil,err}
 if err=tx.Commit();err!=nil{return ReturnPublication{},nil,err};return r,wire,nil
}
func includesSubject(subjects []string,want string)bool{for _,s:=range subjects{if s==want{return true}};return false}

func(s *SQLite)StageFixtureNativeReturn(id,scope string,version uint64,proofSHA string,wire []byte)(ReturnPublication,error){
 if !digestOK(proofSHA)||len(wire)==0||len(wire)>maxWireEvent{return ReturnPublication{},ErrInput}
 wire=append([]byte(nil),wire...)
 r,_,err:=s.returnMutation(id,scope,version,func(ctx context.Context,tx *sql.Tx,e ProviderEffect)(ReturnPublication,[]byte,error){
  prior,old,_,ok,err:=readReturn(ctx,tx,e);if err!=nil{return ReturnPublication{},nil,err}
  if ok{
   if prior.Scope!=scope||prior.ProofSHA256!=proofSHA||!bytes.Equal(old,wire)||prior.RemoteID!=""{return ReturnPublication{},nil,ErrConflict}
   return prior,nil,nil
  }
  r:=ReturnPublication{Message:id,EffectID:e.ID,ForwardScope:e.Scope,Scope:scope,PacketSHA256:e.PacketSHA256,ForwardWireSHA256:e.WireSHA256,ProofSHA256:proofSHA,WireSHA256:shaHex(wire),TxnID:returnTxn(e,scope,proofSHA)}
  raw,err:=json.Marshal(r);if err!=nil{return ReturnPublication{},nil,err}
  if _,err=tx.ExecContext(ctx,"INSERT INTO sm_return_events(id,record,value) VALUES(?,?,?)",id,raw,wire);err!=nil{return ReturnPublication{},nil,err}
  return r,nil,nil
 })
 return r,err
}
func(s *SQLite)RecoverFixtureNativeReturn(id,scope string,version uint64)(ReturnPublication,[]byte,error){
 return s.returnMutation(id,scope,version,func(ctx context.Context,tx *sql.Tx,e ProviderEffect)(ReturnPublication,[]byte,error){
  r,wire,_,ok,err:=readReturn(ctx,tx,e);if err!=nil{return ReturnPublication{},nil,err}
  if !ok||r.Scope!=scope||r.RemoteID!=""{return ReturnPublication{},nil,ErrConflict}
  return r,wire,nil
 })
}
func validReturnObservation(o ReturnObservation)bool{
 return digestOK(o.TxnID)&&digestOK(o.Scope)&&digestOK(o.WireSHA256)&&digestOK(o.ProofSHA256)&&locatorOK(o.RemoteID)&&len(o.Attestation)>0&&len(o.Attestation)<=8192
}
func(s *SQLite)BindFixtureNativeAck(cmd Command,proof []byte,o ReturnObservation)(Store,error){
 if cmd.Action!="ack"||!validReturnObservation(o){return nil,ErrInput}
 b,err:=s.BindFixtureData(cmd,BoundReceipt,proof);if err!=nil{return nil,err}
 o.Attestation=append([]byte(nil),o.Attestation...)
 b.(*boundStore).returnProof=&o;return b,nil
}
func(s *SQLite)checkReturnAck(ctx context.Context,tx *sql.Tx,cmd Command,proof []byte,o *ReturnObservation)error{
 e,ok,err:=readEffect(ctx,tx,cmd.ID);if err!=nil{return err}
 if !ok||e.WireMode==""{if o!=nil{return ErrDenied};return nil}
 if e.WireMode!=WireNativeMatrix||e.Stage!=EffectAccepted||o==nil||!validReturnObservation(*o){return ErrDenied}
 if s.trust==nil||!includesSubject(s.trust.Subjects,"provider:"+o.Scope)||!includesSubject(s.trust.Subjects,"provider:"+e.Scope){return ErrTrustRequired}
 if _,err=readWire(ctx,tx,e);err!=nil{return err}
 r,_,previous,exists,err:=readReturn(ctx,tx,e);if err!=nil{return err}
 if !exists||r.Scope!=o.Scope||r.TxnID!=o.TxnID||r.WireSHA256!=o.WireSHA256||r.ProofSHA256!=o.ProofSHA256||shaHex(proof)!=o.ProofSHA256{return ErrEffect}
 if r.RemoteID!=""{
  raw,err:=json.Marshal(o);if err!=nil{return err}
  if r.RemoteID!=o.RemoteID||!bytes.Equal(previous,raw){return ErrConflict}
 }
 return nil
}
func commitReturnAck(ctx context.Context,tx *sql.Tx,id string,o ReturnObservation)error{
 e,ok,err:=readEffect(ctx,tx,id);if err!=nil{return err};if !ok{return ErrEffect}
 r,_,_,ok,err:=readReturn(ctx,tx,e);if err!=nil{return err}
 if !ok||r.RemoteID!=""{return ErrConflict}
 r.RemoteID=o.RemoteID
 raw,err:=json.Marshal(r);if err!=nil{return err}
 observation,err:=json.Marshal(o);if err!=nil{return err}
 res,err:=tx.ExecContext(ctx,"UPDATE sm_return_events SET record=?,observation=? WHERE id=? AND observation IS NULL",raw,observation,id)
 if err!=nil{return err};n,err:=res.RowsAffected();if err!=nil||n!=1{return ErrEffect}
 return nil
}
