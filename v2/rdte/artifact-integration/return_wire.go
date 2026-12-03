package artifactintegration

import (
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

type ReturnWitness struct{
 Message string
 EffectID string
 Scope string
 TxnID string
 WireSHA256 string
 ProofSHA256 string
 RemoteID string
 Issued int64
}
type SignedReturnWitness struct{Body ReturnWitness;Signature []byte}
func(s Service)returnStore(id,scope string,now time.Time)(*core.SQLite,core.ProviderEffect,[]byte,error){
 if s.Registry==nil||!validScope(scope){return nil,core.ProviderEffect{},nil,errDenied}
 raw,err:=s.stored(id,now);if err!=nil{return nil,core.ProviderEffect{},nil,err}
 e,ok,err:=s.Store.ReadFixtureEffect(id);if err!=nil{return nil,e,nil,err}
 if !ok||e.WireMode!=core.WireNativeMatrix||e.Stage!=core.EffectAccepted{return nil,e,nil,errDenied}
 secured,err:=s.guardedStore(raw,nil,now,e.Scope,scope)
 return secured,e,raw,err
}
func(s Service)StageNativeReturn(id,scope string,version uint64,proof,wire []byte,now time.Time)(core.ReturnPublication,error){
 store,_,raw,err:=s.returnStore(id,scope,now);if err!=nil{return core.ReturnPublication{},err}
 if err=VerifyReceipt(s.Trust,raw,proof,now);err!=nil{return core.ReturnPublication{},err}
 return store.StageFixtureNativeReturn(id,scope,version,digest(proof),wire)
}
func(s Service)RecoverNativeReturn(id,scope string,version uint64,now time.Time)(core.ReturnPublication,[]byte,error){
 store,_,_,err:=s.returnStore(id,scope,now);if err!=nil{return core.ReturnPublication{},nil,err}
 return store.RecoverFixtureNativeReturn(id,scope,version)
}
func(s Service)AckNativeReturn(id,op string,version uint64,proof []byte,w SignedReturnWitness,now time.Time)(core.Record,error){
 b:=w.Body
 store,e,raw,err:=s.returnStore(id,b.Scope,now);if err!=nil{return core.Record{},err}
 if err=VerifyReceipt(s.Trust,raw,proof,now);err!=nil{return core.Record{},err}
 p,err:=Validate(s.Trust,raw,now);if err!=nil{return core.Record{},err}
 if b.Message!=id||b.EffectID!=e.ID||b.ProofSHA256!=digest(proof)||b.Issued<p.Grant.Body.NotBefore||b.Issued>now.Unix()||b.Issued>=p.Grant.Body.Expires||
  digest(s.Trust.Observer)==digest(s.Trust.Recipient)||digest(s.Trust.Observer)==digest(s.Trust.Sender)||
  !verify(s.Trust.Observer,"return-witness",b,w.Signature){return core.Record{},errDenied}
 encoded,err:=canonical(w);if err!=nil{return core.Record{},err}
 observation:=core.ReturnObservation{TxnID:b.TxnID,Scope:b.Scope,WireSHA256:b.WireSHA256,ProofSHA256:b.ProofSHA256,RemoteID:b.RemoteID,Attestation:encoded}
 cmd:=core.Command{ID:id,OpID:op,Action:"ack",Expected:version}
 bound,err:=store.BindFixtureNativeAck(cmd,proof,observation);if err!=nil{return core.Record{},err}
 return (core.Engine{Store:bound}).Apply(recipientPrincipal,cmd)
}
