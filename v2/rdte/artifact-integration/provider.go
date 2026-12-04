package artifactintegration

import (
 "crypto/ed25519"
 "encoding/hex"
 "strings"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// The observer is a distinct, configured fixture verifier, not the sender
// or worker. It signs only actual independently observed provider evidence.
// This is an application verifier attestation, NOT a provider-native signature.
type ProviderObservation struct {
 EffectID string
 Scope string
 PacketSHA256 string
 Media string
 RemoteID string
 WireSHA256 string `json:",omitempty"`
 AllocationExpiresMS int64 `json:",omitempty"`
 Outcome string
 Issued int64
}
type SignedProviderObservation struct { Body ProviderObservation; Signature []byte }
func validScope(s string)bool{if len(s)!=64||strings.ToLower(s)!=s{return false};_,err:=hex.DecodeString(s);return err==nil}
func(s *Service)providerOwner(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(string,error){
 owner,raw,err:=s.authorizeWorker(p,c,now)
 if err!=nil{return "",err};if c.Body.Action!="effect"{return "",errDenied}
 secured,err:=s.guardedStore(raw,&p.Body,now);if err!=nil{return "",err};s.Store=secured
 return owner,nil
}
func(s Service)PrepareProviderEffect(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(core.ProviderEffect,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},err}
 return s.Store.PrepareFixtureEffect(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope)
}
// Bytes are returned for a non-idempotent upload only after its durable
// reservation. If the result is uncertain, this API does not allow reupload.
func(s Service)ReserveProviderUpload(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(core.ProviderEffect,[]byte,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},nil,err}
 e,err:=s.Store.ReserveFixtureUpload(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope);if err!=nil{return core.ProviderEffect{},nil,err}
 raw,err:=s.Store.ReadLeasedFixtureData(c.Body.Message,owner,c.Body.Fence,now)
 if err!=nil||digest(raw)!=e.PacketSHA256{return core.ProviderEffect{},nil,errDenied}
 if _,err=Validate(s.Trust,raw,now);err!=nil{return core.ProviderEffect{},nil,err}
 return e,raw,nil
}
func(s Service)verifyObservation(p SignedWorkerGrant,e core.ProviderEffect,o SignedProviderObservation,outcome string,now time.Time)error{
 b:=o.Body
 if (outcome=="allocation_verified"&&b.AllocationExpiresMS<=0)||(outcome!="allocation_verified"&&b.AllocationExpiresMS!=0){return errDenied}
 if len(s.Trust.Observer)!=ed25519.PublicKeySize||digest(s.Trust.Observer)==digest(p.Body.SigningKey)||
  digest(s.Trust.Observer)==digest(s.Trust.Sender)||digest(s.Trust.Observer)==digest(s.Trust.Recipient)||
  !verify(s.Trust.Observer,"provider-observation",b,o.Signature)||
  b.EffectID!=e.ID||b.Scope!=p.Body.ProviderScope||b.Scope!=e.Scope||b.PacketSHA256!=e.PacketSHA256||
  b.WireSHA256!=e.WireSHA256||b.Outcome!=outcome||b.Issued<p.Body.NotBefore||b.Issued>now.Unix()||b.Issued>=p.Body.Expires{return errDenied}
 return nil
}
func(s Service)RecordProviderMedia(p SignedWorkerGrant,c SignedWorkerCommand,o SignedProviderObservation,now time.Time)(core.ProviderEffect,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},err}
 e,ok,err:=s.Store.ReadFixtureEffect(c.Body.Message);if err!=nil{return core.ProviderEffect{},err}
 if !ok||o.Body.RemoteID!=""||s.verifyObservation(p,e,o,"media_verified",now)!=nil{return core.ProviderEffect{},errDenied}
 return s.Store.RecordFixtureMedia(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope,o.Body.Media)
}
func(s Service)PrepareProviderPublish(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(core.ProviderEffect,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},err}
 return s.Store.PrepareFixturePublish(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope)
}
func(s Service)AcceptProvider(p SignedWorkerGrant,c SignedWorkerCommand,o SignedProviderObservation,now time.Time)(core.Record,error){
 owner,packet,err:=s.authorizeWorker(p,c,now);if err!=nil{return core.Record{},err}
 if c.Body.Action!="sent"{return core.Record{},errDenied}
 secured,err:=s.guardedStore(packet,&p.Body,now);if err!=nil{return core.Record{},err};s.Store=secured
 e,ok,err:=s.Store.ReadFixtureEffect(c.Body.Message);if err!=nil{return core.Record{},err}
 if !ok||o.Body.Media!=e.Media||o.Body.RemoteID==""||s.verifyObservation(p,e,o,"event_verified",now)!=nil{return core.Record{},errDenied}
 raw,err:=canonical(o);if err!=nil{return core.Record{},err}
 a:=core.ProviderAcceptance{EffectID:e.ID,Scope:e.Scope,PacketSHA256:e.PacketSHA256,Media:e.Media,RemoteID:o.Body.RemoteID,Observation:raw,WireSHA256:o.Body.WireSHA256}
 cmd:=core.Command{ID:c.Body.Message,OpID:c.Body.OpID,Action:c.Body.Action,Expected:c.Body.Expected}
 bound,err:=s.Store.BindFixtureAcceptance(cmd,core.LeaseRequest{Owner:owner,Fence:c.Body.Fence},now,a);if err!=nil{return core.Record{},err}
 return (core.Engine{Store:bound}).Apply(workerPrincipal,cmd)
}
