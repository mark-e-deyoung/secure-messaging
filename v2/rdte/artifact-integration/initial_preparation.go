package artifactintegration

import (
 "crypto/ed25519"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// InitialPreparation is a bounded internal view, not a second delivery
// state machine. No raw packet, caller fence, locator or provider command.
type InitialPreparation struct {
 Effect core.ProviderEffect
 Fence uint64
 Claimed bool
}

// PrepareInitialNativeWork derives the initial claim and preparation from
// the canonical protected record. It does not perform network operations.
// No expired-owner reclaim or ambiguous allocation reconciliation here.
func(s Service)PrepareInitialNativeWork(p SignedWorkerGrant,key ed25519.PrivateKey,now time.Time)(InitialPreparation,error){
 if s.Store==nil||s.Registry==nil||!sameKey(key,ed25519.PublicKey(p.Body.SigningKey))||!verify(s.Trust.Authority,"worker-grant",p.Body,p.Signature){return InitialPreparation{},errDenied}
 r,ok,err:=s.Store.Read(p.Body.Message)
 if err!=nil{return InitialPreparation{},err}
 if !ok||r.Version==0{return InitialPreparation{},ErrPublicationHeld}
 probe,err:=publicationCommand(p,key,"effect",r.Version,r.Version,0);if err!=nil{return InitialPreparation{},err}
 _,packet,err:=s.authorizeWorker(p,probe,now);if err!=nil{return InitialPreparation{},err}
 secured,err:=s.guardedStore(packet,&p.Body,now);if err!=nil{return InitialPreparation{},err}
 checked,raw,exists,err:=secured.ReadFixtureAuthorized(r.ID);if err!=nil{return InitialPreparation{},err}
 if !exists||checked!=r||digest(raw)!=digest(packet){return InitialPreparation{},ErrPublicationHeld}
 journal,has,err:=s.Store.ReadFixtureEffect(r.ID);if err!=nil{return InitialPreparation{},err}
 if has{
  if journal.Scope!=p.Body.ProviderScope||journal.MediaMode!=core.MediaMatrixPreallocated||journal.WireMode!=core.WireNativeMatrix||journal.PacketSHA256!=digest(packet){return InitialPreparation{},ErrPublicationHeld}
  switch journal.Stage{
  case core.EffectIntent,core.EffectMediaReserved,core.EffectMediaReady:
  default:return InitialPreparation{},ErrPublicationHeld
  }
 }
 claimed:=false
 switch r.State{
 case core.Accepted:
  if has{return InitialPreparation{},ErrPublicationHeld}
  until:=now.Add(60*time.Second).Unix()
  for _,limit:=range []int64{p.Body.Expires,s.Trust.Evidence.Body.Expires.Unix(),s.Registry.Snapshot.Body.Expires}{if limit<until{until=limit}}
  if until<=now.Unix(){return InitialPreparation{},errDenied}
  claim,err:=publicationCommand(p,key,"start",r.Version,0,until);if err!=nil{return InitialPreparation{},err}
  next,err:=s.ApplyWorker(p,claim,now);if err!=nil{return InitialPreparation{},err}
  if next.State!=core.Sending||next.Version!=r.Version+1{return InitialPreparation{},ErrPublicationHeld}
  r=next;claimed=true
 case core.Sending:
 default:return InitialPreparation{},ErrPublicationHeld
 }
 probe,err=publicationCommand(p,key,"effect",r.Version,r.Version,0);if err!=nil{return InitialPreparation{},err}
 effect,err:=s.PrepareEncryptedPreallocatedProviderEffect(p,probe,now);if err!=nil{return InitialPreparation{},err}
 switch effect.Stage{
 case core.EffectIntent,core.EffectMediaReserved,core.EffectMediaReady:
 default:return InitialPreparation{},ErrPublicationHeld
 }
 return InitialPreparation{effect,r.Version,claimed},nil
}
