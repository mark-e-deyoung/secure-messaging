package artifactintegration

import (
 "crypto/ed25519"
 "errors"
 "strconv"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Narrow one-shot trusted worker recovery candidate. The authoritative
// journal, not a caller's event ID or fence, supplies the work. No new
// allocation, encryption, delivery state or credential issuance here.
var ErrPublicationHeld=errors.New("publication_stage_held")
type PublicationPlan struct {
 Effect core.ProviderEffect
 Wire []byte
 Fence uint64
 Reclaimed bool
}
func publicationCommand(p SignedWorkerGrant,key ed25519.PrivateKey,action string,version,fence uint64,until int64)(SignedWorkerCommand,error){
 owner,err:=hashValue(p);if err!=nil{return SignedWorkerCommand{},err}
 c:=WorkerCommand{PermitDigest:owner,Message:p.Body.Message,OpID:"publication-"+action+"-"+digest([]byte(owner+":"+strconv.FormatUint(version,10))),Action:action,Expected:version,Fence:fence,Until:until}
 sig,err:=sign(key,"worker-command",c)
 return SignedWorkerCommand{c,sig},err
}
func(s Service)RecoverPendingPublication(p SignedWorkerGrant,key ed25519.PrivateKey,now time.Time)(PublicationPlan,error){
 if s.Store==nil||s.Registry==nil||!sameKey(key,ed25519.PublicKey(p.Body.SigningKey))||!verify(s.Trust.Authority,"worker-grant",p.Body,p.Signature){return PublicationPlan{},errDenied}
 record,exists,err:=s.Store.Read(p.Body.Message)
 if err!=nil{return PublicationPlan{},err}
 if !exists||record.Version==0{return PublicationPlan{},ErrPublicationHeld}
 probe,err:=publicationCommand(p,key,"effect",record.Version,record.Version,0);if err!=nil{return PublicationPlan{},err}
 _,packet,err:=s.authorizeWorker(p,probe,now);if err!=nil{return PublicationPlan{},err}
 secured,err:=s.guardedStore(packet,&p.Body,now);if err!=nil{return PublicationPlan{},err}
 checked,raw,exists,err:=secured.ReadFixtureAuthorized(record.ID)
 if err!=nil{return PublicationPlan{},err}
 if !exists||checked!=record||digest(raw)!=digest(packet){return PublicationPlan{},ErrPublicationHeld}
 journal,exists,err:=s.Store.ReadFixtureEffect(record.ID)
 if err!=nil{return PublicationPlan{},err}
 if record.State!=core.Sending||!exists||journal.Stage!=core.EffectPublishPending||journal.WireMode!=core.WireNativeMatrix||journal.MediaMode!=core.MediaMatrixPreallocated||journal.Scope!=p.Body.ProviderScope{return PublicationPlan{},ErrPublicationHeld}
 e,wire,err:=s.RecoverEncryptedProviderPublish(p,probe,now)
 if err==nil{return PublicationPlan{e,wire,record.Version,false},nil}
 // Only the canonical lease conflict permits attempting a guarded reclaim.
 // The store checks expiry and version; a live competing lease is not
 // displaced. No mutation for a held/unknown stage or a trust failure.
 if !errors.Is(err,core.ErrLease){return PublicationPlan{},err}
 until:=now.Add(30*time.Second).Unix()
 for _,limit:=range []int64{p.Body.Expires,s.Trust.Evidence.Body.Expires.Unix(),s.Registry.Snapshot.Body.Expires}{if limit<until{until=limit}}
 if until<=now.Unix(){return PublicationPlan{},errDenied}
 claim,err:=publicationCommand(p,key,"reclaim",record.Version,0,until);if err!=nil{return PublicationPlan{},err}
 next,err:=s.ApplyWorker(p,claim,now);if err!=nil{return PublicationPlan{},err}
 if next.State!=core.Sending||next.Version!=record.Version+1{return PublicationPlan{},ErrPublicationHeld}
 probe,err=publicationCommand(p,key,"effect",next.Version,next.Version,0);if err!=nil{return PublicationPlan{},err}
 e,wire,err=s.RecoverEncryptedProviderPublish(p,probe,now)
 if err!=nil{return PublicationPlan{},err}
 if e!=journal{return PublicationPlan{},ErrPublicationHeld}
 return PublicationPlan{e,wire,next.Version,true},nil
}
