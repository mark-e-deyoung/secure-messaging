package artifactintegration

import (
 "crypto/ed25519"
 "errors"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// RecoverInitialNativeWork is a trusted service operation, not a network
// API. The actual native adapter must own exclusive crypto custody before
// using it. It only reclaims an exact known initial stage, never unknown
// allocation or pending publication. No provider effect is performed here.
func(s Service)RecoverInitialNativeWork(p SignedWorkerGrant,key ed25519.PrivateKey,now time.Time)(InitialPreparation,error){
 plan,err:=s.PrepareInitialNativeWork(p,key,now)
 if err==nil||!errors.Is(err,core.ErrLease){return plan,err}
 r,ok,err:=s.Store.Read(p.Body.Message)
 if err!=nil{return InitialPreparation{},err}
 if !ok||r.State!=core.Sending{return InitialPreparation{},ErrPublicationHeld}
 journal,ok,err:=s.Store.ReadFixtureEffect(r.ID)
 if err!=nil{return InitialPreparation{},err}
 if !ok||journal.Scope!=p.Body.ProviderScope||journal.MediaMode!=core.MediaMatrixPreallocated||journal.WireMode!=core.WireNativeMatrix{return InitialPreparation{},ErrPublicationHeld}
 switch journal.Stage{
 case core.EffectIntent,core.EffectMediaReady:
 case core.EffectMediaReserved:if now.UnixMilli()>=journal.AllocationExpiresMS{return InitialPreparation{},ErrPublicationHeld}
 default:return InitialPreparation{},ErrPublicationHeld
 }
 until:=now.Add(30*time.Second).Unix()
 for _,limit:=range []int64{p.Body.Expires,s.Trust.Evidence.Body.Expires.Unix(),s.Registry.Snapshot.Body.Expires}{if limit<until{until=limit}}
 if until<=now.Unix(){return InitialPreparation{},errDenied}
 claim,err:=publicationCommand(p,key,"reclaim",r.Version,0,until);if err!=nil{return InitialPreparation{},err}
 owner,packet,err:=s.authorizeWorker(p,claim,now);if err!=nil{return InitialPreparation{},err}
 secured,err:=s.guardedStore(packet,&p.Body,now);if err!=nil{return InitialPreparation{},err}
 c:=claim.Body
 cmd:=core.Command{ID:c.Message,OpID:c.OpID,Action:c.Action,Expected:c.Expected}
 bound,err:=secured.BindFixtureInitialReclaim(cmd,core.LeaseRequest{Owner:owner,Until:c.Until},now,journal)
 if err!=nil{return InitialPreparation{},err}
 next,err:=(core.Engine{Store:bound}).Apply(workerPrincipal,cmd)
 if err!=nil{return InitialPreparation{},err}
 if next.State!=core.Sending||next.Version!=r.Version+1{return InitialPreparation{},ErrPublicationHeld}
 recovered,err:=s.PrepareInitialNativeWork(p,key,now)
 if err!=nil{return InitialPreparation{},err}
 if recovered.Effect!=journal||recovered.Fence!=next.Version||recovered.Claimed{return InitialPreparation{},ErrPublicationHeld}
 recovered.Claimed=true
 return recovered,nil
}
