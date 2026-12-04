package artifactintegration

import (
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Fixture-only explicit reservation path. An independently configured
// observer must attest actual provider/account allocation; the worker
// cannot claim a new locator simply by signing its own command.
func(s Service)PreparePreallocatedProviderEffect(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(core.ProviderEffect,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},err}
 return s.Store.PrepareFixturePreallocatedEffect(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope)
}
// Explicit native composition; a previously selected mode cannot be changed.
func(s Service)PrepareEncryptedPreallocatedProviderEffect(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(core.ProviderEffect,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},err}
 return s.Store.PrepareFixtureEncryptedPreallocatedEffect(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope)
}
func(s Service)ReserveProviderAllocation(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(core.ProviderEffect,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},err}
 return s.Store.ReserveFixtureAllocation(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope)
}
func(s Service)RecordProviderAllocation(p SignedWorkerGrant,c SignedWorkerCommand,o SignedProviderObservation,now time.Time)(core.ProviderEffect,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},err}
 e,ok,err:=s.Store.ReadFixtureEffect(c.Body.Message);if err!=nil{return core.ProviderEffect{},err}
 if !ok||o.Body.RemoteID!=""||s.verifyObservation(p,e,o,"allocation_verified",now)!=nil{return core.ProviderEffect{},errDenied}
 return s.Store.RecordFixtureAllocation(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope,o.Body.Media,o.Body.AllocationExpiresMS)
}
func(s Service)RecoverPreallocatedProviderUpload(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(core.ProviderEffect,[]byte,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},nil,err}
 e,raw,err:=s.Store.RecoverFixturePreallocatedUpload(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope)
 if err!=nil{return core.ProviderEffect{},nil,err}
 if digest(raw)!=e.PacketSHA256{return core.ProviderEffect{},nil,errDenied}
 if _,err=Validate(s.Trust,raw,now);err!=nil{return core.ProviderEffect{},nil,err}
 return e,raw,nil
}
