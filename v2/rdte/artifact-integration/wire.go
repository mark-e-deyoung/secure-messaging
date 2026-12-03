package artifactintegration

import (
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Fixture-only native publication boundary. The authenticated protocol
// adapter is responsible for encryption and exact remote-event observation.
func(s Service)PrepareEncryptedProviderEffect(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(core.ProviderEffect,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},err}
 return s.Store.PrepareFixtureEncryptedEffect(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope)
}
func(s Service)StageEncryptedProviderPublish(p SignedWorkerGrant,c SignedWorkerCommand,wire []byte,now time.Time)(core.ProviderEffect,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},err}
 return s.Store.StageFixtureEncryptedPublish(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope,wire)
}
func(s Service)RecoverEncryptedProviderPublish(p SignedWorkerGrant,c SignedWorkerCommand,now time.Time)(core.ProviderEffect,[]byte,error){
 owner,err:=s.providerOwner(p,c,now);if err!=nil{return core.ProviderEffect{},nil,err}
 return s.Store.RecoverFixtureEncryptedPublish(c.Body.Message,owner,c.Body.Fence,now,p.Body.ProviderScope)
}
