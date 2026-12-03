package artifactintegration

import (
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

// Trusted configuration only; not a client request field. The pinned
// registry is a synthetic consumer fixture until the real issuer contract
// is accepted. A nil gate is permitted only for an unprotected legacy
// qualification database; the database enforces its durable requirement.
type RegistryGate struct{
 Verifier policy.RegistryVerifier
 Snapshot policy.SignedRegistrySnapshot
 Clock func()time.Time
}
func(s Service)guardedStore(raw []byte,worker *WorkerGrant,now time.Time,scopes ...string)(*core.SQLite,error){
 if s.Store==nil{return nil,errDenied}
 if s.Registry==nil{return s.Store,nil}
 g:=s.Registry
 if g.Clock==nil||g.Clock().Unix()!=now.Unix(){return nil,errDenied}
 p,err:=Validate(s.Trust,raw,now);if err!=nil{return nil,err}
 subjects:=[]string{"grant:"+p.Grant.Body.ID,"qualification:"+s.Trust.Evidence.Body.QualificationID,
  "key:"+digest(s.Trust.Sender),"key:"+digest(s.Trust.Recipient),"key:"+digest(s.Trust.Observer),
  "key:"+digest(s.Trust.Authority),"key:"+digest(s.Trust.Qualifier)}
 limits:=[]int64{p.Grant.Body.Expires,s.Trust.Evidence.Body.Expires.Unix()}
 if worker!=nil{
  subjects=append(subjects,"grant:"+worker.ID,"key:"+digest(worker.SigningKey),"provider:"+worker.ProviderScope)
  limits=append(limits,worker.Expires)
 }
 for _,scope:=range scopes{if !validScope(scope){return nil,errDenied};subjects=append(subjects,"provider:"+scope)}
 verifier:=g.Verifier
 verifier.Checkpoints=s.Store
 guard,err:=verifier.Authorize(g.Snapshot,subjects,g.Clock,limits...);if err!=nil{return nil,err}
 return s.Store.WithFixtureTrust(guard)
}
