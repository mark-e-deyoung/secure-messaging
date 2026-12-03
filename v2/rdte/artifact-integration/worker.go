package artifactintegration

import (
 "crypto/ed25519"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Fixture-only delegated worker authority. The signing key and artifact grant
// are bound by the issuer, not by an audience label or an asserted worker ID.
// The service obtains now from a trusted local clock (injected in these tests).
// Do not expose this fixture as a production credential issuer or network API.
type WorkerGrant struct {
 ID string
 Message string
 ArtifactGrantDigest string
 ProviderScope string
 Worker string
 SigningKey []byte
 NotBefore int64
 Expires int64
}
type SignedWorkerGrant struct { Body WorkerGrant; Signature []byte }
type WorkerCommand struct {
 PermitDigest string
 Message string
 OpID string
 Action string
 Expected uint64
 Fence uint64
 Until int64
}
type SignedWorkerCommand struct { Body WorkerCommand; Signature []byte }

func (s Service) authorizeWorker(permit SignedWorkerGrant,request SignedWorkerCommand,now time.Time)(string,[]byte,error){
 g,c:=permit.Body,request.Body
 if s.Store==nil||!validScope(g.ProviderScope)||now.IsZero()||g.NotBefore<=0||g.Expires<=g.NotBefore||g.Expires-g.NotBefore>600||
  now.Unix()<g.NotBefore||now.Unix()>=g.Expires||s.Trust.RevokedGrants[g.ID]||
  !verify(s.Trust.Authority,"worker-grant",g,permit.Signature)||
  !verify(ed25519.PublicKey(g.SigningKey),"worker-command",c,request.Signature)||
  g.Message!=c.Message||
  (core.Command{ID:g.Message,OpID:g.ID,Action:"submit"}).Validate()!=nil||
  (core.Command{ID:g.Worker,OpID:c.OpID,Action:"submit"}).Validate()!=nil{
  return "",nil,errDenied
 }
 owner,err:=hashValue(permit);if err!=nil||c.PermitDigest!=owner{return "",nil,errDenied}
 raw,err:=s.stored(c.Message,now);if err!=nil{return "",nil,err}
 p,err:=Validate(s.Trust,raw,now);if err!=nil{return "",nil,err}
 gd,err:=hashValue(p.Grant);if err!=nil||gd!=g.ArtifactGrantDigest||g.ID==p.Grant.Body.ID||
  g.NotBefore<p.Grant.Body.NotBefore||g.Expires>p.Grant.Body.Expires{return "",nil,errDenied}
 switch c.Action{
 case "start","reclaim":
  if c.Fence!=0||c.Until<=now.Unix()||c.Until-now.Unix()>60||
   c.Until>g.Expires||c.Until>p.Grant.Body.Expires||c.Until>s.Trust.Evidence.Body.Expires.Unix(){return "",nil,errDenied}
 case "effect","sent","defer","fail":
  if c.Fence==0||c.Fence!=c.Expected||c.Until!=0{return "",nil,errDenied}
 default:return "",nil,errDenied
 }
 return owner,raw,nil
}
func(s Service) ApplyWorker(permit SignedWorkerGrant,request SignedWorkerCommand,now time.Time)(core.Record,error){
 owner,raw,err:=s.authorizeWorker(permit,request,now);if err!=nil{return core.Record{},err}
 c:=request.Body
 if c.Action=="effect"||c.Action=="sent"{return core.Record{},errDenied}
 secured,err:=s.guardedStore(raw,&permit.Body,now);if err!=nil{return core.Record{},err};s.Store=secured
 cmd:=core.Command{ID:c.Message,OpID:c.OpID,Action:c.Action,Expected:c.Expected}
 store,err:=s.Store.BindFixtureLease(cmd,core.LeaseRequest{Owner:owner,Fence:c.Fence,Until:c.Until},now)
 if err!=nil{return core.Record{},err}
 return (core.Engine{Store:store}).Apply(workerPrincipal,cmd)
}
func(s Service) EffectPacket(permit SignedWorkerGrant,request SignedWorkerCommand,now time.Time)([]byte,error){
 owner,raw,err:=s.authorizeWorker(permit,request,now);if err!=nil{return nil,err}
 c:=request.Body
 if c.Action!="effect"{return nil,errDenied}
 secured,err:=s.guardedStore(raw,&permit.Body,now);if err!=nil{return nil,err};s.Store=secured
 observed,err:=s.Store.ReadLeasedFixtureData(c.Message,owner,c.Fence,now)
 if err!=nil{return nil,err}
 if digest(observed)!=digest(raw){return nil,errDenied}
 if _,err=Validate(s.Trust,observed,now);err!=nil{return nil,err}
 return observed,nil
}
