package artifactintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

// A bounded application-neutral ingress candidate. It consumes an existing
// authority decision, never issues credentials or derives identity from an
// audience/action. The current implementation is a synthetic confidential
// artifact fixture, not a production listener, wire freeze or HLIB adapter.
type IngressRequest struct {
 RecipientRef string
 CorrelationID string
 OperationID string
 Profile policy.Profile
 Action string
 Expected uint64
}
type IngressAdmission struct {
 Service Service
 Grant SignedGrant
 RecipientRef string
}
type IngressResolver func(context.Context,string,IngressRequest)(IngressAdmission,error)
type Ingress struct {
 Resolve IngressResolver
 Clock func()time.Time
}
type IngressResult struct {
 CorrelationID string `json:"correlation_id"`
 State core.State `json:"state"`
 Version uint64 `json:"version"`
 PolicySatisfied bool `json:"policy_satisfied"`
}

// PrepareArtifact is a trusted local file/stream adapter. Seal exactly once
// and retain/retry the exact ciphertext envelope; never create a new packet
// after an ambiguous submission. No plaintext temporary file is introduced.
func PrepareArtifact(trust Trust,grant SignedGrant,sender ed25519.PrivateKey,plain io.Reader,now time.Time)([]byte,error){
 return Seal(trust,grant,sender,plain,now)
}
func sameGrant(a,b SignedGrant)bool{
 x,e:=canonical(a);y,f:=canonical(b);return e==nil&&f==nil&&bytes.Equal(x,y)
}
func ingressPeer(r *http.Request,now time.Time)(string,int64,error){
 if r.TLS==nil||len(r.TLS.PeerCertificates)==0||len(r.TLS.VerifiedChains)==0{return "",0,errDenied}
 leaf:=r.TLS.PeerCertificates[0]
 if now.Before(leaf.NotBefore)||!now.Before(leaf.NotAfter){return "",0,errDenied}
 // TLS verified the chain at handshake. Recheck validity of all certs
 // in at least one verified chain now (including on reused connections).
 valid:=false
 var expiry int64
 for _,chain:=range r.TLS.VerifiedChains{
  if len(chain)==0||!bytes.Equal(chain[0].Raw,leaf.Raw){continue}
  until:=leaf.NotAfter.Unix()
  good:=true
  for _,cert:=range chain{
   if now.Before(cert.NotBefore)||!now.Before(cert.NotAfter){good=false;break}
   if cert.NotAfter.Unix()<until{until=cert.NotAfter.Unix()}
  }
  if good&&(!valid||until>expiry){valid=true;expiry=until}
 }
 if !valid||expiry<=now.Unix(){return "",0,errDenied}
 return digest(leaf.Raw),expiry,nil
}
func oneHeader(r *http.Request,key string)(string,bool){
 a:=r.Header.Values(key);if len(a)!=1||len(a[0])==0||len(a[0])>128{return "",false};return a[0],true
}
func ingressMeta(r *http.Request)(IngressRequest,error){
 q:=IngressRequest{}
 if r.URL.RawQuery!=""||r.URL.Fragment!=""||r.Header.Get("Origin")!=""||r.Header.Get("Cookie")!=""||r.Header.Get("Authorization")!=""{return q,errDenied}
 switch{
 case r.Method=="POST"&&r.URL.Path=="/v1/artifacts":q.Action="submit"
 case r.Method=="GET"&&r.URL.Path=="/v1/artifacts":q.Action="status"
 case r.Method=="POST"&&r.URL.Path=="/v1/artifacts/cancel":q.Action="cancel"
 default:return q,core.ErrInput
 }
 var ok bool
 if q.RecipientRef,ok=oneHeader(r,"X-SM-Recipient");!ok{return q,core.ErrInput}
 if q.CorrelationID,ok=oneHeader(r,"X-SM-Correlation");!ok{return q,core.ErrInput}
 profile,ok:=oneHeader(r,"X-SM-Profile");if !ok{return q,core.ErrInput}
 q.Profile=policy.Profile(profile)
 if q.Action!="status"{
  if q.OperationID,ok=oneHeader(r,"X-SM-Operation");!ok{return q,core.ErrInput}
 }else{
  if len(r.Header.Values("X-SM-Operation"))!=0{return q,core.ErrInput}
  q.OperationID="status"
 }
 if q.Action=="cancel"{
  v,ok:=oneHeader(r,"X-SM-Expected-Version");if !ok||v!="1"{return q,core.ErrInput}
  q.Expected=1
 }else if len(r.Header.Values("X-SM-Expected-Version"))!=0{return q,core.ErrInput}
 if (core.Command{ID:q.RecipientRef,OpID:q.OperationID,Action:"submit"}).Validate()!=nil||(core.Command{ID:q.CorrelationID,OpID:q.OperationID,Action:"submit"}).Validate()!=nil{return q,core.ErrInput}
 if q.Action!="submit"&&(r.ContentLength!=0||len(r.TransferEncoding)!=0){return q,core.ErrInput}
 if q.Action=="submit"{
  v,ok:=oneHeader(r,"Content-Type");if !ok||v!="application/octet-stream"{return q,core.ErrInput}
 }
 return q,nil
}
func(h Ingress)admit(r *http.Request,q IngressRequest)(IngressAdmission,*core.SQLite,time.Time,error){
 if h.Clock==nil||h.Resolve==nil||q.Profile!=policy.Confidential{return IngressAdmission{},nil,time.Time{},errDenied}
 now:=h.Clock()
 peer,expiry,err:=ingressPeer(r,now);if err!=nil{return IngressAdmission{},nil,now,errDenied}
 a,err:=h.Resolve(r.Context(),peer,q)
 if err!=nil||a.Service.Store==nil||a.Service.Registry==nil||a.RecipientRef!=q.RecipientRef||a.Grant.Body.Message!=q.CorrelationID||a.Grant.Body.Request.Profile!=q.Profile{
  return IngressAdmission{},nil,now,errDenied
 }
 gate:=*a.Service.Registry
 gate.Clock=h.Clock;gate.PeerSubject="peer:"+peer;gate.PeerExpires=expiry
 a.Service.Registry=&gate
 secured,err:=a.Service.guardForGrant(a.Grant,nil,now)
 if err!=nil{return IngressAdmission{},nil,now,errDenied}
 return a,secured,now,nil
}
func ingressResponse(w http.ResponseWriter,status int,r core.Record){
 w.Header().Set("Content-Type","application/json")
 w.WriteHeader(status)
 _=json.NewEncoder(w).Encode(IngressResult{r.ID,r.State,r.Version,true})
}
func ingressFailure(w http.ResponseWriter,status int,code string){
 w.Header().Set("Content-Type","application/json")
 w.WriteHeader(status)
 _=json.NewEncoder(w).Encode(map[string]any{"policy_satisfied":false,"error":code})
}
func ingressError(w http.ResponseWriter,err error){
 switch{
 case errors.Is(err,core.ErrConflict)||errors.Is(err,core.ErrVersion)||errors.Is(err,core.ErrTransition):
  ingressFailure(w,409,"operation_conflict")
 case errors.Is(err,core.ErrTrustRequired)||errors.Is(err,core.ErrTrustRollback)||errors.Is(err,policy.ErrRegistryDenied)||errors.Is(err,errDenied)||errors.Is(err,core.ErrDenied):
  ingressFailure(w,403,"not_authorized")
 default:ingressFailure(w,503,"unavailable")
 }
}
func(h Ingress)ServeHTTP(w http.ResponseWriter,r *http.Request){
 w.Header().Set("Cache-Control","no-store")
 w.Header().Set("X-Content-Type-Options","nosniff")
 q,err:=ingressMeta(r)
 if err!=nil{if errors.Is(err,errDenied){ingressFailure(w,403,"not_authorized")}else{ingressFailure(w,400,"invalid_request")};return}
 a,secured,now,err:=h.admit(r,q)
 if err!=nil{ingressError(w,err);return}
 // Check that the actual store is protected by the admitted scope before
 // reading a submitted packet, including on an initially empty store.
 rec,prior,exists,err:=secured.ReadFixtureAuthorized(q.CorrelationID)
 if err!=nil{ingressError(w,err);return}
 if exists{
  p,err:=Validate(a.Service.Trust,prior,now)
  if err!=nil||!sameGrant(p.Grant,a.Grant){ingressFailure(w,403,"not_authorized");return}
 }
 if q.Action=="submit"{
  if r.ContentLength>maxPacket{ingressFailure(w,413,"packet_limit");return}
  raw,err:=io.ReadAll(http.MaxBytesReader(w,r.Body,maxPacket))
  if err!=nil{var over *http.MaxBytesError;if errors.As(err,&over){ingressFailure(w,413,"packet_limit")}else{ingressFailure(w,400,"invalid_packet")};return}
  // Re-observe current authority after potentially slow input. Bind the
  // same verified peer subject/expiry to the guarded commit, not just
  // the handshake or preflight decision.
  fresh,_,at,err:=h.admit(r,q)
  if err!=nil||fresh.Service.Store!=a.Service.Store||!sameGrant(a.Grant,fresh.Grant){ingressFailure(w,403,"not_authorized");return}
  p,err:=Validate(fresh.Service.Trust,raw,at)
  if err!=nil||!sameGrant(p.Grant,fresh.Grant){ingressFailure(w,403,"not_authorized");return}
  rec,err:=fresh.Service.Submit(raw,q.OperationID,at)
  if err!=nil{ingressError(w,err);return}
  ingressResponse(w,200,rec);return
 }
 if !exists{ingressFailure(w,404,"not_found");return}
 if q.Action=="status"{ingressResponse(w,200,rec);return}
 // Cancellation is deliberately initial-state-only. It cannot convert an
 // uncertain provider effect into a claim of no delivery. Replay remains
 // canonical even when the cancellation was already committed.
 command:=core.Command{ID:q.CorrelationID,OpID:q.OperationID,Action:"cancel",Expected:q.Expected}
 rec,err=(core.Engine{Store:secured}).Apply(senderPrincipal,command)
 if err!=nil{ingressError(w,err);return}
 ingressResponse(w,200,rec)
}
