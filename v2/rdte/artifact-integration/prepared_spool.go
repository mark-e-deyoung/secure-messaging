package artifactintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/tls"
 "crypto/x509"
 "database/sql"
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "net/url"
 "strconv"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

// Separate consumer-side immutable intent custody, NOT a delivery state
// machine or authorization store. Only sealed packets are persisted.
// This bounded fixture requires a trusted local DB, configured scope and
// current authority at ingress. No production key custody or rollback anchor.
type PreparedScope struct {
 Request IngressRequest
 Origin string
 ServerPin string
 PeerPin string
}
type PreparedSpool struct {db *sql.DB}
var ErrPreparedConflict=errors.New("prepared_intent_conflict")
var ErrSubmissionUncertain=errors.New("submission_outcome_uncertain")
var ErrSubmissionRefused=errors.New("submission_refused")

func NewPreparedSpool(db *sql.DB)(*PreparedSpool,error){
 if db==nil{return nil,errDenied}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 _,err:=db.ExecContext(ctx,"CREATE TABLE IF NOT EXISTS sm_prepared_v1 (correlation TEXT PRIMARY KEY NOT NULL, scope BLOB NOT NULL CHECK(length(scope)<=4096), digest TEXT NOT NULL CHECK(length(digest)=64), packet BLOB NOT NULL CHECK(length(packet)>0 AND length(packet)<=2097152))")
 if err!=nil{return nil,err}
 return &PreparedSpool{db},nil
}

func preparedScopeBytes(s PreparedScope)([]byte,error){
 q:=s.Request
 if q.Action!="submit"||q.Expected!=0||q.Profile!=policy.Confidential||!validScope(s.ServerPin)||!validScope(s.PeerPin)||
  (core.Command{ID:q.CorrelationID,OpID:q.OperationID,Action:"submit"}).Validate()!=nil||
  (core.Command{ID:q.RecipientRef,OpID:q.OperationID,Action:"submit"}).Validate()!=nil{return nil,errDenied}
 // Fixed loopback fixture only; scope cannot redirect a prepared packet to
 // another destination. Origin and pins are supplied by trusted runtime.
 u,err:=url.Parse(s.Origin)
 if err!=nil||u.Scheme!="https"||u.Hostname()!="127.0.0.1"||u.User!=nil||u.Path!=""||u.RawPath!=""||u.RawQuery!=""||u.ForceQuery||u.Fragment!=""||u.Opaque!=""{return nil,errDenied}
 port,err:=strconv.Atoi(u.Port())
 if err!=nil||port<1||port>65535||s.Origin!="https://"+net.JoinHostPort("127.0.0.1",strconv.Itoa(port)){return nil,errDenied}
 raw,err:=canonical(s)
 if err!=nil||len(raw)>4096{return nil,errDenied}
 return raw,nil
}
func preparedValidate(s PreparedScope,trust Trust,grant SignedGrant,packet []byte,now time.Time)error{
 if _,err:=preparedScopeBytes(s);err!=nil{return err}
 if len(packet)==0||len(packet)>maxPacket||grant.Body.Message!=s.Request.CorrelationID||grant.Body.Request.Profile!=s.Request.Profile{return errDenied}
 p,err:=Validate(trust,packet,now)
 if err!=nil||!sameGrant(p.Grant,grant){return errDenied}
 return nil
}

type preparedQuery interface {QueryRowContext(context.Context,string,...any)*sql.Row}
func preparedRead(ctx context.Context,q preparedQuery,id string)([]byte,string,[]byte,error){
 var scope,packet []byte
 var sha string
 err:=q.QueryRowContext(ctx,"SELECT scope,digest,packet FROM sm_prepared_v1 WHERE correlation=? AND length(scope)<=4096 AND length(packet)<=2097152",id).Scan(&scope,&sha,&packet)
 if err!=nil{return nil,"",nil,err}
 if !validScope(sha)||digest(packet)!=sha{return nil,"",nil,errDenied}
 return scope,sha,packet,nil
}

// Save accepts already sealed bytes, not a plaintext reader or a signing
// key. A repeat with exact scope and bytes is a no-op; no replacement API.
func(s *PreparedSpool)Save(scope PreparedScope,trust Trust,grant SignedGrant,packet []byte,now time.Time)error{
 if s==nil||s.db==nil||len(packet)>maxPacket{return errDenied}
 // Copy only the bounded caller bytes to avoid aliasing during validation.
 packet=append([]byte(nil),packet...)
 if err:=preparedValidate(scope,trust,grant,packet,now);err!=nil{return err}
 metadata,err:=preparedScopeBytes(scope);if err!=nil{return err}
 sha:=digest(packet)
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
 _,err=tx.ExecContext(ctx,"INSERT INTO sm_prepared_v1(correlation,scope,digest,packet) VALUES(?,?,?,?) ON CONFLICT(correlation) DO NOTHING",scope.Request.CorrelationID,metadata,sha,packet)
 if err!=nil{return err}
 got,existing,raw,err:=preparedRead(ctx,tx,scope.Request.CorrelationID)
 if err!=nil{return err}
 if !bytes.Equal(got,metadata)||existing!=sha||!bytes.Equal(raw,packet){return ErrPreparedConflict}
 return tx.Commit()
}

// Load receives fresh trusted configuration; the stored scope is never
// accepted as an authority decision or an arbitrary endpoint.
func(s *PreparedSpool)Load(scope PreparedScope,trust Trust,grant SignedGrant,now time.Time)([]byte,error){
 if s==nil||s.db==nil{return nil,errDenied}
 metadata,err:=preparedScopeBytes(scope);if err!=nil{return nil,err}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 prior,_,packet,err:=preparedRead(ctx,s.db,scope.Request.CorrelationID)
 if err!=nil{return nil,err}
 if !bytes.Equal(prior,metadata){return nil,ErrPreparedConflict}
 if err=preparedValidate(scope,trust,grant,packet,now);err!=nil{return nil,err}
 return packet,nil
}

// DispatchPrepared performs one explicit restartable submission, with
// current authorization decided by ingress. No resealing, auto-retry or
// local "delivered" state. Credentials are transient trusted inputs only.
func DispatchPrepared(ctx context.Context,s *PreparedSpool,scope PreparedScope,trust Trust,grant SignedGrant,now time.Time,serverDER []byte,clientCert tls.Certificate)(IngressResult,error){
 if ctx==nil||len(serverDER)==0||len(serverDER)>16384||len(clientCert.Certificate)==0||len(clientCert.Certificate)>4||len(clientCert.Certificate[0])>16384||
  digest(serverDER)!=scope.ServerPin||digest(clientCert.Certificate[0])!=scope.PeerPin{return IngressResult{},errDenied}
 cert,err:=x509.ParseCertificate(serverDER);if err!=nil{return IngressResult{},errDenied}
 leaf,err:=x509.ParseCertificate(clientCert.Certificate[0]);if err!=nil{return IngressResult{},errDenied}
 key,ok:=clientCert.PrivateKey.(ed25519.PrivateKey)
 pub,ed:=leaf.PublicKey.(ed25519.PublicKey)
 if !ok||!ed||!sameKey(key,pub){return IngressResult{},errDenied}
 packet,err:=s.Load(scope,trust,grant,now);if err!=nil{return IngressResult{},err}
 roots:=x509.NewCertPool();roots.AddCert(cert)
 tr:=&http.Transport{Proxy:nil,DisableCompression:true,DisableKeepAlives:true,TLSHandshakeTimeout:5*time.Second,TLSClientConfig:&tls.Config{
  MinVersion:tls.VersionTLS13,RootCAs:roots,Certificates:[]tls.Certificate{clientCert},
  VerifyConnection:func(cs tls.ConnectionState)error{
   if len(cs.VerifiedChains)==0||len(cs.PeerCertificates)==0||digest(cs.PeerCertificates[0].Raw)!=scope.ServerPin{return errDenied}
   return nil
  },
 }}
 defer tr.CloseIdleConnections()
 client:=&http.Client{Transport:tr,Timeout:12*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 req,err:=http.NewRequestWithContext(ctx,"POST",scope.Origin+"/v1/artifacts",bytes.NewReader(packet));if err!=nil{return IngressResult{},errDenied}
 q:=scope.Request
 req.Header.Set("X-SM-Recipient",q.RecipientRef)
 req.Header.Set("X-SM-Correlation",q.CorrelationID)
 req.Header.Set("X-SM-Operation",q.OperationID)
 req.Header.Set("X-SM-Profile",string(q.Profile))
 req.Header.Set("Content-Type","application/octet-stream")
 resp,err:=client.Do(req);if err!=nil{return IngressResult{},ErrSubmissionUncertain}
 defer resp.Body.Close()
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,16385))
 if err!=nil||len(raw)>16384{return IngressResult{},ErrSubmissionUncertain}
 if resp.StatusCode!=200{
  // Only an authenticated explicit policy refusal is classified as refusal.
  // Conflict, infrastructure or malformed response leaves outcome uncertain.
  if resp.StatusCode==403&&bytes.Equal(raw,[]byte("{\"error\":\"not_authorized\",\"policy_satisfied\":false}\n")){return IngressResult{},ErrSubmissionRefused}
  return IngressResult{},ErrSubmissionUncertain
 }
 var result IngressResult
 if json.Unmarshal(raw,&result)!=nil||result.CorrelationID!=q.CorrelationID||result.State!=core.Accepted||result.Version!=1||!result.PolicySatisfied{return IngressResult{},ErrSubmissionUncertain}
 exact,err:=canonical(result)
 if err!=nil||!bytes.Equal(raw,append(exact,'\n')){return IngressResult{},ErrSubmissionUncertain}
 return result,nil
}
