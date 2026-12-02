// Package artifactintegration qualifies a bounded, synthetic encrypted
// artifact path. It is not a production protocol, credential issuer or SDK.
// Cryptography is provided by age HybridRecipient and standard Ed25519.
// The signed Go JSON fixture is not a frozen cross-language wire format.
package artifactintegration

import (
 "bytes"
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "time"

 "filippo.io/age"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
)

const maxPlain = 512*1024
const maxPacket = 2*1024*1024
const fixtureProvider = "matrix-media-fixture"
const fixtureConfiguration = "age-hybrid-local-metadata-v1"
var errDenied = errors.New("fixture_admission_denied")
var senderPrincipal = core.Principal{ID:"demo-sender",Role:"sender"}
var workerPrincipal = core.Principal{ID:"demo-worker",Role:"worker"}
var recipientPrincipal = core.Principal{ID:"demo-recipient",Role:"recipient"}

type Grant struct {
 ID string
 Message string
 Sender string
 Recipient string
 SenderSigning string
 RecipientSigning string
 EncryptionRecipient string
 NotBefore int64
 Expires int64
 MaxBytes int64
 Request policy.Request
}
type SignedGrant struct { Body Grant; Signature []byte }
type SignedEvidence struct { Body policy.Evidence; Signature []byte }
type Trust struct {
 Authority ed25519.PublicKey
 Qualifier ed25519.PublicKey
 Sender ed25519.PublicKey
 Recipient ed25519.PublicKey
 AgeRecipient string
 Evidence SignedEvidence
 RevokedGrants map[string]bool
 RevokedQualifications map[string]bool
}
type Manifest struct {
 Message string
 GrantDigest string
 CipherDigest string
 CipherBytes int64
 PlainBytes int64
 Expires int64
}
type Packet struct {
 Grant SignedGrant
 Manifest Manifest
 SenderSignature []byte
 Ciphertext []byte
}
type Receipt struct {
 Message string
 Grant string
 PacketDigest string
 Recipient string
 Issued int64
 Outcome string
}
type SignedReceipt struct { Body Receipt; Signature []byte }

func digest(b []byte)string{
 h:=sha256.Sum256(b)
 return hex.EncodeToString(h[:])
}
func canonical(v any)([]byte,error){return json.Marshal(v)}
func hashValue(v any)(string,error){b,err:=canonical(v);if err!=nil{return "",err};return digest(b),nil}
func signedBytes(domain string,v any)([]byte,error){
 b,err:=canonical(v);if err!=nil{return nil,err}
 return append([]byte("secure-messaging-rdte-v1/"+domain+"\x00"),b...),nil
}
func sign(key ed25519.PrivateKey,domain string,v any)([]byte,error){
 if len(key)!=ed25519.PrivateKeySize{return nil,errDenied}
 b,err:=signedBytes(domain,v);if err!=nil{return nil,err}
 return ed25519.Sign(key,b),nil
}
func verify(key ed25519.PublicKey,domain string,v any,sig []byte)bool{
 if len(key)!=ed25519.PublicKeySize||len(sig)!=ed25519.SignatureSize{return false}
 b,err:=signedBytes(domain,v)
 return err==nil&&ed25519.Verify(key,b,sig)
}
func sameKey(key ed25519.PrivateKey,pub ed25519.PublicKey)bool{
 return len(key)==ed25519.PrivateKeySize&&len(pub)==ed25519.PublicKeySize&&bytes.Equal(key.Public().(ed25519.PublicKey),pub)
}
func decode(raw []byte,v any)error{
 if len(raw)==0||len(raw)>maxPacket||json.Unmarshal(raw,v)!=nil{return errDenied}
 // Require the one canonical fixture serialization; duplicate/unknown fields,
 // invalid Unicode normalization by the decoder and trailing bytes are denied.
 b,err:=canonical(v)
 if err!=nil||!bytes.Equal(b,raw){return errDenied}
 return nil
}
func (t Trust) authorize(g SignedGrant,now time.Time)error{
 b:=g.Body
 want:=policy.Request{Profile:policy.Confidential,Provider:fixtureProvider,Configuration:fixtureConfiguration,Recipient:recipientPrincipal.ID}
 if !verify(t.Authority,"grant",b,g.Signature)||!verify(t.Qualifier,"evidence",t.Evidence.Body,t.Evidence.Signature)||
  len(t.Sender)!=ed25519.PublicKeySize||len(t.Recipient)!=ed25519.PublicKeySize||
  t.RevokedGrants[b.ID]||t.RevokedQualifications[t.Evidence.Body.QualificationID]||
  b.Sender!=senderPrincipal.ID||b.Recipient!=recipientPrincipal.ID||b.Request!=want||
  b.SenderSigning!=digest(t.Sender)||b.RecipientSigning!=digest(t.Recipient)||
  b.EncryptionRecipient!=digest([]byte(t.AgeRecipient))||
  b.NotBefore<=0||b.Expires<=b.NotBefore||b.Expires-b.NotBefore>600||
  now.Unix()<b.NotBefore||now.Unix()>=b.Expires||b.MaxBytes<=0||b.MaxBytes>maxPlain||
  (core.Command{ID:b.Message,OpID:b.ID,Action:"submit",Expected:0}).Validate()!=nil{
  return errDenied
 }
 if err:=policy.Evaluate(want,t.Evidence.Body,now);err!=nil{return errDenied}
 if _,err:=age.ParseHybridRecipient(t.AgeRecipient);err!=nil{return errDenied}
 return nil
}
func Seal(t Trust,g SignedGrant,sender ed25519.PrivateKey,plain io.Reader,now time.Time)([]byte,error){
 // Before reading any caller payload or opening any persistence path.
 if err:=t.authorize(g,now);err!=nil{return nil,err}
 if !sameKey(sender,t.Sender)||plain==nil{return nil,errDenied}
 recipient,err:=age.ParseHybridRecipient(t.AgeRecipient);if err!=nil{return nil,err}
 var ciphertext bytes.Buffer
 writer,err:=age.Encrypt(&ciphertext,recipient);if err!=nil{return nil,err}
 n,err:=io.Copy(writer,io.LimitReader(plain,g.Body.MaxBytes+1))
 closeErr:=writer.Close()
 if err!=nil{return nil,err}
 if closeErr!=nil{return nil,closeErr}
 if n>g.Body.MaxBytes{return nil,errDenied}
 grantDigest,err:=hashValue(g);if err!=nil{return nil,err}
 m:=Manifest{Message:g.Body.Message,GrantDigest:grantDigest,CipherDigest:digest(ciphertext.Bytes()),CipherBytes:int64(ciphertext.Len()),PlainBytes:n,Expires:g.Body.Expires}
 sig,err:=sign(sender,"manifest",m);if err!=nil{return nil,err}
 raw,err:=canonical(Packet{Grant:g,Manifest:m,SenderSignature:sig,Ciphertext:ciphertext.Bytes()})
 if err!=nil||len(raw)>maxPacket{return nil,errDenied}
 return raw,nil
}
func Validate(t Trust,raw []byte,now time.Time)(Packet,error){
 var p Packet
 if err:=decode(raw,&p);err!=nil{return Packet{},err}
 if err:=t.authorize(p.Grant,now);err!=nil{return Packet{},err}
 gd,err:=hashValue(p.Grant);if err!=nil{return Packet{},err}
 m,g:=p.Manifest,p.Grant.Body
 if !verify(t.Sender,"manifest",m,p.SenderSignature)||
  m.Message!=g.Message||m.GrantDigest!=gd||m.Expires!=g.Expires||
  m.CipherBytes<=0||m.CipherBytes!=int64(len(p.Ciphertext))||m.CipherDigest!=digest(p.Ciphertext)||
  m.PlainBytes<0||m.PlainBytes>g.MaxBytes{
  return Packet{},errDenied
 }
 return p,nil
}
func Receive(t Trust,raw []byte,identity *age.HybridIdentity,recipient ed25519.PrivateKey,now time.Time)([]byte,[]byte,error){
 p,err:=Validate(t,raw,now);if err!=nil{return nil,nil,err}
 if identity==nil||identity.Recipient().String()!=t.AgeRecipient||!sameKey(recipient,t.Recipient){return nil,nil,errDenied}
 reader,err:=age.Decrypt(bytes.NewReader(p.Ciphertext),identity);if err!=nil{return nil,nil,errDenied}
 // Bounded fixture: do not release partially verified plaintext. Read through
 // EOF to authenticate the age stream, then check the signed expected size.
 plain,err:=io.ReadAll(io.LimitReader(reader,p.Grant.Body.MaxBytes+1))
 if err!=nil||int64(len(plain))!=p.Manifest.PlainBytes{return nil,nil,errDenied}
 body:=Receipt{Message:p.Manifest.Message,Grant:p.Grant.Body.ID,PacketDigest:digest(raw),Recipient:recipientPrincipal.ID,Issued:now.Unix(),Outcome:"artifact_verified"}
 sig,err:=sign(recipient,"receipt",body);if err!=nil{return nil,nil,err}
 proof,err:=canonical(SignedReceipt{Body:body,Signature:sig})
 if err!=nil{return nil,nil,err}
 return plain,proof,nil
}
func VerifyReceipt(t Trust,raw,proof []byte,now time.Time)error{
 p,err:=Validate(t,raw,now);if err!=nil{return err}
 var receipt SignedReceipt
 if len(proof)>8192||decode(proof,&receipt)!=nil{return errDenied}
 b,g:=receipt.Body,p.Grant.Body
 if !verify(t.Recipient,"receipt",b,receipt.Signature)||b.Message!=g.Message||b.Grant!=g.ID||
  b.PacketDigest!=digest(raw)||b.Recipient!=g.Recipient||b.Outcome!="artifact_verified"||
  b.Issued<g.NotBefore||b.Issued>=g.Expires||b.Issued>now.Unix(){return errDenied}
 return nil
}
type Service struct { Store *core.SQLite; Trust Trust }
func(s Service) Submit(raw []byte,op string,now time.Time)(core.Record,error){
 p,err:=Validate(s.Trust,raw,now);if err!=nil{return core.Record{},err}
 if s.Store==nil{return core.Record{},errDenied}
 cmd:=core.Command{ID:p.Manifest.Message,OpID:op,Action:"submit",Expected:0}
 bound,err:=s.Store.BindFixtureData(cmd,core.BoundSealed,raw);if err!=nil{return core.Record{},err}
 return (core.Engine{Store:bound}).Apply(senderPrincipal,cmd)
}
func(s Service) Stored(id string,now time.Time)([]byte,error){
 if s.Store==nil{return nil,errDenied}
 raw,ok,err:=s.Store.ReadBoundData(id,core.BoundSealed)
 if err!=nil{return nil,err};if !ok{return nil,errDenied}
 p,err:=Validate(s.Trust,raw,now)
 if err!=nil||p.Manifest.Message!=id{return nil,errDenied}
 return raw,nil
}
func(s Service) Worker(id,op,action string,version uint64,now time.Time)(core.Record,error){
 if action!="start"&&action!="sent"&&action!="defer"&&action!="fail"{return core.Record{},errDenied}
 if _,err:=s.Stored(id,now);err!=nil{return core.Record{},err}
 return (core.Engine{Store:s.Store}).Apply(workerPrincipal,core.Command{ID:id,OpID:op,Action:action,Expected:version})
}
func(s Service) Ack(id,op string,version uint64,proof []byte,now time.Time)(core.Record,error){
 raw,err:=s.Stored(id,now);if err!=nil{return core.Record{},err}
 if err=VerifyReceipt(s.Trust,raw,proof,now);err!=nil{return core.Record{},err}
 cmd:=core.Command{ID:id,OpID:op,Action:"ack",Expected:version}
 bound,err:=s.Store.BindFixtureData(cmd,core.BoundReceipt,proof);if err!=nil{return core.Record{},err}
 return (core.Engine{Store:bound}).Apply(recipientPrincipal,cmd)
}
func(s Service) Complete(id,op string,version uint64,now time.Time)(core.Record,error){
 raw,err:=s.Stored(id,now);if err!=nil{return core.Record{},err}
 proof,ok,err:=s.Store.ReadBoundData(id,core.BoundReceipt)
 if err!=nil{return core.Record{},err};if !ok{return core.Record{},errDenied}
 if err=VerifyReceipt(s.Trust,raw,proof,now);err!=nil{return core.Record{},err}
 return (core.Engine{Store:s.Store}).Apply(recipientPrincipal,core.Command{ID:id,OpID:op,Action:"complete",Expected:version})
}
