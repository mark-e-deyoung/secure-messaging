package policy

import (
 "bytes"
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "sort"
 "strings"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Consumer-side qualification contract, NOT an issuer or a frozen HLIB
// wire protocol. Pinned issuer, audience and registry come from local
// configuration, never the untrusted envelope. No secrets in snapshots.
var ErrRegistryDenied=errors.New("registry_snapshot_denied")
const RegistryAudience="secure-messaging-fixture"
type RegistrySnapshot struct {
 Registry string
 Audience string
 Epoch uint64
 NotBefore int64
 Expires int64
 Revoked []string
}
type SignedRegistrySnapshot struct {
 Body RegistrySnapshot
 Signature []byte
}
type RegistryCheckpointStore interface{ObserveFixtureTrustCheckpoint(core.TrustObservation)error}
type RegistryVerifier struct {
 Registry string
 Issuer ed25519.PublicKey
 Checkpoints RegistryCheckpointStore
}
func registryID(s string)bool{
 if len(s)==0||len(s)>128{return false}
 for i:=0;i<len(s);i++{c:=s[i];if !(c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='-'||c=='_'||c=='.'||c==':'){return false}}
 return true
}
func registryHash(b []byte)string{h:=sha256.Sum256(b);return hex.EncodeToString(h[:])}
func RegistrySigningBytes(b RegistrySnapshot)([]byte,error){
 raw,err:=json.Marshal(b);if err!=nil{return nil,err}
 return append([]byte("sm-registry-fixture-v1\x00"),raw...),nil
}
// Observe checks a signed snapshot and advances a persistent checkpoint,
// even when the requested subject is revoked. This does not issue access.
// The caller must pass a trusted host clock, and integrate the resulting
// decision into the protected state/effect transaction before production use.
func(v RegistryVerifier)verifySnapshot(snapshot SignedRegistrySnapshot,subjects []string,now time.Time)(core.TrustObservation,error){
 b:=snapshot.Body
 if !registryID(v.Registry)||v.Checkpoints==nil||len(v.Issuer)!=ed25519.PublicKeySize||len(snapshot.Signature)!=ed25519.SignatureSize||
  b.Registry!=v.Registry||b.Audience!=RegistryAudience||b.Epoch==0||b.Epoch>core.MaxVersion||
  now.IsZero()||b.NotBefore<=0||b.Expires<=b.NotBefore||b.Expires-b.NotBefore>300||
  now.Unix()<b.NotBefore||now.Unix()>=b.Expires||len(b.Revoked)>1024||!sort.StringsAreSorted(b.Revoked)||len(subjects)==0||len(subjects)>32{return core.TrustObservation{},ErrRegistryDenied}
 for i,s:=range b.Revoked{if !registryID(s)||(i>0&&s==b.Revoked[i-1])||!strings.Contains(s,":"){return core.TrustObservation{},ErrRegistryDenied}}
 for _,s:=range subjects{if !registryID(s)||!strings.Contains(s,":"){return core.TrustObservation{},ErrRegistryDenied}}
 raw,err:=RegistrySigningBytes(b);if err!=nil||!ed25519.Verify(v.Issuer,raw,snapshot.Signature){return core.TrustObservation{},ErrRegistryDenied}
 scope:=registryHash(bytes.Join([][]byte{[]byte("sm-registry-scope-v1"),v.Issuer,[]byte(v.Registry),[]byte(RegistryAudience)},[]byte{0}))
 observation:=core.TrustObservation{Scope:scope,Epoch:b.Epoch,Digest:registryHash(raw),Observed:now.Unix(),Revoked:append([]string(nil),b.Revoked...)}
 return observation,nil
}

func(v RegistryVerifier)Observe(snapshot SignedRegistrySnapshot,subjects []string,now time.Time)error{
 o,err:=v.verifySnapshot(snapshot,subjects,now);if err!=nil{return err}
 if err=v.Checkpoints.ObserveFixtureTrustCheckpoint(o);err!=nil{return err}
 for _,s:=range subjects{if i:=sort.SearchStrings(o.Revoked,s);i<len(o.Revoked)&&o.Revoked[i]==s{return ErrRegistryDenied}}
 return nil
}

// Authorize produces a short-lived internal transaction guard after verifying
// the signed registry. The store must recheck the checkpoint under its
// writer lock. The clock comes from the trusted host/service, not the client.
// limits are other verified expiry bounds (grant, permit, qualification).
func(v RegistryVerifier)Authorize(snapshot SignedRegistrySnapshot,subjects []string,clock func()time.Time,limits ...int64)(core.TrustUse,error){
 if clock==nil{return core.TrustUse{},ErrRegistryDenied}
 now:=clock()
 o,err:=v.verifySnapshot(snapshot,subjects,now);if err!=nil{return core.TrustUse{},err}
 if err=v.Checkpoints.ObserveFixtureTrustCheckpoint(o);err!=nil{return core.TrustUse{},err}
 for _,s:=range subjects{if i:=sort.SearchStrings(o.Revoked,s);i<len(o.Revoked)&&o.Revoked[i]==s{return core.TrustUse{},ErrRegistryDenied}}
 expires:=snapshot.Body.Expires
 for _,limit:=range limits{if limit<expires{expires=limit}}
 if expires<=now.Unix(){return core.TrustUse{},ErrRegistryDenied}
 return core.TrustUse{Scope:o.Scope,Epoch:o.Epoch,Digest:o.Digest,NotBefore:snapshot.Body.NotBefore,Expires:expires,Subjects:append([]string(nil),subjects...),Clock:clock},nil
}
