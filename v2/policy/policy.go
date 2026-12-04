// Package policy is a pure, fail-closed capability evaluator. Evidence must
// already be authenticated by a trusted local qualification registry; this
// package does not authenticate evidence or authorize application payloads.
package policy

import (
 "errors"
 "time"
)
type Capability string
const (
 AuthenticatedPeer Capability="authenticated_peer"
 VerifiedDevice Capability="verified_device"
 E2EE Capability="e2ee"
 ProtectedArtifact Capability="protected_artifact"
 ProtectedTransport Capability="protected_transport"
 CiphertextPersistence Capability="ciphertext_persistence"
 NoPlaintextPersistence Capability="no_plaintext_persistence"
 AuthenticatedReceipt Capability="authenticated_receipt"
 ForwardSecrecy Capability="forward_secrecy"
)
type Profile string
const (
 Standard Profile="standard_private"
 Confidential Profile="confidential_artifact"
 LiveSecret Profile="live_secret"
)
var ErrUnqualified=errors.New("delivery_profile_not_qualified")
type Request struct {
 Profile Profile
 Provider string
 Configuration string
 Recipient string
 RequireForwardSecrecy bool
}
type Evidence struct {
 Provider string
 Configuration string
 Recipient string
 QualificationID string
 NotBefore time.Time
 Expires time.Time
 Revoked bool
 Capabilities map[Capability]bool
}
func Evaluate(r Request,e Evidence,now time.Time)error {
 if now.IsZero()||r.Provider==""||r.Configuration==""||r.Recipient==""||
  e.QualificationID==""||e.Provider!=r.Provider||e.Configuration!=r.Configuration||e.Recipient!=r.Recipient||
  e.Revoked||e.NotBefore.IsZero()||!e.Expires.After(e.NotBefore)||now.Before(e.NotBefore)||!now.Before(e.Expires){return ErrUnqualified}
 var need []Capability
 switch r.Profile {
 case Standard:need=[]Capability{AuthenticatedPeer,ProtectedTransport}
 case Confidential:need=[]Capability{AuthenticatedPeer,VerifiedDevice,E2EE,ProtectedArtifact,CiphertextPersistence,AuthenticatedReceipt}
 // LiveSecret is the conservative confidential-artifact floor plus explicit
 // no-plaintext persistence. A separately qualified ephemeral transport
 // may need an explicit different profile; do not infer it from missing
 // ciphertext-persistence evidence.
 case LiveSecret:need=[]Capability{AuthenticatedPeer,VerifiedDevice,E2EE,ProtectedArtifact,CiphertextPersistence,AuthenticatedReceipt,NoPlaintextPersistence}
 default:return ErrUnqualified
 }
 if r.RequireForwardSecrecy{need=append(need,ForwardSecrecy)}
 for _,c:=range need{if !e.Capabilities[c]{return ErrUnqualified}}
 return nil
}
