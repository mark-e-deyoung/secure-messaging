package policy

import (
 "errors"
 "testing"
 "time"
)

// Enumerate every offered capability subset. The stricter LiveSecret oracle
// is derived from the reference consumer's all-confidential-plus constraint;
// it is a candidate floor, not a provider qualification or production claim.
func TestProfileCapabilityFloor(t *testing.T) {
 now:=time.Unix(1000,0)
 caps:=[]Capability{AuthenticatedPeer,VerifiedDevice,E2EE,ProtectedArtifact,ProtectedTransport,CiphertextPersistence,NoPlaintextPersistence,AuthenticatedReceipt,ForwardSecrecy}
 profiles:=[]struct{profile Profile; required uint}{
  {Standard, 1<<0|1<<4},
  {Confidential, 1<<0|1<<1|1<<2|1<<3|1<<5|1<<7},
  {LiveSecret, 1<<0|1<<1|1<<2|1<<3|1<<5|1<<6|1<<7},
 }
 total,wrongAccept,wrongRefuse:=0,0,0
 for _,p:=range profiles {
  for _,fs:=range []bool{false,true} {
   need:=p.required
   if fs {need|=1<<8}
   for mask:=uint(0);mask<1<<len(caps);mask++ {
    r:=Request{Profile:p.profile,Provider:"fixture",Configuration:"cfg",Recipient:"device",RequireForwardSecrecy:fs}
    e:=Evidence{Provider:r.Provider,Configuration:r.Configuration,Recipient:r.Recipient,QualificationID:"synthetic",NotBefore:now.Add(-time.Second),Expires:now.Add(time.Second),Capabilities:map[Capability]bool{}}
    for i,c:=range caps {e.Capabilities[c]=mask&(1<<i)!=0}
    want:=mask&need==need
    got:=Evaluate(r,e,now)
    total++
    if got==nil&&!want {wrongAccept++}
    if got!=nil&&want {wrongRefuse++}
    if got!=nil&&!errors.Is(got,ErrUnqualified){t.Fatalf("unexpected error: %v",got)}
   }
  }
 }
 t.Logf("cells=%d false_accept=%d false_refuse=%d",total,wrongAccept,wrongRefuse)
 if total!=3072||wrongAccept!=0||wrongRefuse!=0{t.Fatalf("capability floor violated")}
}
