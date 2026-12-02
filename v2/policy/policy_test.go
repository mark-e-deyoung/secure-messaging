package policy
import (
 "testing"
 "time"
)
func TestFailClosed(t *testing.T){
 now:=time.Unix(1000,0)
 r:=Request{Profile:Confidential,Provider:"fixture",Configuration:"cfg",Recipient:"device",RequireForwardSecrecy:true}
 e:=Evidence{Provider:r.Provider,Configuration:r.Configuration,Recipient:r.Recipient,QualificationID:"synthetic",NotBefore:now.Add(-time.Second),Expires:now.Add(time.Hour),Capabilities:map[Capability]bool{AuthenticatedPeer:true,VerifiedDevice:true,E2EE:true,ProtectedArtifact:true,CiphertextPersistence:true,AuthenticatedReceipt:true,ForwardSecrecy:true}}
 if err:=Evaluate(r,e,now);err!=nil{t.Fatal(err)}
 for _,c:=range []Capability{AuthenticatedPeer,VerifiedDevice,E2EE,ProtectedArtifact,CiphertextPersistence,AuthenticatedReceipt,ForwardSecrecy}{
  e.Capabilities[c]=false
  if Evaluate(r,e,now)==nil{t.Fatalf("missing %s accepted",c)}
  e.Capabilities[c]=true
 }
 if Evaluate(r,e,e.Expires)==nil{t.Fatal("expired evidence accepted")}
 bad:=e;bad.Revoked=true;if Evaluate(r,bad,now)==nil{t.Fatal("revoked evidence accepted")}
 bad=e;bad.Recipient="other";if Evaluate(r,bad,now)==nil{t.Fatal("wrong recipient accepted")}
 bad=e;bad.Configuration="other";if Evaluate(r,bad,now)==nil{t.Fatal("wrong config accepted")}
 r.Profile=LiveSecret;r.RequireForwardSecrecy=false
 if Evaluate(r,e,now)==nil{t.Fatal("durable encryption confused with no persistence")}
 e.Capabilities[NoPlaintextPersistence]=true
 if Evaluate(r,e,now)!=nil{t.Fatal("qualified fixture refused")}
 r.Profile="unrecognized";if Evaluate(r,e,now)==nil{t.Fatal("unknown profile accepted")}
}
