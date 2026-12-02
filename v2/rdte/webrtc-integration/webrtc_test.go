package transportintegration

import (
 "crypto/ed25519"
 "crypto/rand"
 "encoding/json"
 "errors"
 "net"
 "strings"
 "testing"
 "time"

 "github.com/pion/ice/v4"
 "github.com/pion/webrtc/v4"
)

// This test binds synthetic peer identity to the complete SDP, including the
// DTLS fingerprint. It is not a production signaling or authorization protocol.
type signal struct {
 Context string
 Sender string
 Recipient string
 Session string
 Expires int64
 Description webrtc.SessionDescription
}
func signed(s signal,key ed25519.PrivateKey)([]byte,[]byte,error){
 b,err:=json.Marshal(s);if err!=nil{return nil,nil,err}
 return b,ed25519.Sign(key,b),nil
}
func verify(b,sig []byte,pub ed25519.PublicKey,from,to,session string,typ webrtc.SDPType,now time.Time)(webrtc.SessionDescription,error){
 var s signal
 if len(b)>128*1024||!ed25519.Verify(pub,b,sig)||json.Unmarshal(b,&s)!=nil||
  s.Context!="synthetic-webrtc-signal-v1"||s.Sender!=from||s.Recipient!=to||s.Session!=session||
  s.Expires<=now.Unix()||s.Expires>now.Add(time.Minute).Unix()||
  s.Description.Type!=typ||!strings.Contains(s.Description.SDP,"a=fingerprint:"){
  return webrtc.SessionDescription{},errors.New("signal_denied")
 }
 return s.Description,nil
}
func must(t *testing.T,err error){t.Helper();if err!=nil{t.Fatal(err)}}
func wait(t *testing.T,ch <-chan struct{},label string){
 t.Helper();select{case <-ch:case <-time.After(20*time.Second):t.Fatalf("%s timeout",label)}
}
func TestWebRTCLoopbackVerifiedSignalAndReceipt(t *testing.T){
 aPub,aKey,err:=ed25519.GenerateKey(rand.Reader);must(t,err)
 bPub,bKey,err:=ed25519.GenerateKey(rand.Reader);must(t,err)
 var engine webrtc.SettingEngine
 engine.SetIncludeLoopbackCandidate(true)
 engine.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
 engine.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
 engine.SetIPFilter(func(ip net.IP)bool{return ip.IsLoopback()})
 engine.SetRemoteIPFilter(func(ip net.IP)bool{return ip.IsLoopback()})
 api:=webrtc.NewAPI(webrtc.WithSettingEngine(engine))
 a,err:=api.NewPeerConnection(webrtc.Configuration{});must(t,err);defer a.Close()
 b,err:=api.NewPeerConnection(webrtc.Configuration{});must(t,err);defer b.Close()
 // No STUN, TURN, public relay or external network endpoint.
 dc,err:=a.CreateDataChannel("fixture",nil);must(t,err)
 open:=make(chan struct{},1)
 received:=make(chan string,2)
 errs:=make(chan error,2)
 dc.OnOpen(func(){open<-struct{}{}})
 dc.OnMessage(func(m webrtc.DataChannelMessage){received<-string(m.Data)})
 b.OnDataChannel(func(channel *webrtc.DataChannel){
  channel.OnMessage(func(m webrtc.DataChannelMessage){
   if string(m.Data)!="synthetic-message"{errs<-errors.New("unexpected payload");return}
   if err:=channel.SendText("receipt:synthetic-message");err!=nil{errs<-err}
  })
 })
 gatherA:=webrtc.GatheringCompletePromise(a)
 offer,err:=a.CreateOffer(nil);must(t,err)
 must(t,a.SetLocalDescription(offer));wait(t,gatherA,"offer ICE")
 now:=time.Now()
 session:="fixture-session"
 offerSignal:=signal{"synthetic-webrtc-signal-v1","fixture-a","fixture-b",session,now.Add(45*time.Second).Unix(),*a.LocalDescription()}
 body,sig,err:=signed(offerSignal,aKey);must(t,err)
 remote,err:=verify(body,sig,aPub,"fixture-a","fixture-b",session,webrtc.SDPTypeOffer,now);must(t,err)
 if _,err=verify(body,sig,bPub,"fixture-a","fixture-b",session,webrtc.SDPTypeOffer,now);err==nil{t.Fatal("wrong key accepted")}
 if _,err=verify(body,sig,aPub,"fixture-a","other",session,webrtc.SDPTypeOffer,now);err==nil{t.Fatal("wrong recipient accepted")}
 if _,err=verify(body,sig,aPub,"fixture-a","fixture-b",session,webrtc.SDPTypeOffer,now.Add(time.Minute));err==nil{t.Fatal("expired signaling accepted")}
 tampered:=append([]byte(nil),body...);tampered[len(tampered)-1]^=1
 if _,err=verify(tampered,sig,aPub,"fixture-a","fixture-b",session,webrtc.SDPTypeOffer,now);err==nil{t.Fatal("tampered signaling accepted")}
 must(t,b.SetRemoteDescription(remote))
 gatherB:=webrtc.GatheringCompletePromise(b)
 answer,err:=b.CreateAnswer(nil);must(t,err)
 must(t,b.SetLocalDescription(answer));wait(t,gatherB,"answer ICE")
 answerSignal:=signal{"synthetic-webrtc-signal-v1","fixture-b","fixture-a",session,now.Add(45*time.Second).Unix(),*b.LocalDescription()}
 body,sig,err=signed(answerSignal,bKey);must(t,err)
 remote,err=verify(body,sig,bPub,"fixture-b","fixture-a",session,webrtc.SDPTypeAnswer,time.Now());must(t,err)
 must(t,a.SetRemoteDescription(remote));wait(t,open,"data channel")
 for i:=0;i<2;i++{
  must(t,dc.SendText("synthetic-message"))
  select{
  case msg:=<-received:if msg!="receipt:synthetic-message"{t.Fatal("unexpected receipt")}
  case err:=<-errs:t.Fatal(err)
  case <-time.After(10*time.Second):t.Fatal("receipt timeout")
  }
 }
}
