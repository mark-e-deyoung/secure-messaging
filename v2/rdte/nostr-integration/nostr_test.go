package transportintegration

import (
 "encoding/json"
 "errors"
 "strings"
 "testing"
 "time"

 "fiatjaf.com/nostr"
 "fiatjaf.com/nostr/nip44"
 "fiatjaf.com/nostr/nip59"
)

func must(t *testing.T,err error){t.Helper();if err!=nil{t.Fatal(err)}}

// Synthetic cryptographic primitive qualification only; no relay connection
// or forward secrecy claim. All identities are freshly generated in memory.
func checkedUnwrap(w nostr.Event,recipient nostr.SecretKey,expectedSender nostr.PubKey)(nostr.Event,error){
 copyEvent:=w;copyEvent.SetID()
 if w.Kind!=1059||copyEvent.ID!=w.ID||!w.VerifySignature(){return nostr.Event{},errors.New("invalid wrap")}
 matches:=0
 for _,tag:=range w.Tags{if len(tag)>=2&&tag[0]=="p"{if tag[1]!=recipient.Public().Hex(){return nostr.Event{},errors.New("wrong recipient")};matches++}}
 if matches!=1{return nostr.Event{},errors.New("recipient absent or ambiguous")}
 rumor,err:=nip59.GiftUnwrap(w,func(other nostr.PubKey,ciphertext string)(string,error){
  key,err:=nip44.GenerateConversationKey(other,recipient);if err!=nil{return "",err}
  return nip44.Decrypt(ciphertext,key)
 })
 if err!=nil{return nostr.Event{},err}
 copyEvent=rumor;copyEvent.SetID()
 if rumor.Kind!=14||rumor.PubKey!=expectedSender||copyEvent.ID!=rumor.ID{return nostr.Event{},errors.New("invalid rumor")}
 matches=0
 for _,tag:=range rumor.Tags{if len(tag)>=2&&tag[0]=="p"{if tag[1]!=recipient.Public().Hex(){return nostr.Event{},errors.New("wrong rumor target")};matches++}}
 if matches!=1{return nostr.Event{},errors.New("rumor target absent or ambiguous")}
 return rumor,nil
}
func TestNostrNIP44AndGiftWrap(t *testing.T){
 sender,recipient,other:=nostr.Generate(),nostr.Generate(),nostr.Generate()
 plain:="synthetic-confidential-fixture"
 key,err:=nip44.GenerateConversationKey(recipient.Public(),sender);must(t,err)
 back,err:=nip44.GenerateConversationKey(sender.Public(),recipient);must(t,err)
 if key!=back{t.Fatal("conversation key mismatch")}
 ciphertext,err:=nip44.Encrypt(plain,key);must(t,err)
 decoded,err:=nip44.Decrypt(ciphertext,back);must(t,err)
 if decoded!=plain||strings.Contains(ciphertext,plain){t.Fatal("ciphertext round-trip failed")}
 wrong,err:=nip44.GenerateConversationKey(sender.Public(),other);must(t,err)
 if _,err=nip44.Decrypt(ciphertext,wrong);err==nil{t.Fatal("wrong key decrypted")}
 rumor:=nostr.Event{Kind:14,PubKey:sender.Public(),CreatedAt:nostr.Timestamp(time.Now().Unix()),Tags:nostr.Tags{{"p",recipient.Public().Hex()}},Content:plain}
 rumor.SetID()
 wrap,err:=nip59.GiftWrap(rumor,recipient.Public(),func(text string)(string,error){return nip44.Encrypt(text,key)},func(e *nostr.Event)error{return e.Sign(sender)},nil)
 must(t,err)
 raw,err:=json.Marshal(wrap);must(t,err)
 if strings.Contains(string(raw),plain){t.Fatal("plaintext leaked in outer event")}
 var restored nostr.Event
 must(t,json.Unmarshal(raw,&restored))
 decodedEvent,err:=checkedUnwrap(restored,recipient,sender.Public());must(t,err)
 if decodedEvent.Content!=plain||decodedEvent.ID!=rumor.ID{t.Fatal("gift wrap round-trip mismatch")}
 if _,err=checkedUnwrap(restored,other,sender.Public());err==nil{t.Fatal("wrong recipient unwrapped")}
 if _,err=checkedUnwrap(restored,recipient,other.Public());err==nil{t.Fatal("wrong sender accepted")}
 tampered:=restored;tampered.Content+="A"
 if _,err=checkedUnwrap(tampered,recipient,sender.Public());err==nil{t.Fatal("tampered outer event accepted")}
}
