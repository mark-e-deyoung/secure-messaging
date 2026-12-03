package matrixe2ee

import (
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "testing"
 "time"

 "maunium.net/go/mautrix/crypto/olm"
 "maunium.net/go/mautrix/id"
 "secure-messaging-matrix-e2ee-rdte/fixture"
)

func TestNativeMatrixRoomEncryption(t *testing.T){
 if os.Getenv("SM_MATRIX_FIXTURE")!="1"{t.Skip("requires disposable Synapse")}
 if olm.Driver!="goolm"{t.Fatal("unexpected Olm backend; build with -tags=goolm")}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 a,b,room,pins:=fixture.OpenPair(t,ctx)
 ap,bp:=pins[0],pins[1]
 wrong:=*bp;wrong.IdentityKey=ap.IdentityKey
 if fixture.CheckRoom(ctx,a,room,[]*id.Device{ap,&wrong})==nil{t.Fatal("substituted recipient key accepted")}
 body:="synthetic-native-room-e2ee-marker"
 eid:=fixture.Send(t,ctx,a,room,pins,body,"fixture-e2ee-message")
 wire:=fixture.GetEncrypted(t,ctx,b,room,eid,ap.UserID,body)
 fixture.DecryptVerified(t,ctx,b,room,wire,ap,body)
 receipt:="synthetic-native-room-receipt:"+eid.String()
 rid:=fixture.Send(t,ctx,b,room,pins,receipt,"fixture-e2ee-receipt")
 ack:=fixture.GetEncrypted(t,ctx,a,room,rid,bp.UserID,receipt)
 fixture.DecryptVerified(t,ctx,a,room,ack,bp,receipt)
 // A new device on the same account has server-side room access but
 // lacks the earlier Megolm keys and is not in the approved device set.
 extra:=fixture.Login(t,ctx,"recipient","FIXTURE-E2EE-UNVERIFIED")
 extra.Sync(t,ctx)
 if fixture.CheckRoom(ctx,a,room,pins)==nil{t.Fatal("unapproved extra device accepted")}
 old:=fixture.GetEncrypted(t,ctx,extra,room,eid,ap.UserID,body)
 if _,err:=extra.Machine.DecryptMegolmEvent(ctx,old);err==nil{t.Fatal("unapproved device decrypted prior event")}
 if out:=os.Getenv("SM_ARTIFACT_OUT");out!=""{
  fixture.Must(t,os.MkdirAll(out,0700),"output directory")
  report,err:=json.MarshalIndent(map[string]any{"scope":"synthetic native Matrix room encryption, direct device pins","sdk":"mautrix v0.33.0","olm":"goolm","room_e2ee":true,"server_event_type":"m.room.encrypted","plaintext_marker_absent":true,"verified_recipient_decrypted":true,"encrypted_receipt_verified":true,"substituted_key_denied":true,"additional_device_denied":true,"unapproved_device_no_prior_session":true,"production_trust":false,"durable_crypto_store":false},"","  ");fixture.Must(t,err,"summary encode")
  fixture.Must(t,os.WriteFile(filepath.Join(out,"matrix-e2ee-summary.json"),report,0600),"summary output")
 }
 t.Log("native Olm/Megolm room message and encrypted receipt; exact device pins, substituted key and unapproved device denial PASS")
}
