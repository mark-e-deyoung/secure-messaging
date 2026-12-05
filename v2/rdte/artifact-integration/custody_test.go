//go:build goolm && combined

package artifactintegration

import (
 "bytes"
 "context"
 "crypto/rand"
 "database/sql"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "sync"
 "testing"
 "time"

 "go.mau.fi/util/dbutil"
 "maunium.net/go/mautrix"
 "maunium.net/go/mautrix/crypto"
 "maunium.net/go/mautrix/crypto/olm"
 "maunium.net/go/mautrix/event"
 "maunium.net/go/mautrix/id"
 mf "secure-messaging-matrix-e2ee-rdte/fixture"
)

// Separate fixture key per device. The owner supplies it outside SQLite.
// The SDK encrypts pickled account and session objects, not all metadata.
// No real credential or key is written to the evidence archive.
type cryptoFixtureDB struct{
 *sql.DB
 custody *os.File
 once sync.Once
 closeErr error
}
func(d *cryptoFixtureDB)Close()error{
 d.once.Do(func(){
  d.closeErr=d.DB.Close()
  if d.closeErr==nil{d.closeErr=d.custody.Close()}
 })
 return d.closeErr
}

func privateCryptoFixturePath(t *testing.T,name string)string{
 t.Helper()
 // testing.TempDir's numbered child is not necessarily owner-only.
 // Provision a dedicated private directory rather than weakening custody.
 dir,err:=os.MkdirTemp(t.TempDir(),"native-crypto-");must(t,err)
 dir,err=filepath.EvalSymlinks(dir);must(t,err)
 return filepath.Join(dir,name)
}
func openCryptoFixture(t *testing.T,ctx context.Context,path string,device id.DeviceID,key []byte)(*cryptoFixtureDB,*crypto.SQLCryptoStore){
 t.Helper()
 if len(key)!=32{t.Fatal("invalid fixture custody key")}
 owner,err:=acquireNativeCryptoCustody(path);must(t,err)
 opened:=false
 defer func(){if !opened{_ = owner.Close()}}()
 u:=url.URL{Scheme:"file",Path:filepath.ToSlash(path)}
 q:=u.Query();q.Set("_busy_timeout","15000");q.Set("_journal_mode","WAL");q.Set("_synchronous","FULL");q.Set("_txlock","immediate");q.Set("_foreign_keys","on");u.RawQuery=q.Encode()
 raw,err:=sql.Open("sqlite3",u.String());must(t,err)
 raw.SetMaxOpenConns(1)
 owned:=&cryptoFixtureDB{DB:raw,custody:owner}
 opened=true
 t.Cleanup(func(){_ = owned.Close()})
 db,err:=dbutil.NewWithDB(raw,"sqlite3");must(t,err)
 store:=crypto.NewSQLCryptoStore(db,nil,"fixture-recipient",device,append([]byte(nil),key...))
 must(t,store.DB.Upgrade(ctx))
 return owned,store
}
type custodyTransfer struct{
 Path string
 Result string
 User id.UserID
 Device id.DeviceID
 AccessToken string
 PickleKey []byte
 Pins []*id.Device
 Room id.RoomID
 Event id.EventID
}
const custodyFirst="synthetic-custody-first"
const custodySecond="synthetic-custody-second"
const custodyReply="synthetic-custody-recovered"

// New process starts with no in-memory Olm/Megolm account or sessions. The
// test harness supplies the same disposable login session and pickle key by
// stdin (not command-line arguments, logs, output or on-disk baton).
func TestCryptoRecoveryChild(t *testing.T){
 if os.Getenv("SM_CRYPTO_RECOVERY_CHILD")!="1"{t.Skip("subprocess only")}
 if olm.Driver!="goolm"{t.Fatal("wrong crypto backend")}
 var input custodyTransfer
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024));must(t,err)
 must(t,json.Unmarshal(raw,&input))
 if len(input.Pins)!=2||input.AccessToken==""||input.Device!=input.Pins[1].DeviceID||input.User!=input.Pins[1].UserID{t.Fatal("invalid synthetic handoff")}
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 cli,err:=mautrix.NewClient(matrixOrigin,input.User,input.AccessToken);mf.Must(t,err,"restored fixture client")
 cli.DeviceID=input.Device
 cli.Client=&http.Client{Transport:&http.Transport{Proxy:nil},Timeout:15*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 who,err:=cli.Whoami(ctx);mf.Must(t,err,"restored whoami")
 if who.UserID!=input.User||who.DeviceID!=input.Device{t.Fatal("restored device changed")}
 db,store:=openCryptoFixture(t,ctx,input.Path,input.Device,input.PickleKey)
 endpoint:=mf.Attach(t,ctx,cli,store,false)
 own:=endpoint.Machine.OwnIdentity()
 pin:=input.Pins[1]
 if own.IdentityKey!=pin.IdentityKey||own.SigningKey!=pin.SigningKey||own.DeviceID!=pin.DeviceID{t.Fatal("recovered account keys changed")}
 // Verify locally loaded session before any sync, key request or key share.
 ev:=mf.GetEncrypted(t,ctx,endpoint,input.Room,input.Event,input.Pins[0].UserID,custodySecond)
 content:=ev.Content.AsEncrypted()
 session,err:=store.GetGroupSession(ctx,input.Room,content.SessionID);mf.Must(t,err,"persisted inbound session")
 if session==nil{t.Fatal("session absent after process restart")}
 decoded,err:=endpoint.Machine.DecryptMegolmEvent(ctx,ev);mf.Must(t,err,"decrypt without sync")
 tr:=decoded.Mautrix
 sender:=input.Pins[0]
 if decoded.Type.Type!=event.EventMessage.Type||decoded.Content.AsMessage().Body!=custodySecond||decoded.Sender!=sender.UserID||
  decoded.RoomID!=input.Room||!tr.WasEncrypted||tr.ForwardedKeys||tr.TrustState!=id.TrustStateVerified||tr.TrustSource==nil||
  tr.TrustSource.SigningKey!=sender.SigningKey||tr.TrustSource.IdentityKey!=sender.IdentityKey||tr.TrustSource.DeviceID!=sender.DeviceID{t.Fatal("restored plaintext or device trust mismatch")}
 if os.Getenv("SM_CRYPTO_RECOVERY_INTERRUPT")=="1"{os.Exit(73)}
 mf.Must(t,mf.CheckRoom(ctx,endpoint,input.Room,input.Pins),"recovered room pins")
 rid:=mf.Send(t,ctx,endpoint,input.Room,input.Pins,custodyReply,"fixture-custody-reply")
 mf.Must(t,endpoint.Machine.FlushStore(ctx),"recovered crypto flush")
 assertBusy:=func(){
  contender,err:=acquireNativeCryptoCustody(input.Path)
  if contender!=nil{_ = contender.Close()}
  if !errors.Is(err,ErrCryptoCustodyBusy){t.Fatal("custody released before ordered shutdown")}
 }
 assertBusy()
 // Pinned SDK Destroy cancels background context; it does not join
 // arbitrary goroutines. This fixture has no concurrent SDK operations.
 endpoint.Machine.Destroy()
 assertBusy()
 must(t,db.Close())
 owner,err:=acquireNativeCryptoCustody(input.Path);must(t,err);must(t,owner.Close())
 must(t,os.WriteFile(input.Result,[]byte(rid.String()),0600))
}
func TestNativeCryptoProcessRecovery(t *testing.T){
 if os.Getenv("SM_MATRIX_FIXTURE")!="1"{t.Skip("requires disposable Synapse")}
 if olm.Driver!="goolm"{t.Fatal("wrong crypto backend")}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 dir:=t.TempDir();path:=privateCryptoFixturePath(t,"recipient-crypto.sqlite")
 key:=make([]byte,32);_,err:=rand.Read(key);must(t,err)
 var db *cryptoFixtureDB
 var store *crypto.SQLCryptoStore
 a,b,room,pins:=mf.OpenPairWith(t,ctx,func(t *testing.T,ctx context.Context,user,device string)*mf.Endpoint{
  if user=="sender"{return mf.Login(t,ctx,user,device)}
  cli:=mf.LoginClient(t,ctx,user,device)
  db,store=openCryptoFixture(t,ctx,path,cli.DeviceID,key)
  return mf.Attach(t,ctx,cli,store,true)
 })
 first:=mf.Send(t,ctx,a,room,pins,custodyFirst,"fixture-custody-first")
 mf.DecryptVerified(t,ctx,b,room,mf.GetEncrypted(t,ctx,b,room,first,pins[0].UserID,custodyFirst),pins[0],custodyFirst)
 second:=mf.Send(t,ctx,a,room,pins,custodySecond,"fixture-custody-second")
 // First and second event must use the already received Megolm session.
 firstEvent:=mf.GetEncrypted(t,ctx,b,room,first,pins[0].UserID,custodyFirst)
 secondEvent:=mf.GetEncrypted(t,ctx,b,room,second,pins[0].UserID,custodySecond)
 if firstEvent.Content.AsEncrypted().SessionID!=secondEvent.Content.AsEncrypted().SessionID{t.Fatal("unexpected session rotation")}
 mf.Must(t,b.Machine.FlushStore(ctx),"crypto flush")
 b.Machine.Destroy()
 must(t,db.Close())
 wrong:=append([]byte(nil),key...);wrong[0]^=1
 wrongDB,wrongStore:=openCryptoFixture(t,ctx,path,b.Client.DeviceID,wrong)
 if _,err=wrongStore.GetAccount(ctx);err==nil{t.Fatal("wrong pickle key loaded account")}
 must(t,wrongDB.Close())
 input:=custodyTransfer{Path:path,Result:filepath.Join(dir,"child-result"),User:b.Client.UserID,Device:b.Client.DeviceID,AccessToken:b.Client.AccessToken,PickleKey:key,Pins:pins,Room:room,Event:second}
 handoff,err:=json.Marshal(input);must(t,err)
 // First independent restored process authenticates and decrypts the
 // persisted event, then exits before reply, explicit flush or close.
 // A second process must recover the same account/session and replay
 // the exact event without requesting new keys.
 runChild:=func(interrupt bool){
  t.Helper()
  command:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestCryptoRecoveryChild$","-test.v","-test.timeout=60s")
  command.Stdin=bytes.NewReader(handoff)
  for _,v:=range os.Environ(){if !strings.HasPrefix(v,"SM_MATRIX_")&&!strings.HasPrefix(v,"SM_CRYPTO_RECOVERY_CHILD=")&&!strings.HasPrefix(v,"SM_CRYPTO_RECOVERY_INTERRUPT=")&&!strings.HasPrefix(v,"SM_ARTIFACT_OUT="){command.Env=append(command.Env,v)}}
  command.Env=append(command.Env,"SM_CRYPTO_RECOVERY_CHILD=1")
  if interrupt{command.Env=append(command.Env,"SM_CRYPTO_RECOVERY_INTERRUPT=1")}
  output,err:=command.CombinedOutput()
  if interrupt{
   var exit *exec.ExitError
   if !errors.As(err,&exit)||exit.ExitCode()!=73{t.Fatalf("crypto interruption did not reach decrypt boundary: %T; output bytes=%d",err,len(output))}
  }else if err!=nil{t.Fatalf("fresh crypto process failed: %T; test output bytes=%d",err,len(output))}
 }
 runChild(true)
 if _,err=os.Stat(input.Result);!os.IsNotExist(err){t.Fatal("interrupted crypto process published a reply")}
 runChild(false)
 owner,err:=acquireNativeCryptoCustody(path);must(t,err);must(t,owner.Close())
 rid,err:=os.ReadFile(input.Result);must(t,err)
 // A third fresh process restores the same inbound session after the
 // previous normal child has performed explicit ordered shutdown.
 runChild(true)
 same,err:=os.ReadFile(input.Result);must(t,err)
 if !bytes.Equal(same,rid){t.Fatal("normal-close recovery changed prior reply")}
 mf.DecryptVerified(t,ctx,a,room,mf.GetEncrypted(t,ctx,a,room,id.EventID(rid),pins[1].UserID,custodyReply),pins[1],custodyReply)
 // Only test the actual secret marker absence, not general metadata
 // confidentiality or protection against a compromised running process.
 for _,name:=range []string{path,path+"-wal"}{
  data,err:=os.ReadFile(name)
  if os.IsNotExist(err){continue};must(t,err)
  if bytes.Contains(data,key)||bytes.Contains(data,[]byte(custodyFirst))||bytes.Contains(data,[]byte(custodySecond)){t.Fatal("fixture secret/plaintext marker persisted")}
 }
 if out:=os.Getenv("SM_ARTIFACT_OUT");out!=""{
  must(t,os.MkdirAll(out,0700))
  report,err:=json.MarshalIndent(map[string]any{"qualification":"synthetic native SDK crypto custody","separate_process":true,"same_device_keys":true,"persisted_inbound_session":true,"decrypt_before_sync":true,"encrypted_reply_verified":true,"wrong_pickle_key_denied":true,"graceful_handoff":true,"ordered_sdk_destroy_before_db_close":true,"custody_held_after_destroy_until_close":true,"custody_reacquired_after_close":true,"third_process_restored_after_normal_close":true,"abrupt_decrypt_process_exit":true,"second_process_recovered_same_event":true,"whole_database_encrypted":false,"production_key_custody":false},"","  ");must(t,err)
  must(t,os.WriteFile(filepath.Join(out,"matrix-custody-summary.json"),report,0600))
 }
 t.Log("actual native Matrix SQL crypto custody recovery after abrupt decrypt process exit, second fresh process decrypt before sync, verified encrypted reply and wrong-key denial PASS")
}
