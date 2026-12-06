//go:build goolm && combined

package artifactintegration

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/json"
 "errors"
 "net/url"
 "os"
 "path/filepath"
 "reflect"
 "sort"
 "sync/atomic"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
 "github.com/mark-e-deyoung/secure-messaging/v2/policy"
 "maunium.net/go/mautrix/crypto/olm"
 "maunium.net/go/mautrix/id"
 mf "secure-messaging-matrix-e2ee-rdte/fixture"
)

// Exact HTTP body, no implicit SDK encryption or serialization on replay.
func publishStaged(t *testing.T,u matrixUser,room,txn string,wire []byte)string{
 t.Helper()
 status,raw,err:=matrixCall("PUT",roomPath(room)+"/send/m.room.encrypted/"+url.PathEscape(txn),u.Token,"application/json",wire)
 must(t,err)
 var result struct{EventID string `json:"event_id"`}
 if status!=200||json.Unmarshal(raw,&result)!=nil||result.EventID==""{t.Fatalf("native staged publication status=%d",status)}
 return result.EventID
}
func TestCombinedNativeArtifactDelivery(t *testing.T){combinedNativeArtifactDelivery(t,false,false,false,false,false,false,false,false,false,"")}
func TestCombinedNativeArtifactCrashRecovery(t *testing.T){combinedNativeArtifactDelivery(t,true,false,false,false,false,false,false,false,false,"")}
func TestCombinedNativePreallocatedCrashRecovery(t *testing.T){combinedNativeArtifactDelivery(t,true,true,false,false,false,false,false,false,false,"")}
func TestCombinedIndependentActorRecovery(t *testing.T){combinedNativeArtifactDelivery(t,true,true,true,false,false,false,false,false,false,"")}
func TestCombinedAuthenticatedIngress(t *testing.T){combinedNativeArtifactDelivery(t,true,true,true,true,false,false,false,false,false,"")}
func TestCombinedDurableConsumerDispatch(t *testing.T){combinedNativeArtifactDelivery(t,true,true,true,true,true,false,false,false,false,"")}
func TestCombinedPublicationWorkerRecovery(t *testing.T){combinedNativeArtifactDelivery(t,true,true,true,true,true,true,false,false,false,"")}
func TestCombinedInitialWorkerRecovery(t *testing.T){combinedNativeArtifactDelivery(t,true,true,true,true,true,true,true,false,false,"")}
func TestCombinedExclusiveCustodyRecovery(t *testing.T){combinedNativeArtifactDelivery(t,true,true,true,true,true,true,true,true,false,"")}
func TestCombinedNativeInitialTakeover(t *testing.T){combinedNativeArtifactDelivery(t,true,true,true,true,true,true,true,true,true,"")}
func TestCombinedIndependentMediaObservation(t *testing.T){combinedNativeArtifactDelivery(t,true,true,true,true,true,true,true,true,true,"media")}
func TestCombinedIndependentReturnObservation(t *testing.T){combinedNativeArtifactDelivery(t,true,true,true,true,true,true,true,true,true,"return")}
func combinedNativeArtifactDelivery(t *testing.T,crash,preallocated,independent,ingress,durable,publicationRecovery,initialRecovery,exclusive,joined bool,observation string){
 if os.Getenv("SM_MATRIX_FIXTURE")!="1"{t.Skip("requires disposable Synapse")}
 if olm.Driver!="goolm"{t.Fatal("unexpected Olm backend")}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 slots:=map[string]*publisherCustody{}
 a,b,room,pins:=mf.OpenPairWith(t,ctx,func(t *testing.T,ctx context.Context,user,device string)*mf.Endpoint{
  if !crash{return mf.Login(t,ctx,user,device)}
  key:=make([]byte,32);_,err:=rand.Read(key);must(t,err)
  cli:=mf.LoginClient(t,ctx,user,device)
  slot:=&publisherCustody{Path:privateCryptoFixturePath(t,"crypto.sqlite"),Key:key}
  db,store:=openCryptoFixture(t,ctx,slot.Path,cli.DeviceID,key);slot.DB=db
  slots[user]=slot
  t.Cleanup(func(){if slot.DB!=nil{slot.DB.Close()}})
  return mf.Attach(t,ctx,cli,store,true)
 })
 ap,bp:=pins[0],pins[1]
 au:=matrixUser{string(a.Client.UserID),a.Client.AccessToken,string(a.Client.DeviceID)}
 bu:=matrixUser{string(b.Client.UserID),b.Client.AccessToken,string(b.Client.DeviceID)}
 f:=newFixture(t)
 plain:=bytes.Repeat([]byte("synthetic-combined-artifact-marker\n"),4096)
 raw,err:=PrepareArtifact(f.trust,f.grant,f.sender,bytes.NewReader(plain),f.now);must(t,err)
 path:=filepath.Join(t.TempDir(),"combined.sqlite")
 db,store:=openStore(t,path)
 pub,priv:=key(t)
 clock:=func()time.Time{return f.now}
 verifier:=policy.RegistryVerifier{Registry:"synthetic-native-registry",Issuer:pub,Checkpoints:store}
 snapshot:=policy.RegistrySnapshot{Registry:verifier.Registry,Audience:policy.RegistryAudience,Epoch:1,NotBefore:f.now.Add(-time.Second).Unix(),Expires:f.now.Add(4*time.Minute).Unix()}
 signed:=func()policy.SignedRegistrySnapshot{
  raw,err:=policy.RegistrySigningBytes(snapshot);must(t,err)
  return policy.SignedRegistrySnapshot{Body:snapshot,Signature:ed25519.Sign(priv,raw)}
 }
 one:=signed()
 guard,err:=verifier.Authorize(one,[]string{"grant:"+f.grant.Body.ID},clock);must(t,err)
 must(t,store.RequireFixtureTrust(guard.Scope))
 svc:=Service{Store:store,Trust:f.trust,Registry:&RegistryGate{Verifier:verifier,Snapshot:one,Clock:clock}}
 msg:=f.grant.Body.Message
 var r core.Record
 var admission atomic.Pointer[IngressAdmission]
 var endpoint ingressHarness
 var prepared preparedChildInput
 if ingress{
  admission.Store(&IngressAdmission{svc,f.grant,ingressRecipient})
  endpoint=ingressHarnessFor(t,func(_ string,q IngressRequest)(IngressAdmission,error){return *admission.Load(),nil},clock)
  q:=ingressRequest(f,"submit","submit-1")
  if durable{
   prepared=exercisePreparedRestart(t,ctx,f,endpoint,raw,store)
  }else{
   status,accepted,_:=ingressCall(t,endpoint,endpoint.Client,q,bytes.NewReader(raw),nil);ingressStatus(t,status,200)
   if accepted.State!=core.Accepted||accepted.Version!=1{t.Fatal("authenticated ingress not accepted")}
   status,again,_:=ingressCall(t,endpoint,endpoint.Client,q,bytes.NewReader(raw),nil);ingressStatus(t,status,200)
   if again!=accepted{t.Fatal("authenticated ingress replay changed receipt")}
  }
  r,_,err=store.Read(msg);checkState(t,r,err,core.Accepted,1)
 }else{r,err=svc.Submit(raw,"submit-1",f.now);checkState(t,r,err,core.Accepted,1)}
 scopeParts:=[]string{matrixOrigin,au.ID,au.Device,room.String(),bu.ID,bu.Device,string(ap.SigningKey),string(ap.IdentityKey),string(bp.SigningKey),string(bp.IdentityKey),core.WireNativeMatrix,digest([]byte(au.Token))}
 if preallocated{scopeParts=append(scopeParts,core.MediaMatrixPreallocated)}
 scope,err:=hashValue(scopeParts);must(t,err)
 w:=newScopedWorker(t,f,"native-worker",scope)
 var intent,reserved,ready,staged core.ProviderEffect
 var stored,clear,proposed []byte
 var uri string
 var content struct{Message,URI,PacketSHA256,EffectID string}
 var abandoned,committed stageCustodyWitness
 initialFence:=uint64(2)
 activeRegistry:=one
 effect:=w.command(t,"effect","effect",2,2,0)
 if initialRecovery{
  must(t,db.Close())
  var takeover func(publicationInput)publicationInput
  if joined{
   takeover=func(held publicationInput)publicationInput{
    // Controlled clock reaches the initial 60s lease expiry while the
    // real old process remains alive and holds the inode.
    f.now=f.now.Add(60*time.Second)
    snapshot.Epoch++
    snapshot.Revoked=[]string{"grant:"+w.Permit.Body.ID}
    current:=signed()
    observedDB,observedStore:=openStore(t,path);defer observedDB.Close()
    observerVerifier:=verifier;observerVerifier.Checkpoints=observedStore
    if err:=observerVerifier.Observe(current,snapshot.Revoked,f.now);!errors.Is(err,policy.ErrRegistryDenied){t.Fatalf("initial revocation: %v",err)}
    candidate:=newScopedWorker(t,f,"native-initial-replacement",scope)
    held.Now=f.now;held.Registry=current;held.Permit=candidate.Permit;held.WorkerKey=candidate.Key
    return held
   }
  }
  initial:=independentInitialPreparation(t,ctx,slots["sender"],a,publicationInput{AppPath:path,Room:room,Pins:pins,Trust:f.trust,Registry:one,RegistryID:verifier.Registry,Issuer:pub,Now:f.now},f,w,bu,svc,raw,exclusive,takeover,observation=="media")
  abandoned,committed=initial.Abandoned,initial.Committed
  initialFence=initial.Fence;w=initial.Active;activeRegistry=initial.Registry
  if (joined&&initialFence!=3)||(!joined&&initialFence!=2){t.Fatal("unexpected initial fence")}
  effect=w.command(t,"effect","effect",initialFence,initialFence,0)
  a=resumePublisher(t,ctx,slots["sender"],au,pins[0])
  db,store=openStore(t,path);svc.Store=store
  verifier.Checkpoints=store
  svc.Registry=&RegistryGate{Verifier:verifier,Snapshot:activeRegistry,Clock:clock}
  r,_,err=store.Read(msg);checkState(t,r,err,core.Sending,initialFence)
  intent,reserved,ready,staged=initial.Intent,initial.Reserved,initial.Ready,initial.Staged
  stored,clear,proposed=initial.Packet,initial.Clear,initial.Wire
  uri=reserved.Media
  content=struct{Message,URI,PacketSHA256,EffectID string}{msg,uri,digest(stored),intent.ID}
  if ready.Stage!=core.EffectMediaReady||ready.ID!=intent.ID||staged.WireSHA256!=digest(proposed){t.Fatal("initial worker recovery changed durable plan")}
 }else{
 r,err=svc.ApplyWorker(w.Permit,w.command(t,"start","start",1,0,f.now.Add(60*time.Second).Unix()),f.now);checkState(t,r,err,core.Sending,2)
 if preallocated{intent,err=svc.PrepareEncryptedPreallocatedProviderEffect(w.Permit,effect,f.now)}else{intent,err=svc.PrepareEncryptedProviderEffect(w.Permit,effect,f.now)};must(t,err)
 if _,err=svc.PrepareProviderEffect(w.Permit,effect,f.now);err==nil{t.Fatal("native effect downgraded")}
 if preallocated{
  if _,err=svc.PrepareEncryptedProviderEffect(w.Permit,effect,f.now);err==nil{t.Fatal("native allocation mode changed")}
  if _,err=svc.PreparePreallocatedProviderEffect(w.Permit,effect,f.now);err==nil{t.Fatal("native wire mode changed")}
  if _,p,err:=svc.ReserveProviderUpload(w.Permit,effect,f.now);err==nil||p!=nil{t.Fatal("legacy upload bypass")}
  if p,err:=svc.EffectPacket(w.Permit,effect,f.now);err==nil||p!=nil{t.Fatal("generic packet bypass")}
  unknown,err:=svc.ReserveProviderAllocation(w.Permit,effect,f.now);must(t,err)
  if publicationRecovery{
   if p,err:=svc.RecoverPendingPublication(w.Permit,w.Key,f.now);!errors.Is(err,ErrPublicationHeld)||len(p.Wire)!=0{t.Fatal("unknown allocation was not held")}
   current,ok,err:=store.ReadFixtureEffect(msg);must(t,err)
   if !ok||current!=unknown{t.Fatal("hold altered unknown allocation")}
  }
  mf.Must(t,mf.CheckRoom(ctx,a,room,pins),"allocation trust")
  var allocation struct{URI string `json:"content_uri"`;Expires int64 `json:"unused_expires_at"`}
  matrixJSON(t,"POST","/_matrix/media/v1/create",au.Token,map[string]any{},&allocation)
  uri=allocation.URI
  // Verify the exact fixture origin before addressing media.
  parsed,err:=url.Parse(uri);must(t,err)
  if parsed.Scheme!="mxc"||parsed.Host!=matrixServer||parsed.User!=nil||parsed.RawQuery!=""||parsed.Fragment!=""{t.Fatal("native allocation outside scope")}
  mediaID:=parsed.Path
  if len(mediaID)<2||mediaID[0]!='/'{t.Fatal("invalid native media id")}
  pathSuffix:=url.PathEscape(matrixServer)+"/"+url.PathEscape(mediaID[1:])
  attestation:=observerProof(t,f,unknown,uri,"","allocation_verified",f.now)
  attestation.Body.AllocationExpiresMS=allocation.Expires
  attestation.Signature,err=sign(f.observer,"provider-observation",attestation.Body);must(t,err)
  reserved,err=svc.RecordProviderAllocation(w.Permit,effect,attestation,f.now);must(t,err)
  exact,p,err:=svc.RecoverPreallocatedProviderUpload(w.Permit,effect,f.now);must(t,err)
  if exact!=reserved{t.Fatal("reservation changed")};stored=p
  mf.Must(t,mf.CheckRoom(ctx,a,room,pins),"upload trust")
  status,_,err:=matrixCall("PUT","/_matrix/media/v3/upload/"+pathSuffix,au.Token,"application/octet-stream",stored);must(t,err)
  if status!=200{t.Fatalf("native media first upload %d",status)}
  must(t,db.Close());db,store=openStore(t,path);svc.Store=store
  again,p,err:=svc.RecoverPreallocatedProviderUpload(w.Permit,effect,f.now);must(t,err)
  if again!=reserved||!bytes.Equal(p,stored){t.Fatal("native media recovery changed")}
  mf.Must(t,mf.CheckRoom(ctx,a,room,pins),"media replay trust")
  status,reply,err:=matrixCall("PUT","/_matrix/media/v3/upload/"+pathSuffix,au.Token,"application/octet-stream",p);must(t,err)
  var apiError struct{Code string `json:"errcode"`};must(t,json.Unmarshal(reply,&apiError))
  if status!=409||apiError.Code!="M_CANNOT_OVERWRITE_MEDIA"{t.Fatalf("native media replay %d",status)}
 }else{
  reserved,stored,err=svc.ReserveProviderUpload(w.Permit,effect,f.now);must(t,err)
  mf.Must(t,mf.CheckRoom(ctx,a,room,pins),"upload trust")
  uri=uploadCiphertext(t,au,stored)
 }
 observed:=downloadCiphertext(t,bu,uri)
 if !bytes.Equal(observed,stored){t.Fatal("media observation mismatch")}
 ready,err=svc.RecordProviderMedia(w.Permit,effect,observerProof(t,f,reserved,uri,"","media_verified",f.now),f.now);must(t,err)
 if ready.ID!=intent.ID{t.Fatal("effect changed")}
 if _,err=svc.PrepareProviderPublish(w.Permit,effect,f.now);err==nil{t.Fatal("native publish bypassed staging")}
 content=struct{Message,URI,PacketSHA256,EffectID string}{msg,uri,digest(stored),intent.ID}
 clear,err=canonical(content);must(t,err)
 proposed=mf.Encrypt(t,ctx,a,room,pins,string(clear))
 staged,err=svc.StageEncryptedProviderPublish(w.Permit,effect,proposed,f.now);must(t,err)
 if staged.WireSHA256!=digest(proposed){t.Fatal("wire digest mismatch")}

 }
 // A new encryption of the same logical content cannot replace committed bytes.
 changed:=append([]byte(nil),proposed...);changed[len(changed)-1]^=1
 if _,err=svc.StageEncryptedProviderPublish(w.Permit,effect,changed,f.now);err!=core.ErrConflict{t.Fatalf("changed ciphertext: %v",err)}
 // Reopen before dispatch, then lose the first recorded response.
 must(t,db.Close());db,store=openStore(t,path);svc.Store=store
 pending,wire,err:=svc.RecoverEncryptedProviderPublish(w.Permit,effect,f.now);must(t,err)
 if pending!=staged||!bytes.Equal(wire,proposed){t.Fatal("staged bytes changed")}
 if publicationRecovery{
  contender:=newScopedWorker(t,f,"native-live-contender",scope)
  if p,err:=svc.RecoverPendingPublication(contender.Permit,contender.Key,f.now);!errors.Is(err,core.ErrLease)||len(p.Wire)!=0{t.Fatal("live lease displaced")}
  current,ok,err:=store.Read(msg);must(t,err)
  if !ok||current.State!=core.Sending||current.Version!=initialFence{t.Fatal("competing lease changed state")}
 }
 mf.Must(t,mf.CheckRoom(ctx,a,room,pins),"publish trust")
 var eid,forwardWitness string
 if crash{
  // Close the parent owners; the disposable publishing process reopens
  // both the application journal and encrypted SDK account/session store.
  must(t,db.Close())
  forwardWitness=interruptPublisher(t,ctx,slots["sender"],a,publisherInput{Mode:"forward",AppPath:path,Trust:f.trust,Registry:activeRegistry,RegistryID:verifier.Registry,Issuer:pub,Now:f.now,Room:room,Pins:pins,Permit:w.Permit,Command:effect,Message:msg,ExpectedTxn:pending.ID,ExpectedWire:pending.WireSHA256})
  a=resumePublisher(t,ctx,slots["sender"],au,pins[0])
  db,store=openStore(t,path);svc.Store=store
 }else{eid=publishStaged(t,au,room.String(),pending.ID,wire)}
 // Commit revocation after external send and before local acceptance.
 // The former worker cannot recover or publish again.
 snapshot.Epoch++;snapshot.Revoked=append(snapshot.Revoked,"grant:"+w.Permit.Body.ID);sort.Strings(snapshot.Revoked)
 two:=signed();verifier.Checkpoints=store
 if err=verifier.Observe(two,snapshot.Revoked,f.now);err!=policy.ErrRegistryDenied{t.Fatalf("revocation: %v",err)}
 svc.Registry=&RegistryGate{Verifier:verifier,Snapshot:two,Clock:clock}
 if _,_,err=svc.RecoverEncryptedProviderPublish(w.Permit,effect,f.now);err==nil{t.Fatal("revoked replay allowed")}
 must(t,db.Close());db,store=openStore(t,path);svc.Store=store
 f.now=f.now.Add(60*time.Second)
 replacement:=newScopedWorker(t,f,"native-replacement",scope)
 publicationFence:=initialFence+1
 sentVersion:=publicationFence+1
 ackVersion:=sentVersion+1
 completedVersion:=ackVersion+1
 var workerResult publicationResult
 if publicationRecovery{
  must(t,db.Close())
  workerResult=independentPublicationRecovery(t,ctx,slots["sender"],a,publicationInput{AppPath:path,Room:room,Pins:pins,Trust:f.trust,Registry:two,RegistryID:verifier.Registry,Issuer:pub,Now:f.now},w,replacement)
  a=resumePublisher(t,ctx,slots["sender"],au,pins[0])
  db,store=openStore(t,path);svc.Store=store
  r,_,err=store.Read(msg);checkState(t,r,err,core.Sending,publicationFence)
  if workerResult.Fence!=r.Version||workerResult.EffectID!=staged.ID||workerResult.WireSHA!=staged.WireSHA256{t.Fatal("worker recovery journal mismatch")}
 }else{
  r,err=svc.ApplyWorker(replacement.Permit,replacement.command(t,"reclaim","reclaim",initialFence,0,f.now.Add(60*time.Second).Unix()),f.now);checkState(t,r,err,core.Sending,publicationFence)
 }
 effect=replacement.command(t,"recover","effect",publicationFence,publicationFence,0)
 recovered,replayWire,err:=svc.RecoverEncryptedProviderPublish(replacement.Permit,effect,f.now);must(t,err)
 if recovered!=staged||!bytes.Equal(replayWire,proposed){t.Fatal("recovered ciphertext mismatch")}
 mf.Must(t,mf.CheckRoom(ctx,a,room,pins),"replay trust")
 var replay string
 if publicationRecovery{replay=workerResult.Event}else{replay=publishStaged(t,au,room.String(),recovered.ID,replayWire)}
 if crash{
  // Independent test witness is consulted only after recovering the
  // transaction by stable ID; not an input to delivery recovery.
  observed,err:=os.ReadFile(forwardWitness);must(t,err)
  if replay!=string(observed){t.Fatal("forward replay differs from interrupted remote result")};eid=replay
 }else if replay!=eid{t.Fatal("provider event replay changed ID")}
 var roleReceipt recipientProcessResult
 if independent{
  b,roleReceipt=independentRecipient(t,ctx,slots["recipient"],b,recipientProcessInput{Pins:pins,Room:room,Event:id.EventID(eid),Message:msg,EffectID:recovered.ID,PacketSHA:recovered.PacketSHA256,Trust:f.trust,AgeIdentity:f.identity.String(),RecipientKey:f.recipient,Now:f.now})
  if roleReceipt.URI!=uri||roleReceipt.PlainSHA!=digest(plain){t.Fatal("independent recipient recovery mismatch")}
 }
 // Recipient observes the actual native encrypted event. Server JSON order
 // may differ: compare complete decoded content, including ciphertext, and
 // bind the digest of the exact staged outbound bytes in the verifier proof.
 remote:=receiveEvent(t,bu,room.String(),eid,"m.room.encrypted",au.ID)
 var expected,actual map[string]any
 must(t,json.Unmarshal(replayWire,&expected));must(t,json.Unmarshal(remote.Content,&actual))
 if !reflect.DeepEqual(expected,actual)||bytes.Contains(remote.Content,[]byte(uri)){t.Fatal("wire content or confidentiality mismatch")}
 ev:=mf.GetEncrypted(t,ctx,b,room,id.EventID(eid),ap.UserID,string(clear))
 decodedBody:=mf.Decrypt(t,ctx,b,room,ev,ap)
 var ref struct{Message,URI,PacketSHA256,EffectID string}
 must(t,json.Unmarshal([]byte(decodedBody),&ref))
 if ref!=content{t.Fatal("decrypted locator mismatch")}
 received:=downloadCiphertext(t,bu,ref.URI)
 if !bytes.Equal(received,stored){t.Fatal("sealed packet mismatch")}
 var proof SignedProviderObservation
 if independent{
  proof=independentObserver(t,ctx,observerProcessInput{User:bu,Room:room.String(),Event:eid,Sender:au.ID,Effect:recovered,Wire:replayWire,Trust:f.trust,ObserverKey:f.observer,Now:f.now})
 }else{proof=observerProof(t,f,recovered,ref.URI,eid,"event_verified",f.now)}
 wrong:=proof;wrong.Body.WireSHA256=digest([]byte("different"));wrong.Signature,err=sign(f.observer,"provider-observation",wrong.Body);must(t,err)
 finish:=replacement.command(t,"sent","sent",publicationFence,publicationFence,0)
 if _,err=svc.AcceptProvider(replacement.Permit,finish,wrong,f.now);err==nil{t.Fatal("wrong wire digest accepted")}
 r,err=svc.AcceptProvider(replacement.Permit,finish,proof,f.now);checkState(t,r,err,core.Sent,sentVersion)
 var receipt []byte
 if independent{
  receipt=roleReceipt.Receipt
  must(t,VerifyReceipt(f.trust,received,receipt,f.now))
 }else{
  decoded,p,err:=Receive(f.trust,received,f.identity,f.recipient,f.now);must(t,err)
  if !bytes.Equal(decoded,plain){t.Fatal("artifact decryption mismatch")};receipt=p
 }
 // Native return publication uses a separate reverse-session scope.
 // No receipt transport fallback and no re-encryption during replay.
 returnScope,err:=hashValue([]string{matrixOrigin,bu.ID,bu.Device,room.String(),au.ID,au.Device,string(bp.SigningKey),string(bp.IdentityKey),string(ap.SigningKey),string(ap.IdentityKey),"native-return-v1",digest([]byte(bu.Token))});must(t,err)
 receiptBody,err:=canonical(struct{Proof []byte}{receipt});must(t,err)
 receiptWire:=mf.Encrypt(t,ctx,b,room,pins,string(receiptBody))
 stageReturn,err:=svc.StageNativeReturn(msg,returnScope,sentVersion,receipt,receiptWire,f.now);must(t,err)
 if stageReturn.WireSHA256!=digest(receiptWire){t.Fatal("return wire digest")}
 if _,err=svc.StageNativeReturn(msg,returnScope,sentVersion,receipt,[]byte("changed"),f.now);err!=core.ErrConflict{t.Fatalf("return overwrite %v",err)}
 if _,err=svc.Ack(msg,"bare-ack",sentVersion,receipt,f.now);err==nil{t.Fatal("native ack bypass")}
 // Reopen before dispatch, and again after the first remote result.
 must(t,db.Close());db,store=openStore(t,path);svc.Store=store
 readyReturn,returnWire,err:=svc.RecoverNativeReturn(msg,returnScope,sentVersion,f.now);must(t,err)
 if readyReturn!=stageReturn||!bytes.Equal(returnWire,receiptWire){t.Fatal("return bytes changed")}
 mf.Must(t,mf.CheckRoom(ctx,b,room,pins),"return publish trust")
 var rid,returnWitness string
 if crash{
  must(t,db.Close())
  returnWitness=interruptPublisher(t,ctx,slots["recipient"],b,publisherInput{Mode:"return",AppPath:path,Trust:f.trust,Registry:two,RegistryID:verifier.Registry,Issuer:pub,Now:f.now,Room:room,Pins:pins,Message:msg,ReturnScope:returnScope,Version:sentVersion,ExpectedTxn:readyReturn.TxnID,ExpectedWire:readyReturn.WireSHA256})
  b=resumePublisher(t,ctx,slots["recipient"],bu,pins[1])
  db,store=openStore(t,path);svc.Store=store
 }else{rid=publishStaged(t,bu,room.String(),readyReturn.TxnID,returnWire)}
 must(t,db.Close());db,store=openStore(t,path);svc.Store=store
 readyAgain,replayedReturn,err:=svc.RecoverNativeReturn(msg,returnScope,sentVersion,f.now);must(t,err)
 if readyAgain!=stageReturn||!bytes.Equal(replayedReturn,receiptWire){t.Fatal("return replay bytes changed")}
 mf.Must(t,mf.CheckRoom(ctx,b,room,pins),"return replay trust")
 returnReplay:=publishStaged(t,bu,room.String(),readyAgain.TxnID,replayedReturn)
 if crash{
  observed,err:=os.ReadFile(returnWitness);must(t,err)
  if returnReplay!=string(observed){t.Fatal("return replay differs from interrupted remote result")};rid=returnReplay
 }else if returnReplay!=rid{t.Fatal("return transaction changed event")}
 remoteAck:=receiveEvent(t,au,room.String(),rid,"m.room.encrypted",bu.ID)
 var expectedAck,actualAck map[string]any
 must(t,json.Unmarshal(replayedReturn,&expectedAck));must(t,json.Unmarshal(remoteAck.Content,&actualAck))
 if !reflect.DeepEqual(expectedAck,actualAck){t.Fatal("return ciphertext observation mismatch")}
 var signedAck struct{Proof []byte}
 var signedWitness SignedReturnWitness
 if observation=="return"{
  // A distinct actual encrypted event from the reverse sender is the
  // negative wire oracle. It is never staged or accepted as the receipt.
  decoy:=mf.Send(t,ctx,b,room,pins,"synthetic-reverse-decoy","fixture-return-decoy")
  if decoy.String()==rid{t.Fatal("decoy event reused receipt")}
  mf.Must(t,b.Machine.FlushStore(ctx),"persist decoy session")
  a,signedWitness,signedAck.Proof=independentJournalReturn(t,ctx,slots["sender"],a,journalObserverInput{Mode:"return",AppPath:path,Message:msg,Scope:returnScope,ProviderTokenSHA:digest([]byte(bu.Token)),Room:room,Pins:pins,Trust:f.trust,Registry:two,RegistryID:verifier.Registry,Issuer:pub,ObserverKey:f.observer,Now:f.now,Event:rid},one,eid,decoy.String())
  if !bytes.Equal(signedAck.Proof,receipt){t.Fatal("independent reverse proof differs from recipient receipt")}
 }else{
  ack:=mf.GetEncrypted(t,ctx,a,room,id.EventID(rid),bp.UserID,string(receiptBody))
  ackBody:=mf.Decrypt(t,ctx,a,room,ack,bp)
  must(t,json.Unmarshal([]byte(ackBody),&signedAck))
  witness:=ReturnWitness{Message:msg,EffectID:recovered.ID,Scope:returnScope,TxnID:stageReturn.TxnID,WireSHA256:stageReturn.WireSHA256,ProofSHA256:digest(signedAck.Proof),RemoteID:rid,Issued:f.now.Unix()}
  signature,err:=sign(f.observer,"return-witness",witness);must(t,err)
  signedWitness=SignedReturnWitness{witness,signature}
 }
 badWitness:=signedWitness.Body;badWitness.WireSHA256=digest([]byte("wrong"))
 badSig,err:=sign(f.observer,"return-witness",badWitness);must(t,err)
 if _,err=svc.AckNativeReturn(msg,"ack",sentVersion,signedAck.Proof,SignedReturnWitness{badWitness,badSig},f.now);err==nil{t.Fatal("wrong return witness accepted")}
 r,err=svc.AckNativeReturn(msg,"ack",sentVersion,signedAck.Proof,signedWitness,f.now);checkState(t,r,err,core.Acked,ackVersion)
 again,err:=svc.AckNativeReturn(msg,"ack",sentVersion,signedAck.Proof,signedWitness,f.now);if err!=nil||again!=r{t.Fatal("return receipt replay mismatch")}
 if _,_,err=svc.RecoverNativeReturn(msg,returnScope,sentVersion,f.now);err==nil{t.Fatal("completed return still dispatchable")}
 r,err=svc.Complete(msg,"complete",ackVersion,f.now);checkState(t,r,err,core.Completed,completedVersion)
 if ingress{
  admission.Store(&IngressAdmission{svc,f.grant,ingressRecipient})
  q:=ingressRequest(f,"status","")
  status,result,_:=ingressCall(t,endpoint,endpoint.Client,q,nil,nil);ingressStatus(t,status,200)
  if result.State!=core.Completed||result.Version!=completedVersion{t.Fatal("authenticated consumer completion mismatch")}
  if durable{
   prepared.Now=f.now
   historical:=runPreparedChild(t,ctx,prepared,"replay",76)
   if historical.State!=core.Accepted||historical.Version!=1{t.Fatal("historical acceptance receipt changed")}
   status,latest,_:=ingressCall(t,endpoint,endpoint.Client,q,nil,nil);ingressStatus(t,status,200)
   if latest!=result{t.Fatal("late consumer replay altered completed state")}
   t.Log("durable consumer spool reopened across actual pre-dispatch and post-acceptance process exits; late exact replay preserves completion")
  }
  cancel:=ingressRequest(f,"cancel","late-cancel");cancel.Expected=1
  status,_,_=ingressCall(t,endpoint,endpoint.Client,cancel,nil,nil);ingressStatus(t,status,409)
  t.Log("actual authenticated consumer ingress, exact sealed replay and completed native Matrix status PASS")
 }
 extra:=mf.Login(t,ctx,"recipient","FIXTURE-E2EE-UNVERIFIED")
 extra.Sync(t,ctx)
 if mf.CheckRoom(ctx,a,room,pins)==nil{t.Fatal("unapproved device accepted")}
 old:=mf.GetEncrypted(t,ctx,extra,room,id.EventID(eid),ap.UserID,string(clear))
 if _,err=extra.Machine.DecryptMegolmEvent(ctx,old);err==nil{t.Fatal("unapproved device decrypted")}
 if out:=os.Getenv("SM_ARTIFACT_OUT");out!=""{
  must(t,os.MkdirAll(out,0700))
  report,err:=json.MarshalIndent(map[string]any{"qualification":"synthetic guarded native Matrix E2EE and age artifact","canonical_preallocation":preallocated,"room_e2ee":true,"actual_homeserver":true,"authenticated_media":true,"wire_sha256":recovered.WireSHA256,"wire_bytes":len(replayWire),"exact_ciphertext_replay":true,"revoked_worker_denied":true,"replacement_worker_reclaimed":true,"independent_provider_observation":true,"encrypted_recipient_receipt":true,"durable_return_wire_replay":true,"return_wire_sha256":stageReturn.WireSHA256,"return_wire_bytes":len(receiptWire),"unapproved_device_denied":true,"packet_sha256":digest(stored),"plaintext_bytes":len(plain),"packet_bytes":len(stored),"state":string(r.State),"durable_crypto_store":crash,"forward_publisher_abrupt_exit":crash,"return_publisher_abrupt_exit":crash,"fresh_process_restored_pins":crash,"independent_recipient_process_restart":independent,"independent_forward_observer_process":independent,"independent_observer_negative_wire_packet":independent,"observer_separate_provider_account":false,"full_autonomous_actor_restart":false,"authenticated_consumer_ingress":ingress,"consumer_completed_status":ingress,"durable_consumer_prepared_spool":durable,"consumer_before_dispatch_exit":durable,"consumer_after_acceptance_exit":durable,"consumer_late_exact_replay":durable,"state_derived_publication_worker":publicationRecovery,"worker_claim_process_exit":publicationRecovery,"worker_send_process_exit":publicationRecovery,"worker_revoked_process_refused":publicationRecovery,"worker_live_lease_refused":publicationRecovery,"worker_unknown_allocation_held":publicationRecovery,"state_derived_initial_worker":initialRecovery,"initial_claim_process_exit":initialRecovery,"initial_allocation_response_observed":initialRecovery,"initial_unknown_allocation_held":initialRecovery,"initial_upload_process_replay":initialRecovery,"initial_stage_process_exit":initialRecovery,"initial_pending_stage_held":initialRecovery,"exclusive_native_custody":exclusive,"same_permit_contender_denied":exclusive,"holder_sigkill_before_stage":exclusive,"native_index_advanced":exclusive,"abandoned_session_hash":abandoned.SessionHash,"abandoned_index":abandoned.Index,"abandoned_wire_sha256":abandoned.WireSHA,"committed_index":committed.Index,"joined_native_initial_takeover":joined,"live_expired_owner_custody_refused":joined,"old_initial_permit_revoked":joined,"initial_takeover_fence":initialFence,"publication_fence":publicationFence,"completed_version":completedVersion,"independent_journal_media_observation":observation=="media","media_pending_scope_session_denials":observation=="media","independent_journal_return_observation":observation=="return","return_scope_stale_direction_wire_denials":observation=="return","return_exact_observer_restart":observation=="return","whole_database_encrypted":false},"","  ");must(t,err)
  must(t,os.WriteFile(filepath.Join(out,"matrix-delivery-summary.json"),report,0600))
  must(t,os.WriteFile(filepath.Join(out,"synthetic-matrix-sealed-packet.json"),stored,0600))
  must(t,os.WriteFile(filepath.Join(out,"synthetic-matrix-verified-receipt.json"),signedAck.Proof,0600))
 }
 if observation=="media"{t.Log("fresh media observer refused pending bytes, wrong scope and outsider session; exact journal-derived provider readback attestation accepted")}
 if observation=="return"{t.Log("fresh reverse observer refused wrong scope, stale registry, wrong-direction and distinct reverse ciphertext; two exact native decrypted signed witnesses and receipt replay accepted")}
 if joined{t.Logf("live expired holder blocked custody-first replacement; after SIGKILL revoked old permit refused, initial fence 2 -> %d, publication fence %d, completed version %d",initialFence,publicationFence,completedVersion)}
 if exclusive{t.Logf("same-permit contender blocked by native crypto inode lock; killed holder, no journal wire; recovered same session index %d -> %d",abandoned.Index,committed.Index)}
 if initialRecovery{t.Log("fresh initial workers derived claim and intent, reserved before create, held unknown, replayed same-address upload, staged exact native ciphertext and held pending stage")}
 if publicationRecovery{t.Log("state-derived replacement worker held unknown allocation, refused live lease and revoked permit, reclaimed once, restarted before and after actual publication and replayed exact event")}
 if independent{t.Log("fresh recipient process x2 restored crypto, independently verified and signed exact receipt; separate forward observer process checked actual event/packet and refused mismatches")}
 if crash{t.Log("actual forward and reverse publisher abrupt process exits after remote acceptance, fresh custody and application reopen, exact replay and verified completion PASS")}else{t.Log("actual guarded native Matrix E2EE + age artifact, durable exact wire replay, revoked worker reclaim and encrypted verified receipt PASS")}
}
