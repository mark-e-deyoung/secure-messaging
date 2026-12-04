package core

import (
 "context"
 "crypto/sha256"
 "database/sql"
 "encoding/hex"
 "encoding/json"
 "errors"
 "strings"
 "time"
)

// ProviderEffect is a durable effect-intent journal, not a second delivery
// state machine. The canonical Record owns delivery state. A non-idempotent
// upload reservation is consumed before dispatch; an unknown outcome is not
// permission to repeat it. Provider-specific reconciliation is mandatory.
var ErrEffect=errors.New("provider_effect_conflict")
var ErrAmbiguous=errors.New("provider_upload_outcome_unknown")
type EffectStage string
const (
 EffectIntent EffectStage="intent"
 EffectAllocationUnknown EffectStage="allocation_unknown"
 EffectMediaReserved EffectStage="media_reserved"
 EffectUploadUnknown EffectStage="upload_unknown"
 EffectMediaReady EffectStage="media_ready"
 EffectPublishPending EffectStage="publish_pending"
 EffectAccepted EffectStage="accepted"
)
type ProviderEffect struct {
 ID string
 Message string
 Scope string
 PacketSHA256 string
 Stage EffectStage
 Media string
 RemoteID string
 MediaMode string `json:",omitempty"`
 AllocationExpiresMS int64 `json:",omitempty"`
 WireMode string `json:",omitempty"`
 WireSHA256 string `json:",omitempty"`
}
type ProviderAcceptance struct {
 EffectID string
 Scope string
 PacketSHA256 string
 Media string
 RemoteID string
 Observation []byte
 WireSHA256 string `json:",omitempty"`
}
func shaHex(b []byte)string{h:=sha256.Sum256(b);return hex.EncodeToString(h[:])}
func digestOK(s string)bool{if len(s)!=64||strings.ToLower(s)!=s{return false};_,e:=hex.DecodeString(s);return e==nil}
func locatorOK(s string)bool{
 if len(s)==0||len(s)>1024{return false}
 for i:=0;i<len(s);i++{if s[i]<33||s[i]>126{return false}}
 return true
}
func effectID(message,scope,packet string)string{
 return shaHex([]byte("sm-effect-v1\x00"+message+"\x00"+scope+"\x00"+packet))
}
func validEffect(e ProviderEffect)bool{
 if !validID(e.Message)||!digestOK(e.Scope)||!digestOK(e.PacketSHA256)||e.ID!=effectID(e.Message,e.Scope,e.PacketSHA256){return false}
 if e.WireMode!=""&&e.WireMode!=WireNativeMatrix{return false}
 if e.WireMode==""&&e.WireSHA256!=""{return false}
 if e.WireMode==WireNativeMatrix{
  if e.Stage==EffectPublishPending||e.Stage==EffectAccepted{if !digestOK(e.WireSHA256){return false}}else if e.WireSHA256!=""{return false}
 }
 if e.MediaMode==""{
  if e.AllocationExpiresMS!=0||e.Stage==EffectAllocationUnknown||e.Stage==EffectMediaReserved{return false}
 }else if e.MediaMode==MediaMatrixPreallocated{
  switch e.Stage{
  case EffectIntent,EffectAllocationUnknown:if e.AllocationExpiresMS!=0||e.Media!=""{return false}
  case EffectMediaReserved,EffectMediaReady,EffectPublishPending,EffectAccepted:if e.AllocationExpiresMS<=0||!matrixLocatorOK(e.Media){return false}
  default:return false
  }
 }else{return false}
 switch e.Stage{
 case EffectIntent,EffectUploadUnknown,EffectAllocationUnknown:return e.Media==""&&e.RemoteID==""
 case EffectMediaReserved:return locatorOK(e.Media)&&e.RemoteID==""
 case EffectMediaReady,EffectPublishPending:return locatorOK(e.Media)&&e.RemoteID==""
 case EffectAccepted:return locatorOK(e.Media)&&locatorOK(e.RemoteID)
 default:return false
 }
}
func readEffect(ctx context.Context,q rowQueryer,id string)(ProviderEffect,bool,error){
 var raw []byte
 err:=q.QueryRowContext(ctx,"SELECT record FROM sm_provider_effects WHERE id=?",id).Scan(&raw)
 if errors.Is(err,sql.ErrNoRows){return ProviderEffect{},false,nil}
 if err!=nil{return ProviderEffect{},false,err}
 var e ProviderEffect
 if len(raw)>8192||json.Unmarshal(raw,&e)!=nil||e.Message!=id||!validEffect(e){return ProviderEffect{},false,ErrEffect}
 return e,true,nil
}
func writeEffect(ctx context.Context,tx *sql.Tx,e ProviderEffect)error{
 if !validEffect(e){return ErrEffect}
 raw,err:=json.Marshal(e);if err!=nil{return err}
 _,err=tx.ExecContext(ctx,"INSERT INTO sm_provider_effects(id,record) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record",e.Message,raw)
 return err
}
func(s *SQLite)ReadFixtureEffect(id string)(ProviderEffect,bool,error){
 if !validID(id){return ProviderEffect{},false,ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 return readEffect(ctx,s.db,id)
}
// effectMutation serializes against the same writer reservation as state and
// lease transitions. It checks the current lease and immutable packet bytes.
// Trusted service only: this layer does not verify external provider evidence.
func(s *SQLite)effectMutation(id,owner string,fence uint64,now time.Time,scope string,mutate func(ProviderEffect,bool)(ProviderEffect,error))(ProviderEffect,error){
 return s.effectMutationTx(id,owner,fence,now,scope,func(_ context.Context,_ *sql.Tx,e ProviderEffect,exists bool)(ProviderEffect,error){return mutate(e,exists)})
}
func(s *SQLite)effectMutationTx(id,owner string,fence uint64,now time.Time,scope string,mutate func(context.Context,*sql.Tx,ProviderEffect,bool)(ProviderEffect,error))(ProviderEffect,error){
 if !validID(id)||!validID(owner)||!digestOK(scope)||fence==0||fence>MaxVersion||now.IsZero()||now.Unix()<=0{return ProviderEffect{},ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return ProviderEffect{},err};defer tx.Rollback()
 result,err:=tx.ExecContext(ctx,"UPDATE sm_schema SET version=version WHERE id=1 AND version=?",schemaVersion)
 if err!=nil{return ProviderEffect{},err};n,err:=result.RowsAffected();if err!=nil||n!=1{return ProviderEffect{},ErrEffect}
 trustedNow,err:=s.checkTrust(ctx,tx);if err!=nil{return ProviderEffect{},err};if !trustedNow.IsZero(){now=trustedNow}
 r,ok,err:=sqliteRead(ctx,tx,id);if err!=nil{return ProviderEffect{},err}
 if !ok||r.State!=Sending||r.Version!=fence{return ProviderEffect{},ErrLease}
 lease,ok,err:=readLease(ctx,tx,id);if err!=nil{return ProviderEffect{},err}
 if !ok||lease.Owner!=owner||lease.Fence!=fence||now.Unix()>=lease.Expires{return ProviderEffect{},ErrLease}
 sealed,ok,err:=readBound(ctx,tx,id,BoundSealed);if err!=nil{return ProviderEffect{},err};if !ok{return ProviderEffect{},ErrEffect}
 packet:=shaHex(sealed)
 current,exists,err:=readEffect(ctx,tx,id);if err!=nil{return ProviderEffect{},err}
 if exists{
  if current.Scope!=scope||current.PacketSHA256!=packet||current.Stage==EffectAccepted{return ProviderEffect{},ErrConflict}
 }else{current=ProviderEffect{ID:effectID(id,scope,packet),Message:id,Scope:scope,PacketSHA256:packet,Stage:EffectIntent}}
 next,err:=mutate(ctx,tx,current,exists);if err!=nil{return ProviderEffect{},err}
 if exists&&(next.MediaMode!=current.MediaMode||next.WireMode!=current.WireMode||(current.Media!=""&&next.Media!=current.Media)||(current.AllocationExpiresMS!=0&&next.AllocationExpiresMS!=current.AllocationExpiresMS)||(current.WireSHA256!=""&&next.WireSHA256!=current.WireSHA256)){return ProviderEffect{},ErrConflict}
 if next.ID!=current.ID||next.Message!=id||next.Scope!=scope||next.PacketSHA256!=packet{return ProviderEffect{},ErrEffect}
 if !exists||next!=current{if err=writeEffect(ctx,tx,next);err!=nil{return ProviderEffect{},err}}
 finalNow,err:=s.checkTrust(ctx,tx);if err!=nil{return ProviderEffect{},err}
 if !finalNow.IsZero()&&finalNow.Unix()>=lease.Expires{return ProviderEffect{},ErrLease}
 // The final guarded clock may advance between the callback and commit.
 // A verified media observation may still resolve an expired reservation,
 // but no new allocation/packet release is permitted past its deadline.
 if next.Stage==EffectMediaReserved&&!finalNow.IsZero()&&finalNow.UnixMilli()>=next.AllocationExpiresMS{return ProviderEffect{},ErrAmbiguous}
 if err=tx.Commit();err!=nil{return ProviderEffect{},err};return next,nil
}
func(s *SQLite)PrepareFixtureEffect(id,owner string,fence uint64,now time.Time,scope string)(ProviderEffect,error){
 return s.effectMutation(id,owner,fence,now,scope,func(e ProviderEffect,_ bool)(ProviderEffect,error){if e.WireMode!=""||e.MediaMode!=""{return ProviderEffect{},ErrConflict};return e,nil})
}
func(s *SQLite)ReserveFixtureUpload(id,owner string,fence uint64,now time.Time,scope string)(ProviderEffect,error){
 return s.effectMutation(id,owner,fence,now,scope,func(e ProviderEffect,exists bool)(ProviderEffect,error){
  if !exists||e.MediaMode!=""{return ProviderEffect{},ErrEffect}
  if e.Stage==EffectUploadUnknown{return ProviderEffect{},ErrAmbiguous}
  if e.Stage!=EffectIntent{return ProviderEffect{},ErrEffect}
  e.Stage=EffectUploadUnknown;return e,nil
 })
}
// RecordFixtureMedia requires the outer verifier to establish that this media
// locator actually contains the sealed packet. It resolves a lost upload reply
// only with independently observed media; never guess or allocate another blob.
func(s *SQLite)RecordFixtureMedia(id,owner string,fence uint64,now time.Time,scope,media string)(ProviderEffect,error){
 if !locatorOK(media){return ProviderEffect{},ErrInput}
 return s.effectMutation(id,owner,fence,now,scope,func(e ProviderEffect,exists bool)(ProviderEffect,error){
  if !exists{return ProviderEffect{},ErrEffect}
  if e.Stage==EffectMediaReady||e.Stage==EffectPublishPending{if e.Media==media{return e,nil};return ProviderEffect{},ErrConflict}
  if e.MediaMode==MediaMatrixPreallocated{
   if e.Stage!=EffectMediaReserved{return ProviderEffect{},ErrEffect}
   if e.Media!=media{return ProviderEffect{},ErrConflict}
  }else if e.Stage!=EffectUploadUnknown{return ProviderEffect{},ErrEffect}
  e.Stage=EffectMediaReady;e.Media=media;return e,nil
 })
}
func(s *SQLite)PrepareFixturePublish(id,owner string,fence uint64,now time.Time,scope string)(ProviderEffect,error){
 return s.effectMutation(id,owner,fence,now,scope,func(e ProviderEffect,exists bool)(ProviderEffect,error){
  if !exists||e.WireMode!=""{return ProviderEffect{},ErrEffect}
  if e.Stage==EffectPublishPending{return e,nil}
  if e.Stage!=EffectMediaReady{return ProviderEffect{},ErrEffect}
  e.Stage=EffectPublishPending;return e,nil
 })
}
func acceptanceMatches(e ProviderEffect,a ProviderAcceptance)bool{
 return e.Stage==EffectPublishPending&&a.EffectID==e.ID&&a.Scope==e.Scope&&a.PacketSHA256==e.PacketSHA256&&a.Media==e.Media&&a.WireSHA256==e.WireSHA256&&locatorOK(a.RemoteID)&&len(a.Observation)>0&&len(a.Observation)<=8192
}
func checkProviderAcceptance(ctx context.Context,tx *sql.Tx,id string,data []byte)error{
 var a ProviderAcceptance
 if json.Unmarshal(data,&a)!=nil{return ErrEffect}
 e,ok,err:=readEffect(ctx,tx,id);if err!=nil{return err}
 if !ok||!acceptanceMatches(e,a){return ErrEffect}
 if e.WireMode==WireNativeMatrix{if _,err=readWire(ctx,tx,e);err!=nil{return err}}
 return nil
}
func commitProviderAcceptance(ctx context.Context,tx *sql.Tx,id string,data []byte)error{
 var a ProviderAcceptance
 if json.Unmarshal(data,&a)!=nil{return ErrEffect}
 e,ok,err:=readEffect(ctx,tx,id);if err!=nil{return err}
 if !ok||!acceptanceMatches(e,a){return ErrEffect}
 e.Stage=EffectAccepted;e.RemoteID=a.RemoteID
 return writeEffect(ctx,tx,e)
}
// BindFixtureAcceptance is a trusted service boundary. The caller must
// independently authenticate Observation and verify the provider's evidence.
// The store atomically commits the acceptance, sent transition and receipt.
func(s *SQLite)BindFixtureAcceptance(cmd Command,request LeaseRequest,now time.Time,a ProviderAcceptance)(Store,error){
 if cmd.Action!="sent"||!digestOK(a.EffectID)||!digestOK(a.Scope)||!digestOK(a.PacketSHA256)||!locatorOK(a.Media)||!locatorOK(a.RemoteID)||(a.WireSHA256!=""&&!digestOK(a.WireSHA256))||len(a.Observation)==0||len(a.Observation)>8192{return nil,ErrInput}
 store,err:=s.BindFixtureLease(cmd,request,now);if err!=nil{return nil,err}
 raw,err:=json.Marshal(a);if err!=nil{return nil,err}
 l:=store.(*leasedStore);l.acceptance=raw;return l,nil
}
