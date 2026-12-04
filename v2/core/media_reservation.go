package core

import (
 "context"
 "database/sql"
 "net/url"
 "strings"
 "time"
)

// MediaMatrixPreallocated is an explicitly selected candidate. The existing
// effect journal is authoritative; no independent reservation store exists.
// Capability discovery, provider account/expiry verification and authenticated
// readback belong to the trusted adapter, not this storage primitive.
const MediaMatrixPreallocated = "matrix-preallocated-v1"

func matrixLocatorOK(s string)bool{
 if !locatorOK(s){return false}
 u,err:=url.Parse(s)
 if err!=nil||u.Scheme!="mxc"||u.Host==""||u.User!=nil||u.Opaque!=""||u.RawQuery!=""||u.ForceQuery||u.Fragment!=""||u.RawPath!=""||u.String()!=s{return false}
 id:=strings.TrimPrefix(u.Path,"/")
 if id==""||u.Path!="/"+id{return false}
 for _,c:=range id{if !(c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='_'||c=='-'){return false}}
 return true
}

func(s *SQLite)PrepareFixturePreallocatedEffect(id,owner string,fence uint64,now time.Time,scope string)(ProviderEffect,error){
 return s.prepareFixturePreallocated(id,owner,fence,now,scope,"")
}

// Both modes are selected atomically, not upgraded from an existing effect.
// Native room publication must use immutable encrypted-wire staging and ACK.
func(s *SQLite)PrepareFixtureEncryptedPreallocatedEffect(id,owner string,fence uint64,now time.Time,scope string)(ProviderEffect,error){
 return s.prepareFixturePreallocated(id,owner,fence,now,scope,WireNativeMatrix)
}
func(s *SQLite)prepareFixturePreallocated(id,owner string,fence uint64,now time.Time,scope,wireMode string)(ProviderEffect,error){
 return s.effectMutation(id,owner,fence,now,scope,func(e ProviderEffect,exists bool)(ProviderEffect,error){
  if exists&&(e.MediaMode!=MediaMatrixPreallocated||e.WireMode!=wireMode){return ProviderEffect{},ErrConflict}
  e.MediaMode=MediaMatrixPreallocated;e.WireMode=wireMode
  return e,nil
 })
}

// ReserveFixtureAllocation must commit before the create request. If its
// outcome is unknown, stop. A fresh locator cannot replace a possibly
// allocated one. No packet bytes are released by this operation.
func(s *SQLite)ReserveFixtureAllocation(id,owner string,fence uint64,now time.Time,scope string)(ProviderEffect,error){
 return s.effectMutation(id,owner,fence,now,scope,func(e ProviderEffect,exists bool)(ProviderEffect,error){
  if !exists||e.MediaMode!=MediaMatrixPreallocated{return ProviderEffect{},ErrEffect}
  if e.Stage==EffectAllocationUnknown{return ProviderEffect{},ErrAmbiguous}
  if e.Stage!=EffectIntent{return ProviderEffect{},ErrEffect}
  e.Stage=EffectAllocationUnknown
  return e,nil
 })
}

// RecordFixtureAllocation accepts only the trusted adapter's verified response.
// The expiration is the provider's absolute unused-media deadline in ms;
// missing or expired deadlines fail closed. No upload is implied.
func(s *SQLite)RecordFixtureAllocation(id,owner string,fence uint64,now time.Time,scope,media string,expiresMS int64)(ProviderEffect,error){
 if !matrixLocatorOK(media)||expiresMS<=0{return ProviderEffect{},ErrInput}
 return s.effectMutationTx(id,owner,fence,now,scope,func(ctx context.Context,tx *sql.Tx,e ProviderEffect,exists bool)(ProviderEffect,error){
  if !exists||e.MediaMode!=MediaMatrixPreallocated{return ProviderEffect{},ErrEffect}
  trusted,err:=s.checkTrust(ctx,tx);if err!=nil{return ProviderEffect{},err}
  if !trusted.IsZero(){now=trusted}
  if expiresMS<=now.UnixMilli(){return ProviderEffect{},ErrAmbiguous}
  if e.Stage==EffectMediaReserved{
   if e.Media!=media||e.AllocationExpiresMS!=expiresMS{return ProviderEffect{},ErrConflict}
   return e,nil
  }
  if e.Stage!=EffectAllocationUnknown{return ProviderEffect{},ErrEffect}
  e.Media=media;e.AllocationExpiresMS=expiresMS;e.Stage=EffectMediaReserved
  return e,nil
 })
}

// RecoverFixturePreallocatedUpload returns exactly the committed sealed bytes
// and locator under the current lease and authority, not a new allocation.
// The adapter must recheck provider capability, ownership and expiration at
// dispatch, distinguish overwrite from other errors, and authenticate full
// readback. A network effect cannot be atomic with this database transaction.
func(s *SQLite)RecoverFixturePreallocatedUpload(id,owner string,fence uint64,now time.Time,scope string)(ProviderEffect,[]byte,error){
 var raw []byte
 effect,err:=s.effectMutationTx(id,owner,fence,now,scope,func(ctx context.Context,tx *sql.Tx,e ProviderEffect,exists bool)(ProviderEffect,error){
  if !exists||e.MediaMode!=MediaMatrixPreallocated||e.Stage!=EffectMediaReserved{return ProviderEffect{},ErrEffect}
  trusted,err:=s.checkTrust(ctx,tx);if err!=nil{return ProviderEffect{},err}
  if !trusted.IsZero(){now=trusted}
  if now.UnixMilli()>=e.AllocationExpiresMS{return ProviderEffect{},ErrAmbiguous}
  b,ok,err:=readBound(ctx,tx,id,BoundSealed);if err!=nil{return ProviderEffect{},err}
  if !ok||shaHex(b)!=e.PacketSHA256{return ProviderEffect{},ErrEffect}
  raw=append([]byte(nil),b...)
  return e,nil
 })
 if err!=nil{return ProviderEffect{},nil,err}
 return effect,raw,nil
}
