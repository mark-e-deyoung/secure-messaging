package main

import (
 "bytes"
 "encoding/json"
 "io"
 "unicode/utf8"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Strict synthetic HTTP envelope. Audience selects an interface, not identity.
// This is not a production authentication or transport boundary.
func (r *request) UnmarshalJSON(data []byte) error {
 if len(data)>4096 || !utf8.Valid(data) {return core.ErrInput}
 d:=json.NewDecoder(bytes.NewReader(data))
 token,err:=d.Token();if err!=nil||token!=json.Delim('{'){return core.ErrInput}
 var next request
 seen:=map[string]bool{}
 for d.More(){
  token,err=d.Token();key,ok:=token.(string)
  if err!=nil||!ok||seen[key]{return core.ErrInput}
  seen[key]=true
  var raw json.RawMessage
  if d.Decode(&raw)!=nil{return core.ErrInput}
  switch key {
  case "audience":
   if json.Unmarshal(raw,&next.Audience)!=nil{return core.ErrInput}
   switch next.Audience{case "human","automation","actor":default:return core.ErrInput}
  case "command":
   if json.Unmarshal(raw,&next.Command)!=nil{return core.ErrInput}
  default:return core.ErrInput
  }
 }
 token,err=d.Token()
 if err!=nil||token!=json.Delim('}')||len(seen)!=2||d.Decode(new(any))!=io.EOF{return core.ErrInput}
 if next.Command.Validate()!=nil{return core.ErrInput}
 *r=next
 return nil
}
