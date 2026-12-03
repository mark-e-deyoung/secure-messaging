package core

import (
 "bytes"
 "encoding/json"
 "io"
 "strconv"
 "unicode/utf8"
)

// MaxVersion is exactly representable in JSON clients using IEEE-754 doubles.
const MaxVersion uint64 = 9007199254740991
func validID(s string)bool{
 if len(s)==0||len(s)>128{return false}
 for i:=0;i<len(s);i++{
  c:=s[i]
  if !(c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='-'||c=='_'||c=='.'||c==':'){return false}
 }
 return true
}
func (c Command) Validate()error{
 if !validID(c.ID)||!validID(c.OpID)||c.Expected>MaxVersion{return ErrInput}
 switch c.Action{
 case "submit","start","reclaim","defer","sent","ack","complete","cancel","fail":return nil
 default:return ErrInput
 }
}
// UnmarshalJSON deliberately refuses ambiguous JSON rather than accepting
// duplicate keys, unknown fields, missing fields, nulls or lossy version numbers.
func (c *Command) UnmarshalJSON(data []byte)error{
 if len(data)>4096||!utf8.Valid(data){return ErrInput}
 d:=json.NewDecoder(bytes.NewReader(data))
 tok,err:=d.Token()
 if err!=nil||tok!=json.Delim('{'){return ErrInput}
 seen:=map[string]bool{}
 var next Command
 for d.More(){
  token,err:=d.Token()
  k,ok:=token.(string)
  if err!=nil||!ok||seen[k]{return ErrInput}
  seen[k]=true
  var raw json.RawMessage
  if d.Decode(&raw)!=nil{return ErrInput}
  switch k{
  case "id":if json.Unmarshal(raw,&next.ID)!=nil{return ErrInput}
  case "op_id":if json.Unmarshal(raw,&next.OpID)!=nil{return ErrInput}
  case "action":if json.Unmarshal(raw,&next.Action)!=nil{return ErrInput}
  case "expected":
   v,err:=strconv.ParseUint(string(raw),10,64)
   if err!=nil{return ErrInput}
   next.Expected=v
  default:return ErrInput
  }
 }
 tok,err=d.Token()
 if err!=nil||tok!=json.Delim('}')||len(seen)!=4{return ErrInput}
 if d.Decode(new(any))!=io.EOF{return ErrInput}
 if next.Validate()!=nil{return ErrInput}
 *c=next
 return nil
}
