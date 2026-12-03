//go:build linux

package artifactintegration

import (
 "bytes"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/rdte/doe"
)

func TestDOECryptoScale(t *testing.T){
 doe.RunNext(t,"cryptoscale",func(t *testing.T,c doe.Cell,n int)doe.NextTrial{
  fixtures:=make([]fixture,c["concurrency"])
  for i:=range fixtures{fixtures[i]=newFixture(t)}
  plain:=bytes.Repeat([]byte("X"),c["bytes"])
  warm:=fixtures[0]
  raw,err:=Seal(warm.trust,warm.grant,warm.sender,bytes.NewReader(plain),warm.now);must(t,err)
  decoded,receipt,err:=Receive(warm.trust,raw,warm.identity,warm.recipient,warm.now);must(t,err)
  if !bytes.Equal(decoded,plain){t.Fatal("warmup mismatch")}
  must(t,VerifyReceipt(warm.trust,raw,receipt,warm.now))
  return doe.MeasureNext(t,func()doe.NextTrial{
   work:=doe.Work(n,c["concurrency"],func(worker,i int)doe.Row{
    f:=fixtures[worker];row:=doe.Row{}
    begin:=time.Now()
    raw,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader(plain),f.now)
    row.Phase1NS=time.Since(begin).Nanoseconds();row.PacketBytes=len(raw)
    if err!=nil||bytes.Contains(raw,plain){row.Error="seal_failed";return row}
    begin=time.Now()
    decoded,proof,err:=Receive(f.trust,raw,f.identity,f.recipient,f.now)
    if err!=nil||!bytes.Equal(decoded,plain){row.Error="receive_failed"}else if VerifyReceipt(f.trust,raw,proof,f.now)!=nil{row.Error="receipt_failed"}
    row.Phase2NS=time.Since(begin).Nanoseconds()
    return row
   })
   rows:=make([]doe.NextRow,n);for i,row:=range work.Rows{rows[i]=doe.NextRow{Row:row}}
   return doe.NextTrial{WallNS:work.WallNS,Rows:rows}
  })
 })
}
