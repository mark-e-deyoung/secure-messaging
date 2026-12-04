//go:build linux

package artifactintegration

import (
 "bytes"
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
 "strconv"
 "testing"
 "time"
)

// Real pinned Synapse native resource controls. This is a provider experiment,
// not a new local quota implementation or evidence of physical deletion.
type reservationLimitsReport struct{
 Source string `json:"source_commit"`
 Block int `json:"block"`
 Quota int `json:"quota"`
 TTLSeconds int `json:"ttl_seconds"`
 InitialAllocations int `json:"initial_allocations"`
 FirstLimitStatus int `json:"first_limit_status"`
 FirstLimitCode string `json:"first_limit_code"`
 OtherAccountIndependent bool `json:"other_account_independent"`
 UploadedSlotFreed bool `json:"uploaded_slot_freed"`
 RefilledLimitStatus int `json:"refilled_limit_status"`
 ExpiredPUTStatus []int `json:"expired_put_status"`
 ExpiredGETStatus []int `json:"expired_get_status"`
 UploadedSurvived bool `json:"uploaded_survived"`
 FreshAfterExpiry int `json:"fresh_after_expiry"`
 FinalLimitStatus int `json:"final_limit_status"`
 Passed bool `json:"passed"`
}

func limitCreate(t *testing.T,u matrixUser)(int,string,allocationFaultWitness){
 t.Helper()
 status,raw,err:=matrixCall("POST","/_matrix/media/v1/create",u.Token,"application/json",[]byte("{}"));must(t,err)
 var e struct{Code string `json:"errcode"`}
 var w allocationFaultWitness
 if status==200{must(t,json.Unmarshal(raw,&w));_ = mediaPath(t,w.URI)}else{must(t,json.Unmarshal(raw,&e))}
 return status,e.Code,w
}
func requireLimit(t *testing.T,u matrixUser)(int,string){
 t.Helper()
 status,code,_:=limitCreate(t,u)
 if status!=429||code!="M_LIMIT_EXCEEDED"{t.Fatalf("expected quota denial, status=%d code=%s",status,code)}
 return status,code
}
func requireAllocation(t *testing.T,u matrixUser,ttl int)allocationFaultWitness{
 t.Helper()
 before:=time.Now().UnixMilli()
 status,code,w:=limitCreate(t,u)
 if status!=200{t.Fatalf("create status=%d code=%s",status,code)}
 // Compare real provider deadline to measured client-side interval, not a
 // fabricated clock. Allow 2 seconds of clock/rounding tolerance.
 if w.Expires<before+int64(ttl*1000)-2000||w.Expires>time.Now().UnixMilli()+int64(ttl*1000)+2000{t.Fatal("provider TTL does not match configured factor")}
 return w
}
func TestProviderReservationLimits(t *testing.T){
 if os.Getenv("SM_MATRIX_FIXTURE")!="1"{t.Skip("requires disposable Synapse")}
 quota,err:=strconv.Atoi(os.Getenv("SM_RESERVATION_QUOTA"));must(t,err)
 ttl,err:=strconv.Atoi(os.Getenv("SM_RESERVATION_TTL"));must(t,err)
 block,err:=strconv.Atoi(os.Getenv("SM_RESERVATION_BLOCK"));must(t,err)
 source,out:=os.Getenv("GITHUB_SHA"),os.Getenv("SM_ARTIFACT_OUT")
 if (quota!=2&&quota!=4)||(ttl!=15&&ttl!=25)||(block!=1&&block!=2)||len(source)!=40||out==""{t.Fatal("invalid experiment factors")}
 report:=reservationLimitsReport{Source:source,Block:block,Quota:quota,TTLSeconds:ttl,ExpiredPUTStatus:[]int{},ExpiredGETStatus:[]int{}}
 defer func(){
  raw,err:=json.MarshalIndent(report,"","  ");must(t,err)
  must(t,os.MkdirAll(out,0700));must(t,os.WriteFile(filepath.Join(out,"reservation-limits.json"),raw,0600))
 }()
 a,b,c:=loginFixture(t,"sender"),loginFixture(t,"recipient"),loginFixture(t,"outsider")
 seen:=map[string]bool{}
 allocate:=func(u matrixUser)allocationFaultWitness{
  t.Helper()
  w:=requireAllocation(t,u,ttl)
  if seen[w.URI]{t.Fatal("provider reused a media locator")}
  seen[w.URI]=true
  return w
 }
 all:=[]allocationFaultWitness{}
 for i:=0;i<quota;i++{all=append(all,allocate(a));report.InitialAllocations++}
 report.FirstLimitStatus,report.FirstLimitCode=requireLimit(t,a)
 other:=allocate(c);report.OtherAccountIndependent=true
 // Fill one slot using a real sealed packet, not plaintext.
 f:=newFixture(t)
 packet,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader([]byte("synthetic reservation limit payload")),f.now);must(t,err)
 status,code:=putMedia(t,a,all[0].URI,packet)
 if status!=200{t.Fatalf("valid upload status=%d code=%s",status,code)}
 if !bytes.Equal(downloadCiphertext(t,b,all[0].URI),packet){t.Fatal("first readback changed")}
 all=append(all,allocate(a));report.UploadedSlotFreed=true
 report.RefilledLimitStatus,_=requireLimit(t,a)
 latest:=other.Expires
 for _,w:=range all{if w.Expires>latest{latest=w.Expires}}
 if delta:=time.Until(time.UnixMilli(latest).Add(350*time.Millisecond));delta>0{
  if delta>time.Duration(ttl+3)*time.Second{t.Fatal("unbounded wait")}
  time.Sleep(delta)
 }
 // Negative provider-only test on expired empty IDs, never a delivery retry.
 for _,w:=range all[1:]{
  status,code=putMedia(t,a,w.URI,packet)
  report.ExpiredPUTStatus=append(report.ExpiredPUTStatus,status)
  if status!=404||code!="M_NOT_FOUND"{t.Fatalf("expired upload status=%d code=%s",status,code)}
  status,raw,err:=matrixCall("GET","/_matrix/client/v1/media/download/"+mediaPath(t,w.URI)+"?timeout_ms=0",b.Token,"",nil);must(t,err)
  report.ExpiredGETStatus=append(report.ExpiredGETStatus,status)
  var e struct{Code string `json:"errcode"`};must(t,json.Unmarshal(raw,&e))
  if status!=404||e.Code!="M_NOT_FOUND"{t.Fatalf("expired download status=%d code=%s",status,e.Code)}
 }
 // Unused-ID expiry must not delete content that was actually uploaded.
 observed:=downloadCiphertext(t,b,all[0].URI)
 if !bytes.Equal(observed,packet){t.Fatal("uploaded media changed after expiry")}
 decoded,proof,err:=Receive(f.trust,observed,f.identity,f.recipient,f.now);must(t,err)
 if string(decoded)!="synthetic reservation limit payload"{t.Fatal("sealed content changed")}
 must(t,VerifyReceipt(f.trust,observed,proof,f.now))
 report.UploadedSurvived=true
 for i:=0;i<quota;i++{_ = allocate(a);report.FreshAfterExpiry++}
 report.FinalLimitStatus,_=requireLimit(t,a)
 report.Passed=true
 t.Log(fmt.Sprintf("native reservation quota=%d ttl=%ds block=%d: quota, separate account, released slot, expiry and refill PASS",quota,ttl,block))
}
