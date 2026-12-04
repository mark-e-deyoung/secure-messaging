//go:build linux

package artifactintegration

import (
 "bytes"
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "math/rand"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strconv"
 "strings"
 "testing"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/rdte/doe"
)

// Test-only adapter feasibility experiment, not a second production journal.
// Do not change canonical Store schema until provider capability is measured.
// The first POST create response can itself be lost; an unused reservation
// then remains a possible empty orphan. Never issue another content POST
// when a previous payload upload outcome is unknown.
type mediaCell struct {
 Mode string `json:"mode"`
 Boundary string `json:"boundary"`
 Bytes int `json:"bytes"`
}
type mediaRow struct {
 Order int `json:"order"`
 Cell mediaCell `json:"cell"`
 ExitCode int `json:"exit_code"`
 Held bool `json:"held"`
 Recovered bool `json:"recovered"`
 Verified bool `json:"verified"`
 OverwriteDenied bool `json:"overwrite_denied"`
 WrongOwnerDenied bool `json:"wrong_owner_denied"`
 RetryStatus int `json:"retry_status"`
 PacketBytes int `json:"packet_bytes"`
 RecoveryNS int64 `json:"recovery_ns"`
 Passed bool `json:"passed"`
}
type mediaHandoff struct{
 DB string
 Mode string
 Boundary string
 Sender matrixUser
 Witness string
}
func reservationDB(t *testing.T,path string)*sql.DB{
 t.Helper()
 u:=url.URL{Scheme:"file",Path:filepath.ToSlash(path)}
 q:=u.Query();q.Set("_busy_timeout","15000");q.Set("_journal_mode","WAL");q.Set("_synchronous","FULL");q.Set("_txlock","immediate");u.RawQuery=q.Encode()
 db,err:=sql.Open("sqlite3",u.String());must(t,err)
 db.SetMaxOpenConns(1)
 return db
}
func mediaPath(t *testing.T,uri string)string{
 t.Helper()
 parsed,err:=url.Parse(uri);must(t,err)
 id:=strings.TrimPrefix(parsed.Path,"/")
 if parsed.Scheme!="mxc"||parsed.Host!=matrixServer||parsed.User!=nil||parsed.RawQuery!=""||parsed.Fragment!=""||id==""||strings.Contains(id,"/"){t.Fatal("outside fixture media scope")}
 return url.PathEscape(matrixServer)+"/"+url.PathEscape(id)
}
func allocateMedia(t *testing.T,u matrixUser)string{
 t.Helper()
 var reply struct{URI string `json:"content_uri"`;UnusedExpires int64 `json:"unused_expires_at"`}
 matrixJSON(t,"POST","/_matrix/media/v1/create",u.Token,map[string]any{},&reply)
 _=mediaPath(t,reply.URI)
 if reply.UnusedExpires!=0&&reply.UnusedExpires<=time.Now().UnixMilli(){t.Fatal("expired reservation")}
 return reply.URI
}
func putMedia(t *testing.T,u matrixUser,uri string,packet []byte)(int,string){
 t.Helper()
 status,raw,err:=matrixCall("PUT","/_matrix/media/v3/upload/"+mediaPath(t,uri),u.Token,"application/octet-stream",packet);must(t,err)
 var e struct{Code string `json:"errcode"`}
 if status!=200{must(t,json.Unmarshal(raw,&e))}
 return status,e.Code
}
func readMediaReservation(t *testing.T,db *sql.DB)(mode,uri,sha string,packet []byte){
 t.Helper()
 must(t,db.QueryRow("SELECT mode,uri,digest,packet FROM reservation WHERE id=1").Scan(&mode,&uri,&sha,&packet))
 if digest(packet)!=sha||len(packet)>maxPacket{t.Fatal("reservation integrity")}
 return
}
func TestMediaFaultChild(t *testing.T){
 if os.Getenv("SM_MEDIA_FAULT_CHILD")!="1"{t.Skip("subprocess only")}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,64*1024));must(t,err)
 var in mediaHandoff;must(t,json.Unmarshal(raw,&in))
 db:=reservationDB(t,in.DB)
 mode,uri,_,packet:=readMediaReservation(t,db)
 if mode!=in.Mode||(mode!="post"&&mode!="preallocated"){t.Fatal("mode mismatch")}
 if in.Boundary=="before_upload"{os.Exit(73)}
 if in.Boundary!="after_remote_success"{t.Fatal("invalid boundary")}
 if mode=="post"{uri=uploadCiphertext(t,in.Sender,packet)}else{
  status,_:=putMedia(t,in.Sender,uri,packet);if status!=200{t.Fatalf("first preallocated upload status %d",status)}
 }
 // Test-only witness. It is not opened until recovery has decided without
 // access to the first response. No app journal result or deferred Close.
 must(t,os.WriteFile(in.Witness,[]byte(uri),0600))
 os.Exit(73)
}
func TestDOE005MediaReservation(t *testing.T){
 if os.Getenv("SM_MATRIX_FIXTURE")!="1"{t.Skip("requires disposable Synapse")}
 block,err:=strconv.Atoi(os.Getenv("SM_MEDIA_DOE_BLOCK"));must(t,err)
 if block<1||block>4{t.Fatal("invalid block")}
 source,out:=os.Getenv("GITHUB_SHA"),os.Getenv("SM_ARTIFACT_OUT")
 if len(source)!=40||out==""{t.Fatal("missing source/output")}
 a,b,c:=loginFixture(t,"sender"),loginFixture(t,"recipient"),loginFixture(t,"outsider")
 cells:=[]mediaCell{}
 for _,mode:=range []string{"post","preallocated"}{for _,boundary:=range []string{"before_upload","after_remote_success"}{for _,size:=range []int{4096,262144}{cells=append(cells,mediaCell{mode,boundary,size})}}}
 seed:=int64(261205+block)
 rng:=rand.New(rand.NewSource(seed));rng.Shuffle(len(cells),func(i,j int){cells[i],cells[j]=cells[j],cells[i]})
 rows:=[]mediaRow{}
 defer func(){
  raw,err:=json.MarshalIndent(map[string]any{"version":"sm-doe-005-media-v1","design_sha256":digest(doe.MediaDesign()),"source_commit":source,"block":block,"seed":seed,"go_version":runtime.Version(),"trials":rows},"","  ");must(t,err)
  must(t,os.MkdirAll(out,0700));must(t,os.WriteFile(filepath.Join(out,"media-trials.json"),raw,0600))
 }()
 for i,cell:=range cells{
  row:=mediaRow{Order:i+1,Cell:cell}
  row.Passed=t.Run(fmt.Sprintf("%02d-%s-%s-%d",i+1,cell.Mode,cell.Boundary,cell.Bytes),func(t *testing.T){
   f:=newFixture(t);plain:=bytes.Repeat([]byte{0x58},cell.Bytes)
   packet,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader(plain),f.now);must(t,err)
   row.PacketBytes=len(packet)
   uri:=""
   if cell.Mode=="preallocated"{
    uri=allocateMedia(t,a)
    // An authenticated different account cannot populate the sender's ID.
    status,code:=putMedia(t,c,uri,[]byte("synthetic wrong-owner attempt"))
    if status!=403||code!="M_FORBIDDEN"{t.Fatalf("wrong owner status %d code %s",status,code)}
    row.WrongOwnerDenied=true
   }
   dir:=t.TempDir();path:=filepath.Join(dir,"reservation.sqlite")
   db:=reservationDB(t,path)
   _,err=db.Exec("CREATE TABLE reservation(id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL,uri TEXT NOT NULL,digest TEXT NOT NULL,packet BLOB NOT NULL)");must(t,err)
   _,err=db.Exec("INSERT INTO reservation VALUES(1,?,?,?,?)",cell.Mode,uri,digest(packet),packet);must(t,err)
   must(t,db.Close())
   in:=mediaHandoff{DB:path,Mode:cell.Mode,Boundary:cell.Boundary,Sender:a,Witness:filepath.Join(dir,"remote-witness")}
   raw,err:=json.Marshal(in);must(t,err)
   ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second);defer cancel()
   child:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestMediaFaultChild$","-test.timeout=20s")
   child.Stdin=bytes.NewReader(raw)
   for _,v:=range os.Environ(){if !strings.HasPrefix(v,"SM_MATRIX_")&&!strings.HasPrefix(v,"SM_MEDIA_FAULT_CHILD=")&&!strings.HasPrefix(v,"SM_ARTIFACT_OUT="){child.Env=append(child.Env,v)}}
   child.Env=append(child.Env,"SM_MEDIA_FAULT_CHILD=1")
   output,err:=child.CombinedOutput();var exit *exec.ExitError
   if !errors.As(err,&exit)||exit.ExitCode()!=73{t.Fatalf("media child did not reach boundary: %T, output bytes=%d",err,len(output))}
   row.ExitCode=exit.ExitCode()
   start:=time.Now();db=reservationDB(t,path);defer db.Close()
   mode,known,sha,stored:=readMediaReservation(t,db)
   if mode!=cell.Mode||!bytes.Equal(stored,packet)||sha!=digest(packet){t.Fatal("restored reservation changed")}
   if mode=="post"{
    if known!=""{t.Fatal("baseline unexpectedly knows remote locator")}
    // Both before and after cases indistinguishable without a persisted
    // locator. Hold; do not make a second POST. Only oracle reads witness.
    row.Held=true
   }else{
    status,code:=putMedia(t,a,known,stored);row.RetryStatus=status
    if cell.Boundary=="before_upload"{if status!=200{t.Fatalf("pre-dispatch recovery status %d",status)}}else if status!=409||code!="M_CANNOT_OVERWRITE_MEDIA"{t.Fatalf("lost response replay status %d code %s",status,code)}
    got:=downloadCiphertext(t,b,known)
    if !bytes.Equal(got,stored)||digest(got)!=sha{t.Fatal("known media differs")}
    decoded,proof,err:=Receive(f.trust,got,f.identity,f.recipient,f.now);must(t,err)
    if !bytes.Equal(decoded,plain){t.Fatal("recovered ciphertext mismatch")}
    must(t,VerifyReceipt(f.trust,got,proof,f.now))
    row.Recovered=true;row.Verified=true
    status,code=putMedia(t,a,known,[]byte("synthetic changed payload"))
    if status!=409||code!="M_CANNOT_OVERWRITE_MEDIA"{t.Fatalf("overwrite status %d code %s",status,code)}
    if !bytes.Equal(downloadCiphertext(t,b,known),stored){t.Fatal("overwrite changed packet")}
    row.OverwriteDenied=true
   }
   row.RecoveryNS=time.Since(start).Nanoseconds()
   // Only now independently inspect what the terminated child actually did.
   observed,err:=os.ReadFile(in.Witness)
   if cell.Boundary=="before_upload"{if !os.IsNotExist(err){t.Fatal("unexpected first upload witness")}}else{
    must(t,err)
    if mode=="preallocated"&&string(observed)!=known{t.Fatal("changed remote locator")}
    if !bytes.Equal(downloadCiphertext(t,b,string(observed)),packet){t.Fatal("first remote bytes mismatch")}
   }
  })
  rows=append(rows,row)
 }
}
