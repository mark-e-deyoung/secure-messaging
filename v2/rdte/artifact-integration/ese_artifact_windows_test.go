//go:build windows

package artifactintegration

import (
 "bytes"
 "errors"
 "testing"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Actual age ciphertext persisted and reopened through native ESE, while
// unqualified ESE delivery/lease path remains denied. No SQLite driver use.
func TestESEEncryptedArtifactAdmission(t *testing.T){
 f:=newFixture(t)
 plain:=bytes.Repeat([]byte("synthetic-ese-encrypted-marker\n"),4096)
 raw,err:=Seal(f.trust,f.grant,f.sender,bytes.NewReader(plain),f.now);must(t,err)
 dir:=t.TempDir();s,err:=core.OpenESE(dir);must(t,err);defer s.Close()
 cmd:=core.Command{ID:f.grant.Body.Message,OpID:"submit",Action:"submit"}
 b,err:=s.BindFixtureData(cmd,core.BoundSealed,raw);must(t,err)
 first,err:=(core.Engine{Store:b}).Apply(senderPrincipal,cmd);checkState(t,first,err,core.Accepted,1)
 if _,err=(core.Engine{Store:s}).Apply(workerPrincipal,core.Command{ID:cmd.ID,OpID:"unqualified-send",Action:"start",Expected:1});!errors.Is(err,core.ErrDenied){t.Fatalf("unqualified ESE delivery %v",err)}
 must(t,s.Close())
 reopened,err:=core.OpenESE(dir);must(t,err);defer reopened.Close()
 observed,ok,err:=reopened.ReadBoundData(cmd.ID,core.BoundSealed);must(t,err);if !ok||!bytes.Equal(raw,observed){t.Fatal("sealed ESE bytes changed")}
 decoded,proof,err:=Receive(f.trust,observed,f.identity,f.recipient,f.now);must(t,err);if !bytes.Equal(decoded,plain){t.Fatal("ESE artifact decryption mismatch")}
 must(t,VerifyReceipt(f.trust,observed,proof,f.now))
 b,err=reopened.BindFixtureData(cmd,core.BoundSealed,raw);must(t,err)
 replay,err:=(core.Engine{Store:b}).Apply(senderPrincipal,cmd);must(t,err);if replay!=first{t.Fatal("ESE receipt replay mismatch")}
}
