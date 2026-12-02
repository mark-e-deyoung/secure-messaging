package conformance
import (
 "testing"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)
func TestMemoryContract(t *testing.T){
 m:=core.NewMemory()
 Run(t,m,m)
}
