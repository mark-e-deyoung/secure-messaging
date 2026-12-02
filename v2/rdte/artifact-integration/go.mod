module secure-messaging-artifact-rdte

go 1.27.4

require (
	filippo.io/age v1.4.0
	github.com/mark-e-deyoung/secure-messaging/v2 v2.0.0
	github.com/mattn/go-sqlite3 v1.14.53
)

require (
	filippo.io/hpke v0.4.0 // indirect
	golang.org/x/crypto v0.55.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

replace github.com/mark-e-deyoung/secure-messaging/v2 => ../..
