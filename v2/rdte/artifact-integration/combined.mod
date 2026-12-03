module secure-messaging-artifact-rdte

go 1.27.4

require (
	maunium.net/go/mautrix v0.33.0
	secure-messaging-matrix-e2ee-rdte v0.0.0
	filippo.io/age v1.4.0
	github.com/mark-e-deyoung/secure-messaging/v2 v2.0.0
	github.com/mattn/go-sqlite3 v1.14.53
)

require (
	filippo.io/hpke v0.4.0 // indirect
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/mattn/go-colorable v0.1.14 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/petermattis/goid v0.0.0-20261109124353-7cfa343ad0ab // indirect
	github.com/rs/zerolog v1.35.1 // indirect
	github.com/tidwall/gjson v1.20.0 // indirect
	github.com/tidwall/match v1.1.1 // indirect
	github.com/tidwall/pretty v1.3.0 // indirect
	github.com/tidwall/sjson v1.2.5 // indirect
	go.mau.fi/util v0.11.1 // indirect
	golang.org/x/exp v0.0.0-20261113113407-e3970619a1a4 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/mark-e-deyoung/secure-messaging/v2 => ../..

replace secure-messaging-matrix-e2ee-rdte => ../matrix-e2ee-integration
