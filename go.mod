module github.com/kurum/lms

go 1.26.0

replace (
	golang.org/x/crypto => github.com/golang/crypto v0.62.0
	golang.org/x/exp => github.com/golang/exp v0.0.0-20240909161429-701f63a606c0
	golang.org/x/mod => github.com/golang/mod v0.44.0
	golang.org/x/net => github.com/golang/net v0.65.0
	golang.org/x/sync => github.com/golang/sync v0.25.0
	golang.org/x/sys => github.com/golang/sys v0.51.0
	golang.org/x/term => github.com/golang/term v0.49.0
	golang.org/x/text => github.com/golang/text v0.45.0
	golang.org/x/tools => github.com/golang/tools v0.54.0
)

require (
	github.com/coder/websocket v1.8.17
	github.com/ebitengine/purego v0.11.3
	github.com/go-ldap/ldap/v3 v3.4.15
	github.com/golang-jwt/jwt/v5 v5.4.0
	github.com/google/uuid v1.6.0
	github.com/gosnmp/gosnmp v1.47.0
	github.com/jackc/pgx/v5 v5.14.0
	github.com/jezek/xgb v1.3.1
	github.com/kbinani/screenshot v0.0.0-20250624051815-089614a94018
	github.com/klauspost/compress v1.21.0
	github.com/micromdm/plist v0.4.0
	github.com/ncruces/go-sqlite3 v0.39.0
	github.com/redis/go-redis/v9 v9.24.1
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
	github.com/smallstep/pkcs7 v0.1.1
	github.com/smallstep/scep v0.0.0-20241223071629-a37a330173bc
	github.com/twmb/franz-go v1.22.5
	github.com/twmb/franz-go/pkg/kadm v1.20.1
	github.com/twmb/franz-go/pkg/kfake v0.0.0-20261223045904-d440928ec96b
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
)

require (
	github.com/Azure/go-ntlmssp v0.1.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/gen2brain/shm v0.1.0 // indirect
	github.com/go-asn1-ber/asn1-ber v1.5.8 // indirect
	github.com/godbus/dbus/v5 v5.1.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/lxn/win v0.0.0-20210218163916-a377121e959e // indirect
	github.com/ncruces/go-sqlite3-wasm/v6 v6.8.35500 // indirect
	github.com/ncruces/julianday v1.0.0 // indirect
	github.com/pierrec/lz4/v4 v4.1.34 // indirect
	github.com/twmb/franz-go/pkg/kmsg v1.15.3 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	gopkg.in/yaml.v3 v3.0.1
)

replace go.uber.org/atomic => github.com/uber-go/atomic v1.11.0

replace gopkg.in/yaml.v3 => github.com/go-yaml/yaml v0.0.0-20220527083530-f6f7691b1fde

replace gopkg.in/check.v1 => github.com/go-check/check v0.0.0-20201130134442-10cb98267c6c

replace golang.org/x/telemetry => github.com/golang/telemetry v0.0.0-20261209163622-71384a4e5764
