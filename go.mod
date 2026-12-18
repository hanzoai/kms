module hanzo.ai/kms

// Hanzo KMS — canonical Web2 KMS (secrets custody, node identity custody,
// and non-exportable attestation-bound remote signing over MPC/ZAP).
//
// Packages:
//   - cmd/kmsd    : daemon with Hanzo defaults (port 8443, /data/hanzo-kms)
//   - cmd/kms     : admin CLI (uses hanzo.ai/kms/sdk/go/kmsclient)
//   - custody     : node identity keypair custody
//   - signer      : non-exportable attestation-bound remote signer (Ed25519/Tauri
//                   minisign, ECDSA P-256/P-384, ML-DSA-65, pluggable SignerBackend)
//   - sdk/go      : Go client SDK (hanzo.ai/kms/sdk/go)
//
// Wire-compatible on HTTP (/v1/kms/*) and ZAP (opcodes 0x0040..0x0043).

go 1.27.1

// lux.network/crypto + lux.network/kms drive native crypto and ZAP secret
// transport; threshold signing delegates over ZAP to an external MPC cluster
// (cfg.MPCAddr / MPCVaultID). Versions live in the require block below.
require (
	github.com/golang-jwt/jwt/v5 v5.3.1
	golang.org/x/crypto v0.54.0
	hanzo.ai/kms/sdk/go v1.1.10
	lux.network/crypto v1.20.18
	lux.network/geth v1.20.7
	lux.network/ids v1.3.6
	lux.network/kms v1.12.29
	lux.network/log v1.6.5
	lux.network/trace v1.4.1
	lux.network/zap v1.2.13
	lux.network/zapdb v1.10.8
	zap-proto.io/zip v1.37.51
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/andybalholm/brotli v1.2.1 // indirect
	github.com/btcsuite/btcd/btcutil v1.1.6 // indirect
	github.com/cenkalti/backoff v2.2.1+incompatible // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/dgraph-io/ristretto/v2 v2.4.0 // indirect
	github.com/dunglas/httpsfv v1.1.1 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/fasthttp/websocket v1.5.12 // indirect
	github.com/go-ini/ini v1.67.0 // indirect
	github.com/go-logr/logr v1.4.3 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/gofiber/schema v1.7.1 // indirect
	github.com/gofiber/utils/v2 v2.0.4 // indirect
	github.com/google/flatbuffers v25.12.19+incompatible // indirect
	github.com/google/uuid v1.6.1-0.20241114170450-2d3c2a9cc518 // indirect
	github.com/gorilla/rpc v1.2.1 // indirect
	github.com/grandcat/zeroconf v1.0.0 // indirect
	github.com/hanzos3/crc64nvme v1.1.2 // indirect
	github.com/hanzos3/go v1.0.2 // indirect
	github.com/hanzos3/md5-simd v1.1.3 // indirect
	github.com/holiman/uint256 v1.3.2 // indirect
	github.com/klauspost/compress v1.18.6 // indirect
	github.com/klauspost/cpuid/v2 v2.3.0 // indirect
	github.com/klauspost/crc32 v1.3.0 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.22 // indirect
	github.com/miekg/dns v1.1.72 // indirect
	github.com/mr-tron/base58 v1.3.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.62.0 // indirect
	github.com/quic-go/webtransport-go v0.13.0 // indirect
	github.com/rs/xid v1.6.0 // indirect
	github.com/savsgio/gotils v0.0.0-20240704082632-aef3928b8a38 // indirect
	github.com/supranational/blst v0.3.16 // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/valyala/bytebufferpool v1.0.0 // indirect
	github.com/valyala/fasthttp v1.70.0 // indirect
	go.opentelemetry.io/auto/sdk v1.2.1 // indirect
	go.opentelemetry.io/otel v1.44.0 // indirect
	go.opentelemetry.io/otel/log v0.20.0 // indirect
	go.opentelemetry.io/otel/metric v1.44.0 // indirect
	go.opentelemetry.io/otel/sdk v1.44.0 // indirect
	go.opentelemetry.io/otel/sdk/log v0.20.0 // indirect
	go.opentelemetry.io/otel/trace v1.44.0 // indirect
	go.uber.org/mock v0.6.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/exp v0.0.0-20260529124908-c761662dc8c9 // indirect
	golang.org/x/mod v0.37.0 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
	golang.org/x/tools v0.47.0 // indirect
	gonum.org/v1/gonum v0.17.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
	gopkg.in/natefinch/lumberjack.v2 v2.2.1 // indirect
	lux.network/accel v1.3.4 // indirect
	lux.network/address v1.1.3 // indirect
	lux.network/age v1.6.1 // indirect
	lux.network/cache v1.3.7 // indirect
	lux.network/constants v1.6.7 // indirect
	lux.network/container v0.2.7 // indirect
	lux.network/go-bip32 v1.1.3 // indirect
	lux.network/go-bip39 v1.2.2 // indirect
	lux.network/keys v1.4.5 // indirect
	lux.network/math v1.5.6 // indirect
	lux.network/mdns v0.2.2 // indirect
	lux.network/metric v1.11.5 // indirect
	lux.network/mock v0.2.1 // indirect
	lux.network/sampler v1.2.1 // indirect
	lux.network/tls v1.1.3 // indirect
	zap-proto.io/fiber/v3 v3.4.2 // indirect
	zap-proto.io/go v1.9.5 // indirect
	zap-proto.io/http v0.3.13 // indirect
	zap-proto.io/mcp v1.0.7 // indirect
)

// The kmsclient library lives in this repo (sdk/go) and is released together
// with the server. Build the in-tree copy so cmd/kms and cmd/kms-fetch pick up
// the fix that sends env explicitly on the HTTP path (see sdk/go/kmsclient).
// The require above stays at the last published tag so dropping this replace
// falls back to a real version, never a missing one; publish the sdk/go tag and
// bump the require when cutting the next SDK release. It is v1.1.6 here because
// custody imports sdk/go/node, which first appears in that tag.
replace hanzo.ai/kms/sdk/go => ./sdk/go
