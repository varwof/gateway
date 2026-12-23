module github.com/varwof/gateway

go 1.26.2

require (
	github.com/pion/dtls/v2 v2.2.12
	github.com/quic-go/quic-go v0.48.2
	github.com/varwof/gateway-core v0.5.2
	github.com/varwof/register v0.1.0
	github.com/varwof/types v0.7.1
	golang.org/x/net v0.56.0
)

require (
	github.com/cloudflare/circl v1.6.4 // indirect
	github.com/go-logr/logr v1.4.3 // indirect
	github.com/go-task/slim-sprig v0.0.0-20230315185526-52ccab3ef572 // indirect
	github.com/golang/protobuf v1.5.4 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/google/pprof v0.0.0-20250317173921-a4b03ec1a45e // indirect
	github.com/onsi/ginkgo/v2 v2.9.5 // indirect
	github.com/pion/logging v0.2.2 // indirect
	github.com/pion/transport/v2 v2.2.4 // indirect
	github.com/quic-go/qpack v0.5.1 // indirect
	github.com/tjfoc/gmsm v1.4.1 // indirect
	github.com/varwof/pkcs7 v0.1.0 // indirect
	go.etcd.io/bbolt v1.5.0 // indirect
	go.uber.org/mock v0.4.0 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/exp v0.0.0-20251023183803-a4bb9ffd2546 // indirect
	golang.org/x/mod v0.37.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	golang.org/x/tools v0.47.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)

replace github.com/varwof/types => ../types

replace github.com/varwof/gateway-core => ../gateway-core
