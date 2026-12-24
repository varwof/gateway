# varwof-gateway

> Part of the Varwof AIC suite — flagship repos: [aic-agent](https://github.com/varwof/aic-agent) · [aic-verifier](https://github.com/varwof/aic-verifier) · [aic-exec](https://github.com/varwof/aic-exec)

> Three-layer zero-trust security gateway — TCP/HTTP/UDP with mTLS mutual authentication + fine-grained RBAC + AIC capability verification.

> ⚠️ **Preview** — Not for production use. APIs and features may change before official release.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/varwof/gateway)](https://pkg.go.dev/github.com/varwof/gateway)

[中文](README_CN.md)

## What is varwof-gateway?

Three-layer zero-trust security gateway integrating TCP/HTTP/UDP protocols with mTLS mutual authentication and fine-grained access control.

## Quick Start

```bash
go build -o gateway .

cat > config.json <<EOF
{
  "listeners": [{
    "name": "https",
    "listen": ":443",
    "protocol": "http2",
    "tls": {
      "mode": "mtls",
      "cert_file": "server.pem",
      "key_file": "server-key.pem",
      "ca_cert_file": "ca.pem"
    },
    "routes": [
      { "path": "/", "target": "http://127.0.0.1:8080" }
    ]
  }]
}
EOF

gateway --config config.json
```

## Installation

```bash
go build -o gateway .
```

## Features

| Layer | Protocol | Capabilities |
|-------|----------|-------------|
| **L4** | TCP | Transparent proxy + mTLS |
| **L7** | HTTP | Reverse proxy + path-level RBAC |
| **L3** | UDP | DTLS/QUIC + rate limiting |

Common: CRL/OCSP real-time revocation, AIC capability verification, structured logging (slog), Prometheus metrics, hot reload (SIGHUP), management API.

## PQC support and limitations

- **PQC deployment:** the gateways pass `TLS.RequirePQC` to the admission
  pipeline and AIC-JWT verifier.  X.509 AIC and AIC-JWT verification follows
  `gateway-core v0.6.0` / `types v0.8.0`: pure ML-DSA-44/65/87, Composite
  ML-DSA (16 of 18; brainpool variants fail closed), ML-DSA JOSE/AKP, and
  PQC-aware credential bundles and evidence signing.
- **Bearer proof-of-possession:** `TLS.AllowUnconstrainedBearer` is explicit
  opt-in; when omitted, `cnf` tokens require DPoP/mTLS/WPT proof.
- **Limitations:** Go `crypto/tls` does not yet verify ML-DSA/Composite
  `CertificateVerify` or certificate chains, so PQC X.509 verification is
  application-layer (with explicit roots for PQC credential-bundle fallback).
  Composite JOSE is not enabled; SLH-DSA and ML-KEM are out of scope;
  multi-level delegation (`chain_depth > 0`) is rejected fail-closed.

## Ecosystem

```mermaid
graph LR
    client["User / AI Agent"] -->|mTLS| gw["gateway<br/>TCP/HTTP/UDP"]
    gw -->|mTLS| core["core<br/>PKI CA"]
    gw --> gwcore["gateway-core<br/>Security Engine"]
```

gateway is the **frontend access layer** of the varwof ecosystem. This project is a member of the [Open Invention Network](https://openinventionnetwork.com/).

## Contributing

Code contributions are welcome and go through pull requests. This
repository is Apache-2.0, so contributions require a DCO sign-off (a
`Signed-off-by` line in the commit message, e.g. `git commit -s`). See
the [org-wide CONTRIBUTING](https://github.com/varwof/.github/blob/main/CONTRIBUTING.md)
for details.

## Links

| | |
|---|---|
| Homepage | https://varwof.com |
| Community | https://varwof.org |
| IETF Draft | [draft-wei-aic-identity-cert](https://datatracker.ietf.org/doc/draft-wei-aic-identity-cert/) |
| License | Apache-2.0 |
| Member | [Open Invention Network](https://openinventionnetwork.com/) |
