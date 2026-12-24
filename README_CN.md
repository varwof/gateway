# varwof-gateway

> 三层零信任安全网关 —— TCP/HTTP/UDP 协议整合，mTLS 双向认证 + 细粒度 RBAC + AIC 能力验证

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/varwof/gateway)](https://pkg.go.dev/github.com/varwof/gateway)

> ⚠️ **预览版** — 不可用于生产环境。API 和功能可能在正式发布前发生变更。

[English](README.md)

## 什么是 varwof-gateway？

三层零信任安全网关，整合 TCP/HTTP/UDP 协议，提供 mTLS 双向认证和细粒度权限控制。

## 快速开始

```bash
go build -o gateway .

cat > config.json <<EOF
{
  "listeners": [{
    "name": "https",
    "listen": ":443",
    "tls": { "mode": "mtls", "cert_file": "server.pem", "key_file": "server-key.pem", "ca_cert_file": "ca.pem" },
    "routes": [{ "path": "/", "target": "http://127.0.0.1:8080" }]
  }]
}
EOF

gateway --config config.json
```

## 安装

```bash
go build -o gateway .
```

## 特性

| 层级 | 协议 | 功能 |
|------|------|------|
| **L4** | TCP | 透明代理 + mTLS |
| **L7** | HTTP | 反向代理 + 路径级 RBAC |
| **L3** | UDP | DTLS/QUIC + 限速 |

通用特性：CRL/OCSP 实时吊销检查、AIC 能力验证、结构化日志、Prometheus 指标、热重载、管理 API。

## PQC 支持与限制

- **PQC 部署：** 网关将 `TLS.RequirePQC` 传给准入管线和 AIC-JWT 验证器。
  X.509 AIC 与 AIC-JWT 验证跟随 `gateway-core v0.6.0` / `types v0.8.0`：
  纯 ML-DSA-44/65/87、Composite ML-DSA（16/18，brainpool 组合 fail-closed）、
  ML-DSA JOSE/AKP，以及 PQC 感知的 credential bundle 与证据签名。
- **Bearer proof-of-possession：** `TLS.AllowUnconstrainedBearer` 为显式
  opt-in；未设置时，带 `cnf` 的 token 需要 DPoP/mTLS/WPT proof。
- **限制：** Go `crypto/tls` 尚未支持 ML-DSA/Composite 的 `CertificateVerify`
  或证书链验证，PQC X.509 验证在应用层完成（PQC credential bundle 回退需要显式
  roots）。未启用 Composite JOSE；SLH-DSA 和 ML-KEM 不在本版范围；多跳委托
  （`chain_depth > 0`）会被 fail-closed 拒绝。

gateway 是 varwof 生态的**前端接入层**。本项目是 [Open Invention Network](https://openinventionnetwork.com/) 成员。

## 贡献

欢迎通过 Pull Request 贡献代码。本仓库为 Apache-2.0 许可，代码贡献需 DCO 签署（提交信息中包含 `Signed-off-by` 行，例如 `git commit -s`）。详见[组织级贡献指南](https://github.com/varwof/.github/blob/main/CONTRIBUTING.md)。

## 链接

| | |
|---|---|
| 主页 | https://varwof.com |
| 社区 | https://varwof.org |
| IETF 草案 | [draft-wei-aic-identity-cert](https://datatracker.ietf.org/doc/draft-wei-aic-identity-cert/) |
| 许可证 | Apache-2.0 |
| 成员 | [Open Invention Network](https://openinventionnetwork.com/) |
