> **Archived.** The canonical KMS is [luxfi/kms](https://github.com/luxfi/kms)
> (`ghcr.io/luxfi/kms`). This repository is kept read-only for history, and because
> `sdk/go` v1.1.1 is still resolvable from it. Nothing new should depend on it. What
> follows describes the retired server.

<p align="center"><img src=".github/hero.svg" alt="Hanzo KMS" width="880"></p>

# Hanzo KMS

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/kms&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/kms&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/kms&ref=main&action=deploy)

Secrets, keys, and threshold signing for the Hanzo platform — per-org namespaces, IAM-gated (`iam.zt`), Pure-PQ TLS 1.3 (`MLKEM1024` + `ML-DSA-65`), native binary ZAP (`zap+pq://kms.zt:9999`), and MPC-backed. A thin Go server over the canonical [`luxfi/kms`](https://github.com/luxfi/kms) primitives.

[hanzo.ai/kms](https://hanzo.ai/kms) · [docs.hanzo.ai/docs/kms](https://docs.hanzo.ai/docs/kms) · [platform.hanzo.ai](https://platform.hanzo.ai)

[![Status](https://img.shields.io/badge/status-stable-green)]()
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.26-00ADD8)]()

## What this is

Hanzo KMS is the canonical secret store and signing service for every Hanzo deployment. It holds the per-tenant DEKs that back Hanzo Base, the provider API keys the AI and gateway services consume, certificate material, and validator signing keys.

AI agents are first-class identities: every secret carries a policy that controls whether an agent may read it — `auto-approve`, `requires-approval`, or `blocked` — with a full per-agent audit trail.

All server logic lives in `luxfi/kms`. This module wires those primitives with Hanzo defaults (IAM at `hanzo.id`, encrypted-at-rest storage, S3 replication) and adds JWT verification, the audit ledger, version CAS, and header hygiene. It builds as its own app (`kms.App`), which any host composes, and also ships as a standalone daemon.

## Quick start

Build from source — pure Go, no database toolchain required:

```bash
make kmsd kms          # builds ./kmsd (daemon) and ./kms (admin CLI)
KMS_ENV=dev ./kmsd     # HTTP on :8443, ZAP on :9999
```

Or run the container image (pin a released tag — never `:latest`):

```bash
docker run -p 8443:8443 ghcr.io/hanzoai/kms:vX.Y.Z
```

In any non-dev environment the daemon refuses to boot without full JWT config (`KMS_EXPECTED_ISSUER`, `KMS_EXPECTED_AUDIENCE`, `KMS_JWKS_URL`) — fail-closed by design.

## AI access control

Your secrets, your rules. AI agents are first-class citizens — and so is your ability to block them.

- **Per-secret policies** — mark any secret `requires-approval`; a read from any agent triggers a real-time approval prompt.
- **Auto-approve mode** — move fast in development, escalate specific secrets to manual sign-off before production.
- **Identity tracking** — see exactly which model, tool, or agent accessed which secret, and when.
- **Full audit trail** — every AI-originated read is logged with agent identity, timestamp, and reason.

```
Secret: STRIPE_LIVE_KEY
  policy:  requires-approval
  reader:  agent via hanzo-mcp
  status:  waiting for approval → [approve] [deny]
```

## API surface

Everything is served under `/v1/kms` — one canonical path per operation, no aliases, no `/api/`. Every endpoint requires a Hanzo IAM JWT (RS/ES/PS/EdDSA — never HS\*, never `none`) or an explicit admin role.

| Group | Endpoints |
|-------|-----------|
| Auth | `POST /v1/kms/auth/login` — machine-identity client credentials → IAM token |
| Secrets (per-org) | `GET / POST / PATCH / DELETE /v1/kms/orgs/{org}/secrets/…` — `env` is a first-class key component; writes require an explicit `env`; `PATCH` requires version CAS via `If-Match` |
| MPC keys | `POST /v1/kms/keys/generate` · `/{id}/sign` · `/{id}/rotate` · `GET /v1/kms/keys` · `/v1/kms/status` — threshold BLS / round signing via `luxfi/mpc` |
| Health | `GET /healthz` — liveness, no auth |

A sub-100µs native binary **ZAP** transport (`zap+pq://kms.zt:9999`) over Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65`, CA `/etc/hanzo/pki/ca.crt`) mirrors the HTTPS surface (`https://kms.zt:8443`) for internal `.zt` Zero-Trust callers under the identical Hanzo IAM (`iam.zt`) JWT + role model. The Go client at [`sdk/go`](sdk/go) is what every other Hanzo service uses to fetch secrets at runtime.

## Storage & durability

- **At rest** — ZapDB (LSM) at `$KMS_DATA_DIR`; per-secret 256-bit DEK wrapped under the master key (AES-256-GCM).
- **Replication** — age-encrypted incremental + snapshot backups streamed to S3 (off when unset).
- **Audit** — buffered SQLite side-table; single writer, never blocks the request path.

## Specs

- **HIP-0027** — KMS
- **HIP-0106** — Unified Cloud Binary (kms subsystem)
- **HIP-0302** — Encrypted SQLite + ZapDB durability (DEK source)

## Security

Please do not open public GitHub issues for security vulnerabilities. Email **security@hanzo.ai** with a description and, ideally, a reproduction. We respond quickly.

## License

MIT — see [LICENSE](LICENSE) and [NOTICE](NOTICE) for full license terms and third-party copyright notices. The current request path is a thin wrapper over `luxfi/kms`; no original upstream server code remains on the wire.

---

## Hanzo — the Open AI Cloud

Open source · every language · on-chain settlement. [hanzo.ai/kms](https://hanzo.ai/kms) · [docs.hanzo.ai/docs/kms](https://docs.hanzo.ai/docs/kms) · [platform.hanzo.ai](https://platform.hanzo.ai)

**SDKs in every language** — [Python](https://github.com/hanzoai/python-sdk) (flagship) · [TypeScript](https://github.com/hanzo-js/sdk) · [Go](https://github.com/hanzo-go/sdk) · [Rust](https://github.com/hanzo-rs/sdk) · [C++](https://github.com/hanzo-cpp/sdk) · [Swift](https://github.com/hanzo-swift/sdk) · [Kotlin](https://github.com/hanzo-kt/sdk) · [umbrella](https://github.com/hanzoai/sdk)
