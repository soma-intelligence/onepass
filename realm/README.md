# Guarded Kit realm

The server side of the Guarded Kit (spec `docs/superpowers/specs/2026-11-20-guarded-kit-design.md`). One realm runs per cloud and TEE family: Azure confidential VM (AMD SEV-SNP), AWS Nitro Enclaves, Google Confidential Space (Intel TDX). Code: `core/onepass-realm`. The protocol, the OPRF and the counters are `onepass_core::guarded_kit::realm`; the server adds HTTP, TLS, durable state and the rollback anchor.

Status (2026-12-04): server, tests, Dockerfile and IaC written. Nothing is deployed and `guarded_kit::pinned_realms()` is still empty, so no client can turn the guard on.

## What the server does

- `POST /v1/guard`: protocol request in, signed response out (refusals are signed too). `GET /v1/info`: realm id, response key, limit. `GET /healthz`: 200, or 503 once the store is poisoned.
- TLS 1.3 only, terminated in the TEE (a registration carries a key share), hybrid X25519MLKEM768 offered first. Plain HTTP exists only with `REALM_INSECURE_HTTP=1`.
- Bounded: 8 KiB bodies, 5 s I/O timeouts, a fixed worker pool and a bounded queue (a flood sheds connections), a registration rate limit and a record quota (signed `TooLarge` refusal).
- State: encrypted append-only journal (`journal.bin`, AES-256-GCM, contiguous generations). Each change is written, fsynced and anchored before the answer leaves (count before evaluate). Any failure poisons the store: 503 until restart.
- Rollback (R1): at start, a journal whose generation is behind the anchor is refused (`rollback detected`), and so is a wiped journal. Tampered or foreign-key entries are refused. A torn last entry is dropped.
- Logs: one JSON line per event on stderr, no guard id, key, tag or IP.

## Configuration

| Variable | Meaning |
| --- | --- |
| `REALM_ID` | 16 bytes in hex, as in the pinned list |
| `REALM_SECRET_FILE` | master secret (32 raw bytes or 64 hex) |
| `REALM_DATA_DIR` | journal directory |
| `REALM_ANCHOR` | `file:<path>` (built in) |
| `REALM_TLS_CERT`, `REALM_TLS_KEY` | PEM files |
| `REALM_LISTEN` | default `0.0.0.0:8443` |
| `REALM_LIMIT` | guesses per realm, default 10 (decision Q3) |
| `REALM_MAX_RECORDS`, `REALM_WORKERS` | defaults 100000, 16 |

Provisioning: `onepass-realm init-secret <path>` writes a fresh master secret (never overwrites). `onepass-realm info` prints the `realm_id` and the `response_key` to put in the pinned list.

## Not built yet (needs a cloud account, so out of this change)

1. Secret release helper per cloud: fetch the master secret after attestation (Azure secure key release, AWS KMS decrypt with the enclave attestation, GCP workload identity) and write `/run/realm/secret`. The IaC creates the keys and policies; the helper is the missing piece.
2. Cloud anchors (Azure Table with ETag, DynamoDB conditional write, Firestore transaction) behind the `Anchor` trait. Only `file:` exists, which protects nothing against a disk snapshot restore. Until the cloud anchors run, and until each realm has a consensus group (SVR3 style), every realm stays `rollback-exposed` in the pinned list.
3. Certificate issuance and renewal (the server loads PEM files at start; renewal means a restart).
4. Measurement publication per release, and `pinned_realms()` filled from `onepass-realm info` of each deployed realm.

## Build

```
docker build -f realm/Dockerfile --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) -t onepass-realm .
```

Pin both base images by digest at release time. Infrastructure: `realm/deploy/{azure,aws,gcp}` (OpenTofu or Terraform, validated, never applied).
