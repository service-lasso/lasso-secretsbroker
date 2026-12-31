# Spec Draft - X.509 Publisher Code Signing Trust Store

_Status: draft_

## Intent
Extend the Secrets Broker publisher trust namespace (`trust/publishers/*`) so
release and service publishers can be represented by X.509 code-signing
certificates in addition to existing Ed25519 publisher keys. The broker must
fail closed on malformed, expired, not-yet-valid, wrong-EKU, or untrusted
certificate chains while preserving compatibility with existing Ed25519 records
and the independent Vault TLS CA namespace (`trust/tls/*`).

## Scope
Included in this spec:
- publisher trust record stored under `trust/publishers/<publisher_id>`
- X.509 code-signing leaf certificate plus optional intermediate/root chain
- PEM and base64-encoded DER import forms
- code-signing EKU enforcement (`1.3.6.1.5.5.7.3.3`)
- certificate validity, CA-constraint, and chain verification
- live expiry status computation
- approve, list, verify, and revoke local HTTP routes
- backward-compatible Ed25519 publisher records
- audit events for trust mutations and verification outcomes

Explicitly out of scope in this slice:
- certificate issuance or ACME automation
- revocation lists, OCSP, and timestamp-authority verification
- automatic signature enforcement on unrelated broker routes
- changes to Vault TLS CA (`trust/tls/*`) certificate behavior

## Publisher Trust Record
Each record is stored encrypted in the local store under the reference
`trust/publishers/<publisher_id>`.

Common fields:
- `publisher_id` — stable publisher identifier
- `display_name` — optional human-readable name
- `cert_kind` — `x509_code_signing` or `ed25519`
- `status` — `active`, `revoked`, or `disabled`
- `approved_at`, `approved_by`, `approval_method` — approval metadata
- `scope` — optional `repos` and `service_ids` restrictions

Ed25519 fields:
- `key_id`
- `public_key_base64`
- `public_key_hex`
- `fingerprint` — SHA-256 lowercase hex

X.509 code-signing fields:
- `leaf_cert_pem` — normalized PEM leaf certificate
- `chain_pem` — optional normalized intermediate/root chain
- `sha256_fingerprint` — SHA-256 of leaf DER, lowercase hex
- `spki_sha256_fingerprint` — SHA-256 of leaf `RawSubjectPublicKeyInfo`,
  lowercase hex
- `subject`, `issuer`, `serial_number` (hex)
- `eku_oids` — must include `1.3.6.1.5.5.7.3.3`
- `not_before`, `not_after` — RFC3339 timestamps

Computed response fields:
- `expires_at`
- `days_until_expiry`
- `expiry_status` — `valid`, `expiring_soon` (<= 30 days), or `expired`

## Validation Rules
Approval/import must reject with typed errors when:
- PEM or DER certificate material is malformed
- the leaf certificate is a CA (`IsCA` true)
- the leaf lacks code-signing EKU in `ExtKeyUsage` or `UnknownExtKeyUsage`
- the leaf is expired or not yet valid outside the 5-minute clock-skew window
- a supplied chain certificate is not a CA or cannot be verified to the leaf
- an Ed25519 public key is not exactly 32 bytes

When intermediate and/or root CA certificates are supplied, the broker builds
root/intermediate pools and verifies the leaf using `x509.VerifyOptions` with
`KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}` and the active
reference time. Untrusted, mismatched, or broken chains fail closed.

## HTTP API
All routes require the standard local API authentication token.

- `POST /v1/trust/publishers/approve` — validate and store a publisher record
- `GET /v1/trust/publishers` — list records with live expiry metadata
- `POST /v1/trust/publishers/verify` — verify a presented leaf/chain and
  optional signature over a payload or digest against approved records
- `POST /v1/trust/publishers/revoke` — mark a publisher record revoked

Responses use typed contract DTOs published in `contract/v1/openapi.json`.
Certificates, private keys, signatures, and payloads are never echoed in error
messages or audit events.

## Acceptance Criteria
- `AC-1`: Valid X.509 code-signing leaf + intermediate + root chains can be
  approved via PEM and base64 DER and listed with computed expiry fields.
- `AC-2`: Certificates without a code-signing EKU, expired certificates, and
  not-yet-valid certificates are rejected with typed errors.
- `AC-3`: Malformed PEM/DER, non-CA chain certificates, CA leaf certificates,
  and untrusted/wrong-root chains are rejected with typed errors.
- `AC-4`: Expiry status computes `valid`, `expiring_soon`, and `expired`.
- `AC-5`: Existing Ed25519 publisher records approve, list, verify, and coexist
  with `trust/tls/*` Vault TLS CA records without regression.
- `AC-6`: Approve and revoke emit safe audit events without certificate or key
  material.
- `AC-7`: HTTP handlers enforce authentication and return typed error envelopes.

## Tests and Evidence
- `cmd/secretsbroker/publisher_trust_test.go`
- `cmd/secretsbroker/contract_artifacts_test.go`
- `cmd/secretsbroker/parity_fixture_test.go`

## Documentation Impact
- `docs/publisher-x509-code-signing.md`
- `docs/api-contract.md`
- `docs/local-api-security.md`

## Verification
Run:
- `go test -race ./...`
- `go vet ./...`
- `govulncheck ./...` (when installed)

## Change Notes
- Initial draft created for issue #254.
