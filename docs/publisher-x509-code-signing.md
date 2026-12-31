# Publisher X.509 Code Signing Trust

Status: implemented  
Issue: #254

## Purpose

The broker publisher trust store (`trust/publishers/*`) supports X.509
code-signing publishers alongside existing Ed25519 publisher keys. Operators can
approve a code-signing certificate and optional intermediate/root chain, inspect
live expiry metadata, verify presented certificates and signatures, and revoke
trust when a key is retired or compromised.

The Vault TLS CA namespace (`trust/tls/*`) is independent and unchanged.

## Record model

Approved publisher records are stored encrypted under
`trust/publishers/<publisher_id>` in the local store and contain:

- `publisher_id`, `display_name`, `cert_kind` (`x509_code_signing` or
  `ed25519`), `status` (`active`, `revoked`, `disabled`)
- Ed25519: `key_id`, `public_key_base64`, `public_key_hex`, `fingerprint`
- X.509 code signing:
  - `leaf_cert_pem` and optional `chain_pem` in normalized PEM
  - `sha256_fingerprint` of the leaf DER certificate (lowercase hex)
  - `spki_sha256_fingerprint` of the leaf SubjectPublicKeyInfo (lowercase hex)
  - `subject`, `issuer`, `serial_number` (hex), `eku_oids`
  - `not_before`, `not_after`
- computed response fields: `expires_at`, `days_until_expiry`,
  `expiry_status` (`valid`, `expiring_soon` within 30 days, `expired`)
- approval metadata: `approved_at`, `approved_by`, `approval_method`, and
  optional `scope` with `repos` and `service_ids`

Existing Ed25519 publisher records remain readable. Legacy records without
`cert_kind` or `status` are treated as active Ed25519 publishers.

## Import and validation rules

`POST /v1/trust/publishers/approve` accepts either PEM text or base64-encoded
DER for the leaf certificate and optional chain.

Approval fails closed when:

- certificate PEM or DER is malformed
- the leaf certificate is a CA
- the leaf certificate lacks the code-signing EKU (`1.3.6.1.5.5.7.3.3`)
- the leaf is expired or not yet valid outside the 5-minute clock-skew window
- a supplied chain certificate is not a CA or lacks `keyCertSign`
- a supplied chain cannot verify the leaf for code signing
- an Ed25519 key is not exactly 32 bytes

When chain certificates are supplied, the broker verifies the full chain using
Go's `x509.VerifyOptions` with `KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}`.

## Endpoints

All endpoints require local API authentication (`Authorization: Bearer` or
`X-SecretsBroker-Token`).

### Approve

```http
POST /v1/trust/publishers/approve
```

```json
{
  "publisher_id": "acme-release",
  "display_name": "ACME Release Signing",
  "cert_kind": "x509_code_signing",
  "leaf_cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "chain_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "approved_by": "@operator",
  "approval_method": "operator_approval",
  "scope": {
    "repos": ["acme/example"],
    "service_ids": ["release-signer"]
  }
}
```

For Ed25519 publishers use `cert_kind: "ed25519"` with `public_key_base64` or
`public_key_hex` (and optional `key_id`).

### List

```http
GET /v1/trust/publishers
```

Returns approved records sorted by `publisher_id` with live `expires_at`,
`days_until_expiry`, and `expiry_status` values.

### Verify

```http
POST /v1/trust/publishers/verify
```

```json
{
  "publisher_id": "acme-release",
  "leaf_cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "chain_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "payload_base64": "cmVsZWFzZS1hcnRpZmFjdA==",
  "signature_base64": "MEUCIQ..."
}
```

`chain_pem` is optional; when omitted, the stored chain for the matched record
is used. Signature verification is optional and accepts either
`payload_base64` or `digest_base64`. Supported leaf keys for signature
verification are ECDSA, RSA, and Ed25519. For Ed25519 publisher records, provide
`publisher_id`, `payload_base64` (or `digest_base64`), and `signature_base64`.

Verification fails closed when the presented certificate does not match an
active approved record, the record is revoked/disabled, or a supplied signature
does not verify.

### Revoke

```http
POST /v1/trust/publishers/revoke
```

```json
{
  "publisher_id": "acme-release",
  "reason": "key compromise",
  "revoked_by": "@operator"
}
```

Revocation marks the record `revoked`; subsequent verification fails closed.
Approve and revoke operations write audit events (`publisher_trust_approve`,
`publisher_trust_revoke`) that never include certificate PEM, private keys,
payloads, or signatures.

## Security notes

- Trust records are stored encrypted with the local store master key and
  protected by the store's AAD/revision integrity chain.
- Error messages and audit records contain metadata and safe outcome codes only.
- Verification never treats a missing, revoked, disabled, expired, or
  mismatched publisher record as trusted.
