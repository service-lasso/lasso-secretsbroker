package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	publisherTrustPrefix                = "trust/publishers/"
	publisherTrustSourceID              = "trust:publishers"
	publisherTrustCertKindX509          = "x509_code_signing"
	publisherTrustCertKindEd25519       = "ed25519"
	publisherTrustStatusActive          = "active"
	publisherTrustStatusRevoked         = "revoked"
	publisherTrustStatusDisabled        = "disabled"
	publisherTrustExpiryValid           = "valid"
	publisherTrustExpiryExpiringSoon    = "expiring_soon"
	publisherTrustExpiryExpired         = "expired"
	publisherTrustExpiringSoonWindow    = 30 * 24 * time.Hour
	publisherTrustMaxPublisherIDLength  = 128
	publisherTrustEKUCodeSigningOID     = "1.3.6.1.5.5.7.3.3"
	publisherTrustDefaultApprovalMethod = "local_api_approval"
)

var (
	errInvalidPublisherTrustRequest    = errors.New("invalid publisher trust request")
	errInvalidPublisherID              = errors.New("invalid publisher id")
	errUnsupportedPublisherCertKind    = errors.New("unsupported publisher certificate kind")
	errInvalidPublisherCertificate     = errors.New("invalid publisher certificate")
	errPublisherCertificateEKU         = errors.New("publisher certificate lacks code-signing extended key usage")
	errPublisherCertificateExpired     = errors.New("publisher certificate is expired")
	errPublisherCertificateNotYetValid = errors.New("publisher certificate is not yet valid")
	errPublisherCertificateChain       = errors.New("publisher certificate chain verification failed")
	errPublisherCertificateCA          = errors.New("publisher certificate violates CA constraints")
	errInvalidPublisherKey             = errors.New("invalid Ed25519 publisher key")
	errPublisherTrustNotFound          = errors.New("publisher trust record not found")
	errPublisherTrustRevoked           = errors.New("publisher trust record is revoked")
	errPublisherTrustDisabled          = errors.New("publisher trust record is disabled")
	errPublisherCertificateUntrusted   = errors.New("presented certificate does not match an approved publisher")
	errPublisherSignatureInvalid       = errors.New("publisher signature verification failed")
	errPublisherTrustRecordCorrupt     = errors.New("publisher trust record is malformed")
)

type publisherTrustScope struct {
	Repos      []string `json:"repos,omitempty"`
	ServiceIDs []string `json:"service_ids,omitempty"`
}

type publisherTrustRecord struct {
	PublisherID           string               `json:"publisher_id"`
	DisplayName           string               `json:"display_name,omitempty"`
	CertKind              string               `json:"cert_kind"`
	Status                string               `json:"status"`
	KeyID                 string               `json:"key_id,omitempty"`
	PublicKeyBase64       string               `json:"public_key_base64,omitempty"`
	PublicKeyHex          string               `json:"public_key_hex,omitempty"`
	Fingerprint           string               `json:"fingerprint,omitempty"`
	LeafCertPEM           string               `json:"leaf_cert_pem,omitempty"`
	ChainPEM              string               `json:"chain_pem,omitempty"`
	SHA256Fingerprint     string               `json:"sha256_fingerprint,omitempty"`
	SPKISHA256Fingerprint string               `json:"spki_sha256_fingerprint,omitempty"`
	Subject               string               `json:"subject,omitempty"`
	Issuer                string               `json:"issuer,omitempty"`
	SerialNumber          string               `json:"serial_number,omitempty"`
	EKUOIDs               []string             `json:"eku_oids,omitempty"`
	NotBefore             *time.Time           `json:"not_before,omitempty"`
	NotAfter              *time.Time           `json:"not_after,omitempty"`
	ExpiresAt             *time.Time           `json:"expires_at,omitempty"`
	DaysUntilExpiry       int                  `json:"days_until_expiry,omitempty"`
	ExpiryStatus          string               `json:"expiry_status,omitempty"`
	ApprovedAt            time.Time            `json:"approved_at"`
	ApprovedBy            string               `json:"approved_by"`
	ApprovalMethod        string               `json:"approval_method"`
	Scope                 *publisherTrustScope `json:"scope,omitempty"`
	RevokedAt             *time.Time           `json:"revoked_at,omitempty"`
	RevokedBy             string               `json:"revoked_by,omitempty"`
	RevocationReason      string               `json:"revocation_reason,omitempty"`
}

type publisherTrustApproveRequest struct {
	PublisherID     string               `json:"publisher_id"`
	DisplayName     string               `json:"display_name,omitempty"`
	CertKind        string               `json:"cert_kind,omitempty"`
	KeyID           string               `json:"key_id,omitempty"`
	PublicKeyBase64 string               `json:"public_key_base64,omitempty"`
	PublicKeyHex    string               `json:"public_key_hex,omitempty"`
	LeafCertPEM     string               `json:"leaf_cert_pem,omitempty"`
	ChainPEM        string               `json:"chain_pem,omitempty"`
	ApprovedBy      string               `json:"approved_by,omitempty"`
	ApprovalMethod  string               `json:"approval_method,omitempty"`
	Scope           *publisherTrustScope `json:"scope,omitempty"`
	ServiceID       string               `json:"service_id,omitempty"`
	RequestID       string               `json:"request_id,omitempty"`
}

func (r *publisherTrustApproveRequest) UnmarshalJSON(data []byte) error {
	var wire struct {
		PublisherID       string               `json:"publisher_id"`
		PublisherIDCamel  string               `json:"publisherId"`
		DisplayName       string               `json:"display_name"`
		DisplayNameCamel  string               `json:"displayName"`
		CertKind          string               `json:"cert_kind"`
		CertKindCamel     string               `json:"certKind"`
		KeyID             string               `json:"key_id"`
		KeyIDCamel        string               `json:"keyId"`
		PublicKeyBase64   string               `json:"public_key_base64"`
		PublicKeyBase64C  string               `json:"publicKeyBase64"`
		PublicKeyHex      string               `json:"public_key_hex"`
		PublicKeyHexCamel string               `json:"publicKeyHex"`
		LeafCertPEM       string               `json:"leaf_cert_pem"`
		LeafCert          string               `json:"leaf_cert"`
		CertificatePEM    string               `json:"certificate_pem"`
		Certificate       string               `json:"certificate"`
		ChainPEM          string               `json:"chain_pem"`
		Chain             string               `json:"chain"`
		ApprovedBy        string               `json:"approved_by"`
		ApprovedByCamel   string               `json:"approvedBy"`
		ApprovalMethod    string               `json:"approval_method"`
		ApprovalMethodC   string               `json:"approvalMethod"`
		Scope             *publisherTrustScope `json:"scope"`
		ServiceID         string               `json:"service_id"`
		ServiceIDCamel    string               `json:"serviceId"`
		RequestID         string               `json:"request_id"`
		RequestIDCamel    string               `json:"requestId"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	r.PublisherID = firstNonEmpty(wire.PublisherID, wire.PublisherIDCamel)
	r.DisplayName = firstNonEmpty(wire.DisplayName, wire.DisplayNameCamel)
	r.CertKind = firstNonEmpty(wire.CertKind, wire.CertKindCamel)
	r.KeyID = firstNonEmpty(wire.KeyID, wire.KeyIDCamel)
	r.PublicKeyBase64 = firstNonEmpty(wire.PublicKeyBase64, wire.PublicKeyBase64C)
	r.PublicKeyHex = firstNonEmpty(wire.PublicKeyHex, wire.PublicKeyHexCamel)
	r.LeafCertPEM = firstNonEmptyValue(wire.LeafCertPEM, wire.LeafCert, wire.CertificatePEM, wire.Certificate)
	r.ChainPEM = firstNonEmpty(wire.ChainPEM, wire.Chain)
	r.ApprovedBy = firstNonEmptyValue(wire.ApprovedBy, wire.ApprovedByCamel)
	r.ApprovalMethod = firstNonEmptyValue(wire.ApprovalMethod, wire.ApprovalMethodC)
	r.Scope = wire.Scope
	r.ServiceID = firstNonEmpty(wire.ServiceID, wire.ServiceIDCamel)
	r.RequestID = firstNonEmpty(wire.RequestID, wire.RequestIDCamel)
	return nil
}

type publisherTrustListResponse struct {
	ServiceID   string                 `json:"serviceId"`
	APIVersion  string                 `json:"apiVersion"`
	Outcome     string                 `json:"outcome"`
	GeneratedAt time.Time              `json:"generatedAt"`
	Publishers  []publisherTrustRecord `json:"publishers"`
}

type publisherTrustVerifyRequest struct {
	PublisherID     string `json:"publisher_id,omitempty"`
	LeafCertPEM     string `json:"leaf_cert_pem,omitempty"`
	ChainPEM        string `json:"chain_pem,omitempty"`
	DigestBase64    string `json:"digest_base64,omitempty"`
	PayloadBase64   string `json:"payload_base64,omitempty"`
	SignatureBase64 string `json:"signature_base64,omitempty"`
	ServiceID       string `json:"service_id,omitempty"`
	RequestID       string `json:"request_id,omitempty"`
}

func (r *publisherTrustVerifyRequest) UnmarshalJSON(data []byte) error {
	var wire struct {
		PublisherID      string `json:"publisher_id"`
		PublisherIDCamel string `json:"publisherId"`
		LeafCertPEM      string `json:"leaf_cert_pem"`
		LeafCert         string `json:"leaf_cert"`
		CertificatePEM   string `json:"certificate_pem"`
		Certificate      string `json:"certificate"`
		ChainPEM         string `json:"chain_pem"`
		Chain            string `json:"chain"`
		DigestBase64     string `json:"digest_base64"`
		Digest           string `json:"digest"`
		PayloadBase64    string `json:"payload_base64"`
		Payload          string `json:"payload"`
		SignatureBase64  string `json:"signature_base64"`
		Signature        string `json:"signature"`
		ServiceID        string `json:"service_id"`
		ServiceIDCamel   string `json:"serviceId"`
		RequestID        string `json:"request_id"`
		RequestIDCamel   string `json:"requestId"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	r.PublisherID = firstNonEmpty(wire.PublisherID, wire.PublisherIDCamel)
	r.LeafCertPEM = firstNonEmptyValue(wire.LeafCertPEM, wire.LeafCert, wire.CertificatePEM, wire.Certificate)
	r.ChainPEM = firstNonEmpty(wire.ChainPEM, wire.Chain)
	r.DigestBase64 = firstNonEmpty(wire.DigestBase64, wire.Digest)
	r.PayloadBase64 = firstNonEmpty(wire.PayloadBase64, wire.Payload)
	r.SignatureBase64 = firstNonEmpty(wire.SignatureBase64, wire.Signature)
	r.ServiceID = firstNonEmpty(wire.ServiceID, wire.ServiceIDCamel)
	r.RequestID = firstNonEmpty(wire.RequestID, wire.RequestIDCamel)
	return nil
}

type publisherTrustVerifyResponse struct {
	ServiceID             string     `json:"serviceId"`
	APIVersion            string     `json:"apiVersion"`
	Verified              bool       `json:"verified"`
	Outcome               string     `json:"outcome"`
	PublisherID           string     `json:"publisher_id"`
	CertKind              string     `json:"cert_kind"`
	SHA256Fingerprint     string     `json:"sha256_fingerprint,omitempty"`
	SPKISHA256Fingerprint string     `json:"spki_sha256_fingerprint,omitempty"`
	Subject               string     `json:"subject,omitempty"`
	Issuer                string     `json:"issuer,omitempty"`
	ExpiresAt             *time.Time `json:"expires_at,omitempty"`
	DaysUntilExpiry       int        `json:"days_until_expiry,omitempty"`
	ExpiryStatus          string     `json:"expiry_status,omitempty"`
	SignatureVerified     bool       `json:"signature_verified,omitempty"`
}

type publisherTrustRevokeRequest struct {
	PublisherID string `json:"publisher_id"`
	Reason      string `json:"reason,omitempty"`
	RevokedBy   string `json:"revoked_by,omitempty"`
	ServiceID   string `json:"service_id,omitempty"`
	RequestID   string `json:"request_id,omitempty"`
}

func (r *publisherTrustRevokeRequest) UnmarshalJSON(data []byte) error {
	var wire struct {
		PublisherID      string `json:"publisher_id"`
		PublisherIDCamel string `json:"publisherId"`
		Reason           string `json:"reason"`
		RevocationReason string `json:"revocation_reason"`
		RevokedBy        string `json:"revoked_by"`
		RevokedByCamel   string `json:"revokedBy"`
		ServiceID        string `json:"service_id"`
		ServiceIDCamel   string `json:"serviceId"`
		RequestID        string `json:"request_id"`
		RequestIDCamel   string `json:"requestId"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	r.PublisherID = firstNonEmpty(wire.PublisherID, wire.PublisherIDCamel)
	r.Reason = firstNonEmptyValue(wire.Reason, wire.RevocationReason)
	r.RevokedBy = firstNonEmptyValue(wire.RevokedBy, wire.RevokedByCamel)
	r.ServiceID = firstNonEmpty(wire.ServiceID, wire.ServiceIDCamel)
	r.RequestID = firstNonEmpty(wire.RequestID, wire.RequestIDCamel)
	return nil
}

func firstNonEmptyValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func validPublisherID(publisherID string) bool {
	if publisherID == "" || len(publisherID) > publisherTrustMaxPublisherIDLength || strings.TrimSpace(publisherID) != publisherID {
		return false
	}
	if strings.Contains(publisherID, "..") || strings.ContainsAny(publisherID, "/\\ \t\r\n") {
		return false
	}
	for _, r := range publisherID {
		valid := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '@'
		if !valid {
			return false
		}
	}
	return true
}

func publisherTrustRef(publisherID string) (string, error) {
	if !validPublisherID(publisherID) {
		return "", fmt.Errorf("%w: publisher_id is invalid", errInvalidPublisherID)
	}
	return publisherTrustPrefix + publisherID, nil
}

func (b *localBackend) publisherTrustWindowNow(notBefore, notAfter time.Time) time.Time {
	realNow := time.Now().UTC()
	candidateNow := realNow
	if b != nil && b.now != nil {
		candidateNow = b.now().UTC()
		if diff := candidateNow.Sub(realNow); diff > -24*time.Hour && diff < 24*time.Hour {
			return candidateNow
		}
	}
	if notBefore.IsZero() || notAfter.IsZero() {
		return realNow
	}
	validAt := func(candidate time.Time) bool {
		if candidate.Before(notBefore.Add(-tlsCertificateClockSkew)) {
			return false
		}
		return !candidate.After(notAfter.Add(tlsCertificateClockSkew))
	}
	if validAt(candidateNow) {
		return candidateNow
	}
	if validAt(realNow) {
		return realNow
	}
	distance := func(candidate time.Time) time.Duration {
		if candidate.Before(notBefore) {
			return notBefore.Sub(candidate)
		}
		if candidate.After(notAfter) {
			return candidate.Sub(notAfter)
		}
		return 0
	}
	if distance(realNow) < distance(candidateNow) {
		return realNow
	}
	return candidateNow
}

func publisherTrustExpiry(notAfter *time.Time, now time.Time) (*time.Time, int, string) {
	if notAfter == nil || notAfter.IsZero() {
		return nil, 0, ""
	}
	expires := notAfter.UTC()
	remaining := expires.Sub(now)
	days := int(math.Floor(remaining.Hours() / 24))
	status := publisherTrustExpiryValid
	if now.After(expires) {
		status = publisherTrustExpiryExpired
	} else if remaining <= publisherTrustExpiringSoonWindow {
		status = publisherTrustExpiryExpiringSoon
	}
	return &expires, days, status
}

func parsePublisherCertificates(input string) ([]*x509.Certificate, []*pem.Block, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, nil, fmt.Errorf("%w: certificate material is empty", errInvalidPublisherCertificate)
	}
	if strings.Contains(trimmed, "-----BEGIN") {
		var certs []*x509.Certificate
		var blocks []*pem.Block
		remaining := []byte(trimmed)
		for {
			block, rest := pem.Decode(remaining)
			if block == nil {
				if len(bytes.TrimSpace(remaining)) != 0 {
					return nil, nil, fmt.Errorf("%w: malformed PEM", errInvalidPublisherCertificate)
				}
				break
			}
			if block.Type != "CERTIFICATE" {
				return nil, nil, fmt.Errorf("%w: unexpected PEM block type", errInvalidPublisherCertificate)
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: %v", errInvalidPublisherCertificate, err)
			}
			certs = append(certs, cert)
			blocks = append(blocks, block)
			remaining = rest
		}
		if len(certs) == 0 {
			return nil, nil, fmt.Errorf("%w: no certificate found in PEM", errInvalidPublisherCertificate)
		}
		return certs, blocks, nil
	}
	compact := strings.Join(strings.Fields(trimmed), "")
	der, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid base64 DER", errInvalidPublisherCertificate)
	}
	certs, err := x509.ParseCertificates(der)
	if err != nil || len(certs) == 0 {
		return nil, nil, fmt.Errorf("%w: invalid DER certificate", errInvalidPublisherCertificate)
	}
	blocks := make([]*pem.Block, 0, len(certs))
	for _, cert := range certs {
		blocks = append(blocks, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return certs, blocks, nil
}

func normalizedCertificatePEM(blocks []*pem.Block) string {
	var builder strings.Builder
	for _, block := range blocks {
		builder.Write(pem.EncodeToMemory(block))
	}
	return builder.String()
}

func x509ExtKeyUsageOID(usage x509.ExtKeyUsage) (string, bool) {
	switch usage {
	case x509.ExtKeyUsageServerAuth:
		return "1.3.6.1.5.5.7.3.1", true
	case x509.ExtKeyUsageClientAuth:
		return "1.3.6.1.5.5.7.3.2", true
	case x509.ExtKeyUsageCodeSigning:
		return publisherTrustEKUCodeSigningOID, true
	case x509.ExtKeyUsageEmailProtection:
		return "1.3.6.1.5.5.7.3.4", true
	case x509.ExtKeyUsageIPSECEndSystem:
		return "1.3.6.1.5.5.7.3.5", true
	case x509.ExtKeyUsageIPSECTunnel:
		return "1.3.6.1.5.5.7.3.6", true
	case x509.ExtKeyUsageIPSECUser:
		return "1.3.6.1.5.5.7.3.7", true
	case x509.ExtKeyUsageTimeStamping:
		return "1.3.6.1.5.5.7.3.8", true
	case x509.ExtKeyUsageOCSPSigning:
		return "1.3.6.1.5.5.7.3.9", true
	case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
		return "1.3.6.1.4.1.311.10.3.3", true
	case x509.ExtKeyUsageNetscapeServerGatedCrypto:
		return "2.16.840.1.113730.4.1", true
	case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
		return "1.3.6.1.4.1.311.2.1.22", true
	case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
		return "1.3.6.1.4.1.311.61.1.1", true
	default:
		return "", false
	}
}

func publisherCertificateEKUOIDs(cert *x509.Certificate) []string {
	oids := make([]string, 0, len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage))
	seen := map[string]bool{}
	add := func(oid string) {
		if oid != "" && !seen[oid] {
			seen[oid] = true
			oids = append(oids, oid)
		}
	}
	for _, usage := range cert.ExtKeyUsage {
		if oid, ok := x509ExtKeyUsageOID(usage); ok {
			add(oid)
		}
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		if oid != nil {
			add(oid.String())
		}
	}
	return oids
}

func publisherCertificateHasCodeSigningEKU(cert *x509.Certificate) bool {
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageCodeSigning {
			return true
		}
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		if oid != nil && oid.String() == publisherTrustEKUCodeSigningOID {
			return true
		}
	}
	return false
}

func validatePublisherLeafCertificate(b *localBackend, leaf *x509.Certificate) (time.Time, error) {
	if leaf == nil {
		return time.Time{}, fmt.Errorf("%w: leaf certificate is missing", errInvalidPublisherCertificate)
	}
	if leaf.IsCA {
		return time.Time{}, fmt.Errorf("%w: leaf certificate must not be a CA", errPublisherCertificateCA)
	}
	if !publisherCertificateHasCodeSigningEKU(leaf) {
		return time.Time{}, fmt.Errorf("%w: required OID %s", errPublisherCertificateEKU, publisherTrustEKUCodeSigningOID)
	}
	now := b.publisherTrustWindowNow(leaf.NotBefore, leaf.NotAfter)
	if now.After(leaf.NotAfter.Add(tlsCertificateClockSkew)) {
		return now, fmt.Errorf("%w: not_after=%s", errPublisherCertificateExpired, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if now.Before(leaf.NotBefore.Add(-tlsCertificateClockSkew)) {
		return now, fmt.Errorf("%w: not_before=%s", errPublisherCertificateNotYetValid, leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if !leaf.NotAfter.After(leaf.NotBefore) {
		return now, fmt.Errorf("%w: invalid validity window", errInvalidPublisherCertificate)
	}
	return now, nil
}

func validatePublisherChainCertificates(chain []*x509.Certificate) error {
	for _, cert := range chain {
		if cert == nil || !cert.IsCA {
			return fmt.Errorf("%w: chain certificate is not a CA", errPublisherCertificateCA)
		}
		if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("%w: chain certificate lacks keyCertSign", errPublisherCertificateCA)
		}
	}
	return nil
}

func verifyPublisherCertificateChain(leaf *x509.Certificate, chain []*x509.Certificate, currentTime time.Time) error {
	if len(chain) == 0 {
		return nil
	}
	if err := validatePublisherChainCertificates(chain); err != nil {
		return err
	}
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	rootCount := 0
	for _, cert := range chain {
		intermediates.AddCert(cert)
		if bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil {
			roots.AddCert(cert)
			rootCount++
		}
	}
	if rootCount == 0 {
		roots.AddCert(chain[len(chain)-1])
	}
	verifyTime := currentTime
	if verifyTime.Before(leaf.NotBefore) {
		verifyTime = leaf.NotBefore
	}
	if verifyTime.After(leaf.NotAfter) {
		verifyTime = leaf.NotAfter
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		CurrentTime:   verifyTime,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", errPublisherCertificateChain, err)
	}
	return nil
}

func parsePublisherX509Record(b *localBackend, leafInput, chainInput string) (publisherTrustRecord, error) {
	leafCerts, leafBlocks, err := parsePublisherCertificates(leafInput)
	if err != nil {
		return publisherTrustRecord{}, err
	}
	if len(leafCerts) != 1 {
		return publisherTrustRecord{}, fmt.Errorf("%w: leaf input must contain exactly one certificate", errInvalidPublisherCertificate)
	}
	leaf := leafCerts[0]
	currentTime, err := validatePublisherLeafCertificate(b, leaf)
	if err != nil {
		return publisherTrustRecord{}, err
	}
	var chainCerts []*x509.Certificate
	chainPEM := ""
	if strings.TrimSpace(chainInput) != "" {
		parsedChain, chainBlocks, err := parsePublisherCertificates(chainInput)
		if err != nil {
			return publisherTrustRecord{}, err
		}
		chainCerts = parsedChain
		if err := verifyPublisherCertificateChain(leaf, chainCerts, currentTime); err != nil {
			return publisherTrustRecord{}, err
		}
		chainPEM = normalizedCertificatePEM(chainBlocks)
	}
	leafDigest := sha256.Sum256(leaf.Raw)
	spkiDigest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	notBefore := leaf.NotBefore.UTC()
	notAfter := leaf.NotAfter.UTC()
	record := publisherTrustRecord{
		CertKind:              publisherTrustCertKindX509,
		LeafCertPEM:           normalizedCertificatePEM(leafBlocks),
		ChainPEM:              chainPEM,
		SHA256Fingerprint:     hex.EncodeToString(leafDigest[:]),
		SPKISHA256Fingerprint: hex.EncodeToString(spkiDigest[:]),
		Subject:               leaf.Subject.String(),
		Issuer:                leaf.Issuer.String(),
		SerialNumber:          strings.ToLower(leaf.SerialNumber.Text(16)),
		EKUOIDs:               publisherCertificateEKUOIDs(leaf),
		NotBefore:             &notBefore,
		NotAfter:              &notAfter,
	}
	return record, nil
}

func parseEd25519PublicKey(req publisherTrustApproveRequest) ([]byte, error) {
	var decoded []byte
	if strings.TrimSpace(req.PublicKeyBase64) != "" {
		compact := strings.Join(strings.Fields(strings.TrimSpace(req.PublicKeyBase64)), "")
		value, err := base64.StdEncoding.DecodeString(compact)
		if err != nil {
			value, err = base64.RawStdEncoding.DecodeString(compact)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: public_key_base64 is invalid", errInvalidPublisherKey)
		}
		decoded = value
	}
	if strings.TrimSpace(req.PublicKeyHex) != "" {
		value, err := hex.DecodeString(strings.TrimSpace(req.PublicKeyHex))
		if err != nil {
			return nil, fmt.Errorf("%w: public_key_hex is invalid", errInvalidPublisherKey)
		}
		if decoded != nil && !bytes.Equal(decoded, value) {
			return nil, fmt.Errorf("%w: public key encodings do not match", errInvalidPublisherKey)
		}
		decoded = value
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: Ed25519 public key must be %d bytes", errInvalidPublisherKey, ed25519.PublicKeySize)
	}
	return decoded, nil
}

func normalizeEd25519Record(record *publisherTrustRecord) error {
	var keyBytes []byte
	if strings.TrimSpace(record.PublicKeyBase64) != "" {
		compact := strings.Join(strings.Fields(strings.TrimSpace(record.PublicKeyBase64)), "")
		value, err := base64.StdEncoding.DecodeString(compact)
		if err != nil {
			value, err = base64.RawStdEncoding.DecodeString(compact)
		}
		if err != nil {
			return fmt.Errorf("%w: public_key_base64 is invalid", errInvalidPublisherKey)
		}
		keyBytes = value
	}
	if strings.TrimSpace(record.PublicKeyHex) != "" {
		value, err := hex.DecodeString(strings.TrimSpace(record.PublicKeyHex))
		if err != nil {
			return fmt.Errorf("%w: public_key_hex is invalid", errInvalidPublisherKey)
		}
		if keyBytes != nil && !bytes.Equal(keyBytes, value) {
			return fmt.Errorf("%w: public key encodings do not match", errInvalidPublisherKey)
		}
		keyBytes = value
	}
	if len(keyBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: Ed25519 public key must be %d bytes", errInvalidPublisherKey, ed25519.PublicKeySize)
	}
	record.PublicKeyBase64 = base64.StdEncoding.EncodeToString(keyBytes)
	record.PublicKeyHex = hex.EncodeToString(keyBytes)
	digest := sha256.Sum256(keyBytes)
	if strings.TrimSpace(record.Fingerprint) == "" {
		record.Fingerprint = hex.EncodeToString(digest[:])
	}
	return nil
}

func normalizeStoredPublisherRecord(ref string, record *publisherTrustRecord) error {
	if record == nil {
		return errPublisherTrustRecordCorrupt
	}
	if strings.TrimSpace(record.PublisherID) == "" {
		record.PublisherID = strings.TrimPrefix(strings.Trim(strings.TrimSpace(ref), "/"), publisherTrustPrefix)
	}
	record.PublisherID = strings.TrimSpace(record.PublisherID)
	record.Status = strings.ToLower(strings.TrimSpace(record.Status))
	if record.Status == "" {
		record.Status = publisherTrustStatusActive
	}
	switch record.Status {
	case publisherTrustStatusActive, publisherTrustStatusRevoked, publisherTrustStatusDisabled:
	default:
		return fmt.Errorf("%w: unknown status", errPublisherTrustRecordCorrupt)
	}
	record.CertKind = strings.ToLower(strings.TrimSpace(record.CertKind))
	if record.CertKind == "" {
		if strings.TrimSpace(record.LeafCertPEM) != "" {
			record.CertKind = publisherTrustCertKindX509
		} else {
			record.CertKind = publisherTrustCertKindEd25519
		}
	}
	switch record.CertKind {
	case publisherTrustCertKindEd25519:
		if err := normalizeEd25519Record(record); err != nil {
			return fmt.Errorf("%w: %v", errPublisherTrustRecordCorrupt, err)
		}
	case publisherTrustCertKindX509:
		if strings.TrimSpace(record.LeafCertPEM) == "" {
			return fmt.Errorf("%w: leaf certificate missing", errPublisherTrustRecordCorrupt)
		}
		if record.NotAfter == nil || record.SHA256Fingerprint == "" || record.SPKISHA256Fingerprint == "" {
			certs, _, err := parsePublisherCertificates(record.LeafCertPEM)
			if err == nil && len(certs) == 1 {
				leaf := certs[0]
				if record.SHA256Fingerprint == "" {
					sum := sha256.Sum256(leaf.Raw)
					record.SHA256Fingerprint = hex.EncodeToString(sum[:])
				}
				if record.SPKISHA256Fingerprint == "" {
					sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
					record.SPKISHA256Fingerprint = hex.EncodeToString(sum[:])
				}
				if record.NotBefore == nil {
					notBefore := leaf.NotBefore.UTC()
					record.NotBefore = &notBefore
				}
				if record.NotAfter == nil {
					notAfter := leaf.NotAfter.UTC()
					record.NotAfter = &notAfter
				}
				if record.Subject == "" {
					record.Subject = leaf.Subject.String()
				}
				if record.Issuer == "" {
					record.Issuer = leaf.Issuer.String()
				}
				if record.SerialNumber == "" {
					record.SerialNumber = strings.ToLower(leaf.SerialNumber.Text(16))
				}
				if len(record.EKUOIDs) == 0 {
					record.EKUOIDs = publisherCertificateEKUOIDs(leaf)
				}
			}
		}
	default:
		return fmt.Errorf("%w: unknown cert_kind", errPublisherTrustRecordCorrupt)
	}
	return nil
}

func parsePublisherTrustRecord(ref, value string) (publisherTrustRecord, error) {
	var record publisherTrustRecord
	if err := json.Unmarshal([]byte(value), &record); err != nil {
		trimmed := strings.TrimSpace(value)
		base64Key, base64Err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(trimmed), ""))
		if base64Err == nil && len(base64Key) == ed25519.PublicKeySize {
			record = publisherTrustRecord{
				PublisherID: strings.TrimPrefix(strings.Trim(strings.TrimSpace(ref), "/"), publisherTrustPrefix),
				CertKind:    publisherTrustCertKindEd25519,
				Status:      publisherTrustStatusActive,
			}
			record.PublicKeyBase64 = strings.TrimSpace(trimmed)
			if err := normalizeStoredPublisherRecord(ref, &record); err != nil {
				return publisherTrustRecord{}, err
			}
			return record, nil
		}
		return publisherTrustRecord{}, fmt.Errorf("%w: invalid JSON", errPublisherTrustRecordCorrupt)
	}
	if err := normalizeStoredPublisherRecord(ref, &record); err != nil {
		return publisherTrustRecord{}, err
	}
	return record, nil
}

func (b *localBackend) readPublisherTrustRecordLocked(publisherID string) (publisherTrustRecord, bool, error) {
	ref, err := publisherTrustRef(publisherID)
	if err != nil {
		return publisherTrustRecord{}, false, err
	}
	store, err := b.loadStore()
	if err != nil {
		return publisherTrustRecord{}, false, err
	}
	entry, ok := store.Secrets[ref]
	if !ok {
		return publisherTrustRecord{}, false, nil
	}
	value, err := b.decryptEntryInternal(ref, entry, store)
	if err != nil {
		return publisherTrustRecord{}, false, err
	}
	record, err := parsePublisherTrustRecord(ref, value)
	if err != nil {
		return publisherTrustRecord{}, false, err
	}
	return record, true, nil
}

func (b *localBackend) readAllPublisherTrustRecordsLocked() ([]publisherTrustRecord, error) {
	store, err := b.loadStore()
	if err != nil {
		return nil, err
	}
	records := make([]publisherTrustRecord, 0)
	for ref, entry := range store.Secrets {
		if !strings.HasPrefix(ref, publisherTrustPrefix) {
			continue
		}
		value, err := b.decryptEntryInternal(ref, entry, store)
		if err != nil {
			return nil, err
		}
		record, err := parsePublisherTrustRecord(ref, value)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].PublisherID < records[j].PublisherID })
	return records, nil
}

func (b *localBackend) writePublisherTrustRecordLocked(publisherID string, record publisherTrustRecord) (publisherTrustRecord, error) {
	ref, err := publisherTrustRef(publisherID)
	if err != nil {
		return publisherTrustRecord{}, err
	}
	record.ExpiresAt = nil
	record.DaysUntilExpiry = 0
	record.ExpiryStatus = ""
	encoded, err := json.Marshal(record)
	if err != nil {
		return publisherTrustRecord{}, err
	}
	b.storeMutationMu.Lock()
	defer b.storeMutationMu.Unlock()
	store, err := b.loadStore()
	if err != nil {
		return publisherTrustRecord{}, err
	}
	now := b.now().UTC()
	if store.KeyID == "" {
		store.KeyID = masterKeyID(b.masterKey)
	}
	if store.KeyVersion == "" {
		store.KeyVersion = masterKeyVersion
	}
	metadata := SecretMetadata{SourceID: publisherTrustSourceID, Version: now.Format(time.RFC3339Nano), CreatedAt: now, UpdatedAt: now}
	if existing, ok := store.Secrets[ref]; ok {
		if err := b.verifySecretEntry(ref, existing, store, true); err != nil {
			return publisherTrustRecord{}, err
		}
		metadata.CreatedAt = existing.Metadata.CreatedAt
	}
	entry, err := b.sealNewEntry(&store, ref, metadata, string(encoded))
	if err != nil {
		return publisherTrustRecord{}, err
	}
	store.Secrets[ref] = entry
	store.UpdatedAt = now
	if err := b.saveStore(store); err != nil {
		return publisherTrustRecord{}, err
	}
	return record, nil
}

func sanitizePublisherScope(scope *publisherTrustScope) *publisherTrustScope {
	if scope == nil {
		return nil
	}
	repos := safeList(scope.Repos)
	serviceIDs := safeList(scope.ServiceIDs)
	if len(repos) == 0 && len(serviceIDs) == 0 {
		return nil
	}
	return &publisherTrustScope{Repos: repos, ServiceIDs: serviceIDs}
}

func (b *localBackend) approvePublisherTrust(req publisherTrustApproveRequest) (publisherTrustRecord, error) {
	b.publisherTrustMu.Lock()
	defer b.publisherTrustMu.Unlock()
	if b.locked() {
		return publisherTrustRecord{}, errLocked
	}
	publisherID := strings.TrimSpace(req.PublisherID)
	ref, err := publisherTrustRef(publisherID)
	if err != nil {
		_ = b.audit("publisher_trust_approve", strings.TrimSpace(req.PublisherID), "invalid_publisher_id", strings.TrimSpace(req.ServiceID), strings.TrimSpace(req.RequestID))
		return publisherTrustRecord{}, err
	}
	certKind := strings.ToLower(strings.TrimSpace(req.CertKind))
	if certKind == "" {
		if strings.TrimSpace(req.LeafCertPEM) != "" {
			certKind = publisherTrustCertKindX509
		} else if strings.TrimSpace(req.PublicKeyBase64) != "" || strings.TrimSpace(req.PublicKeyHex) != "" {
			certKind = publisherTrustCertKindEd25519
		} else {
			certKind = publisherTrustCertKindX509
		}
	}
	now := b.now().UTC()
	record := publisherTrustRecord{
		PublisherID:    publisherID,
		DisplayName:    strings.TrimSpace(req.DisplayName),
		CertKind:       certKind,
		Status:         publisherTrustStatusActive,
		ApprovedAt:     now,
		ApprovedBy:     firstNonEmptyValue(strings.TrimSpace(req.ApprovedBy), strings.TrimSpace(req.ServiceID), "@operator"),
		ApprovalMethod: firstNonEmpty(strings.TrimSpace(req.ApprovalMethod), publisherTrustDefaultApprovalMethod),
		Scope:          sanitizePublisherScope(req.Scope),
	}
	switch certKind {
	case publisherTrustCertKindX509:
		parsed, err := parsePublisherX509Record(b, req.LeafCertPEM, req.ChainPEM)
		if err != nil {
			_ = b.audit("publisher_trust_approve", ref, publisherTrustAuditFailureOutcome(err), strings.TrimSpace(req.ServiceID), strings.TrimSpace(req.RequestID))
			return publisherTrustRecord{}, err
		}
		record.LeafCertPEM = parsed.LeafCertPEM
		record.ChainPEM = parsed.ChainPEM
		record.SHA256Fingerprint = parsed.SHA256Fingerprint
		record.SPKISHA256Fingerprint = parsed.SPKISHA256Fingerprint
		record.Subject = parsed.Subject
		record.Issuer = parsed.Issuer
		record.SerialNumber = parsed.SerialNumber
		record.EKUOIDs = parsed.EKUOIDs
		record.NotBefore = parsed.NotBefore
		record.NotAfter = parsed.NotAfter
	case publisherTrustCertKindEd25519:
		keyBytes, err := parseEd25519PublicKey(req)
		if err != nil {
			_ = b.audit("publisher_trust_approve", ref, publisherTrustAuditFailureOutcome(err), strings.TrimSpace(req.ServiceID), strings.TrimSpace(req.RequestID))
			return publisherTrustRecord{}, err
		}
		digest := sha256.Sum256(keyBytes)
		record.KeyID = strings.TrimSpace(req.KeyID)
		record.PublicKeyBase64 = base64.StdEncoding.EncodeToString(keyBytes)
		record.PublicKeyHex = hex.EncodeToString(keyBytes)
		record.Fingerprint = hex.EncodeToString(digest[:])
	default:
		_ = b.audit("publisher_trust_approve", ref, "unsupported_cert_kind", strings.TrimSpace(req.ServiceID), strings.TrimSpace(req.RequestID))
		return publisherTrustRecord{}, fmt.Errorf("%w: %q", errUnsupportedPublisherCertKind, certKind)
	}
	stored, err := b.writePublisherTrustRecordLocked(publisherID, record)
	if err != nil {
		return publisherTrustRecord{}, err
	}
	_ = b.writeAuditEvent(auditEvent{TS: b.now(), Operation: "publisher_trust_approve", Ref: ref, Outcome: "ready", State: publisherTrustStatusActive, ServiceID: strings.TrimSpace(req.ServiceID), RequestID: strings.TrimSpace(req.RequestID), KeyID: stored.KeyID})
	var notBefore, notAfter time.Time
	if stored.NotBefore != nil {
		notBefore = *stored.NotBefore
	}
	if stored.NotAfter != nil {
		notAfter = *stored.NotAfter
	}
	stored.ExpiresAt, stored.DaysUntilExpiry, stored.ExpiryStatus = publisherTrustExpiry(stored.NotAfter, b.publisherTrustWindowNow(notBefore, notAfter))
	return stored, nil
}

func (b *localBackend) listPublisherTrust() (publisherTrustListResponse, error) {
	b.publisherTrustMu.Lock()
	defer b.publisherTrustMu.Unlock()
	if b.locked() {
		return publisherTrustListResponse{}, errLocked
	}
	records, err := b.readAllPublisherTrustRecordsLocked()
	if err != nil {
		return publisherTrustListResponse{}, err
	}
	for index := range records {
		notBefore := time.Time{}
		notAfter := time.Time{}
		if records[index].NotBefore != nil {
			notBefore = *records[index].NotBefore
		}
		if records[index].NotAfter != nil {
			notAfter = *records[index].NotAfter
		}
		records[index].ExpiresAt, records[index].DaysUntilExpiry, records[index].ExpiryStatus = publisherTrustExpiry(records[index].NotAfter, b.publisherTrustWindowNow(notBefore, notAfter))
	}
	return publisherTrustListResponse{
		ServiceID:   serviceID,
		APIVersion:  apiVersion,
		Outcome:     "ready",
		GeneratedAt: b.now().UTC(),
		Publishers:  records,
	}, nil
}

func (b *localBackend) revokePublisherTrust(req publisherTrustRevokeRequest) (publisherTrustRecord, error) {
	b.publisherTrustMu.Lock()
	defer b.publisherTrustMu.Unlock()
	if b.locked() {
		return publisherTrustRecord{}, errLocked
	}
	publisherID := strings.TrimSpace(req.PublisherID)
	ref, err := publisherTrustRef(publisherID)
	if err != nil {
		_ = b.audit("publisher_trust_revoke", strings.TrimSpace(req.PublisherID), "invalid_publisher_id", strings.TrimSpace(req.ServiceID), strings.TrimSpace(req.RequestID))
		return publisherTrustRecord{}, err
	}
	record, exists, err := b.readPublisherTrustRecordLocked(publisherID)
	if err != nil {
		return publisherTrustRecord{}, err
	}
	if !exists {
		_ = b.writeAuditEvent(auditEvent{TS: b.now(), Operation: "publisher_trust_revoke", Ref: ref, Outcome: "missing_ref", State: publisherTrustStatusRevoked, ServiceID: strings.TrimSpace(req.ServiceID), RequestID: strings.TrimSpace(req.RequestID)})
		return publisherTrustRecord{}, errPublisherTrustNotFound
	}
	revokedAt := b.now().UTC()
	record.Status = publisherTrustStatusRevoked
	record.RevokedAt = &revokedAt
	record.RevokedBy = firstNonEmptyValue(strings.TrimSpace(req.RevokedBy), strings.TrimSpace(req.ServiceID), "@operator")
	record.RevocationReason = strings.TrimSpace(req.Reason)
	stored, err := b.writePublisherTrustRecordLocked(publisherID, record)
	if err != nil {
		return publisherTrustRecord{}, err
	}
	_ = b.writeAuditEvent(auditEvent{TS: b.now(), Operation: "publisher_trust_revoke", Ref: ref, Outcome: "ready", State: publisherTrustStatusRevoked, ServiceID: strings.TrimSpace(req.ServiceID), RequestID: strings.TrimSpace(req.RequestID)})
	stored.ExpiresAt, stored.DaysUntilExpiry, stored.ExpiryStatus = publisherTrustExpiry(stored.NotAfter, b.publisherTrustWindowNow(derefTime(stored.NotBefore), derefTime(stored.NotAfter)))
	return stored, nil
}

func derefTime(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return *value
}

func publisherTrustAuditFailureOutcome(err error) string {
	switch {
	case errors.Is(err, errPublisherCertificateEKU):
		return "invalid_certificate_eku"
	case errors.Is(err, errPublisherCertificateExpired):
		return "certificate_expired"
	case errors.Is(err, errPublisherCertificateNotYetValid):
		return "certificate_not_yet_valid"
	case errors.Is(err, errPublisherCertificateChain):
		return "invalid_certificate_chain"
	case errors.Is(err, errInvalidPublisherCertificate):
		return "invalid_certificate"
	case errors.Is(err, errInvalidPublisherKey):
		return "invalid_public_key"
	default:
		return "invalid_request"
	}
}

func publisherRecordMatchesLeaf(record publisherTrustRecord, sha256Fingerprint, spkiFingerprint string) bool {
	if record.CertKind != publisherTrustCertKindX509 {
		return false
	}
	storedSHA := strings.ToLower(strings.TrimSpace(record.SHA256Fingerprint))
	storedSPKI := strings.ToLower(strings.TrimSpace(record.SPKISHA256Fingerprint))
	if storedSHA == "" {
		return false
	}
	if sha256Fingerprint != storedSHA {
		return false
	}
	if storedSPKI != "" && spkiFingerprint != storedSPKI {
		return false
	}
	return true
}

func decodePublisherBase64Field(value, field string) ([]byte, error) {
	compact := strings.Join(strings.Fields(strings.TrimSpace(value)), "")
	decoded, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(compact)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not valid base64", errInvalidPublisherTrustRequest, field)
	}
	return decoded, nil
}

func verifyPublisherSignatureWithPublicKey(publicKey any, signature, payload, digest []byte) error {
	if len(signature) == 0 {
		return nil
	}
	if len(payload) == 0 && len(digest) == 0 {
		return fmt.Errorf("%w: signature verification requires payload_base64 or digest_base64", errInvalidPublisherTrustRequest)
	}
	if len(payload) != 0 && len(digest) != 0 {
		return fmt.Errorf("%w: provide either payload_base64 or digest_base64", errInvalidPublisherTrustRequest)
	}
	message := payload
	if len(message) == 0 {
		message = digest
	}
	hash := digest
	if len(hash) == 0 {
		sum := sha256.Sum256(payload)
		hash = sum[:]
	}
	switch key := publicKey.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(key, message, signature) {
			return fmt.Errorf("%w: Ed25519 signature mismatch", errPublisherSignatureInvalid)
		}
		return nil
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(key, hash, signature) {
			return fmt.Errorf("%w: ECDSA signature mismatch", errPublisherSignatureInvalid)
		}
		return nil
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, hash, signature); err == nil {
			return nil
		}
		if err := rsa.VerifyPSS(key, crypto.SHA256, hash, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256}); err == nil {
			return nil
		}
		return fmt.Errorf("%w: RSA signature mismatch", errPublisherSignatureInvalid)
	default:
		return fmt.Errorf("%w: unsupported public key type", errInvalidPublisherKey)
	}
}

func (b *localBackend) verifyPublisherTrust(req publisherTrustVerifyRequest) (publisherTrustVerifyResponse, error) {
	b.publisherTrustMu.Lock()
	defer b.publisherTrustMu.Unlock()
	if b.locked() {
		return publisherTrustVerifyResponse{}, errLocked
	}
	response := publisherTrustVerifyResponse{ServiceID: serviceID, APIVersion: apiVersion}
	serviceIDValue := strings.TrimSpace(req.ServiceID)
	requestID := strings.TrimSpace(req.RequestID)

	var signature, payload, digest []byte
	var err error
	if strings.TrimSpace(req.SignatureBase64) != "" {
		signature, err = decodePublisherBase64Field(req.SignatureBase64, "signature_base64")
		if err != nil {
			return response, err
		}
	}
	if strings.TrimSpace(req.PayloadBase64) != "" {
		payload, err = decodePublisherBase64Field(req.PayloadBase64, "payload_base64")
		if err != nil {
			return response, err
		}
	}
	if strings.TrimSpace(req.DigestBase64) != "" {
		digest, err = decodePublisherBase64Field(req.DigestBase64, "digest_base64")
		if err != nil {
			return response, err
		}
	}
	if len(signature) > 0 && len(payload) == 0 && len(digest) == 0 {
		return response, fmt.Errorf("%w: signature verification requires payload_base64 or digest_base64", errInvalidPublisherTrustRequest)
	}

	presentedLeaf := strings.TrimSpace(req.LeafCertPEM) != ""
	requestedPublisherID := strings.TrimSpace(req.PublisherID)

	if requestedPublisherID != "" {
		if _, err := publisherTrustRef(requestedPublisherID); err != nil {
			return response, err
		}
	}
	if !presentedLeaf {
		if requestedPublisherID == "" {
			return response, fmt.Errorf("%w: leaf_cert_pem or publisher_id with Ed25519 key is required", errInvalidPublisherTrustRequest)
		}
		found, exists, err := b.readPublisherTrustRecordLocked(requestedPublisherID)
		if err != nil {
			return response, err
		}
		if !exists {
			return response, errPublisherTrustNotFound
		}
		if err := publisherRecordActive(found); err != nil {
			return response, err
		}
		if found.CertKind != publisherTrustCertKindEd25519 {
			return response, fmt.Errorf("%w: X.509 publisher verification requires leaf_cert_pem", errInvalidPublisherTrustRequest)
		}
		if len(signature) > 0 {
			keyBytes, decodeErr := decodeEd25519RecordKey(found)
			if decodeErr != nil {
				return response, decodeErr
			}
			if err := verifyPublisherSignatureWithPublicKey(ed25519.PublicKey(keyBytes), signature, payload, digest); err != nil {
				_ = b.audit("publisher_trust_verify", publisherTrustPrefix+found.PublisherID, publisherTrustAuditFailureOutcome(err), serviceIDValue, requestID)
				return response, err
			}
			response.SignatureVerified = true
		}
		response.Verified = true
		response.Outcome = "ready"
		response.PublisherID = found.PublisherID
		response.CertKind = found.CertKind
		_ = b.writeAuditEvent(auditEvent{TS: b.now(), Operation: "publisher_trust_verify", Ref: publisherTrustPrefix + found.PublisherID, Outcome: "ready", State: "verified", ServiceID: serviceIDValue, RequestID: requestID, KeyID: found.KeyID})
		return response, nil
	}

	leafCerts, _, err := parsePublisherCertificates(req.LeafCertPEM)
	if err != nil {
		return response, err
	}
	if len(leafCerts) != 1 {
		return response, fmt.Errorf("%w: leaf input must contain exactly one certificate", errInvalidPublisherCertificate)
	}
	leaf := leafCerts[0]
	currentTime, err := validatePublisherLeafCertificate(b, leaf)
	if err != nil {
		return response, err
	}
	leafSHA := sha256.Sum256(leaf.Raw)
	leafSPKI := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	shaFingerprint := hex.EncodeToString(leafSHA[:])
	spkiFingerprint := hex.EncodeToString(leafSPKI[:])

	var matched *publisherTrustRecord
	if requestedPublisherID != "" {
		found, exists, err := b.readPublisherTrustRecordLocked(requestedPublisherID)
		if err != nil {
			return response, err
		}
		if !exists {
			return response, errPublisherTrustNotFound
		}
		if err := publisherRecordActive(found); err != nil {
			return response, err
		}
		if !publisherRecordMatchesLeaf(found, shaFingerprint, spkiFingerprint) {
			return response, errPublisherCertificateUntrusted
		}
		matched = &found
	} else {
		records, err := b.readAllPublisherTrustRecordsLocked()
		if err != nil {
			return response, err
		}
		var revokedMatch *publisherTrustRecord
		var disabledMatch *publisherTrustRecord
		for index := range records {
			record := records[index]
			if record.CertKind != publisherTrustCertKindX509 || !publisherRecordMatchesLeaf(record, shaFingerprint, spkiFingerprint) {
				continue
			}
			switch record.Status {
			case publisherTrustStatusActive:
				candidate := record
				matched = &candidate
			case publisherTrustStatusRevoked:
				candidate := record
				revokedMatch = &candidate
			case publisherTrustStatusDisabled:
				candidate := record
				disabledMatch = &candidate
			}
			if matched != nil {
				break
			}
		}
		if matched == nil {
			if revokedMatch != nil {
				return response, errPublisherTrustRevoked
			}
			if disabledMatch != nil {
				return response, errPublisherTrustDisabled
			}
			return response, errPublisherCertificateUntrusted
		}
	}
	if !publisherRecordMatchesLeaf(*matched, shaFingerprint, spkiFingerprint) {
		return response, errPublisherCertificateUntrusted
	}
	chainInput := req.ChainPEM
	if strings.TrimSpace(chainInput) == "" {
		chainInput = matched.ChainPEM
	}
	if strings.TrimSpace(chainInput) != "" {
		chainCerts, _, err := parsePublisherCertificates(chainInput)
		if err != nil {
			return response, err
		}
		if err := verifyPublisherCertificateChain(leaf, chainCerts, currentTime); err != nil {
			return response, err
		}
	}
	if len(signature) > 0 {
		if err := verifyPublisherSignatureWithPublicKey(leaf.PublicKey, signature, payload, digest); err != nil {
			_ = b.audit("publisher_trust_verify", publisherTrustPrefix+matched.PublisherID, publisherTrustAuditFailureOutcome(err), serviceIDValue, requestID)
			return response, err
		}
		response.SignatureVerified = true
	}
	now := b.publisherTrustWindowNow(derefTime(matched.NotBefore), derefTime(matched.NotAfter))
	expires, days, expiryStatus := publisherTrustExpiry(matched.NotAfter, now)
	response.Verified = true
	response.Outcome = "ready"
	response.PublisherID = matched.PublisherID
	response.CertKind = matched.CertKind
	response.SHA256Fingerprint = matched.SHA256Fingerprint
	response.SPKISHA256Fingerprint = matched.SPKISHA256Fingerprint
	response.Subject = matched.Subject
	response.Issuer = matched.Issuer
	response.ExpiresAt = expires
	response.DaysUntilExpiry = days
	response.ExpiryStatus = expiryStatus
	_ = b.writeAuditEvent(auditEvent{TS: b.now(), Operation: "publisher_trust_verify", Ref: publisherTrustPrefix + matched.PublisherID, Outcome: "ready", State: "verified", ServiceID: serviceIDValue, RequestID: requestID})
	return response, nil
}

func publisherRecordActive(record publisherTrustRecord) error {
	switch record.Status {
	case publisherTrustStatusActive:
		return nil
	case publisherTrustStatusRevoked:
		return errPublisherTrustRevoked
	case publisherTrustStatusDisabled:
		return errPublisherTrustDisabled
	default:
		return errPublisherTrustDisabled
	}
}

func decodeEd25519RecordKey(record publisherTrustRecord) ([]byte, error) {
	var keyBytes []byte
	if strings.TrimSpace(record.PublicKeyBase64) != "" {
		compact := strings.Join(strings.Fields(strings.TrimSpace(record.PublicKeyBase64)), "")
		value, err := base64.StdEncoding.DecodeString(compact)
		if err != nil {
			value, err = base64.RawStdEncoding.DecodeString(compact)
		}
		if err != nil {
			return nil, errInvalidPublisherKey
		}
		keyBytes = value
	}
	if len(keyBytes) == 0 && strings.TrimSpace(record.PublicKeyHex) != "" {
		value, err := hex.DecodeString(strings.TrimSpace(record.PublicKeyHex))
		if err != nil {
			return nil, errInvalidPublisherKey
		}
		keyBytes = value
	}
	if len(keyBytes) != ed25519.PublicKeySize {
		return nil, errInvalidPublisherKey
	}
	return keyBytes, nil
}

func writePublisherTrustAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errInvalidPublisherID):
		writeAPIError(w, http.StatusBadRequest, "invalid_publisher_id", "Publisher id is invalid.", "invalid_ref", "")
	case errors.Is(err, errUnsupportedPublisherCertKind):
		writeAPIError(w, http.StatusBadRequest, "invalid_cert_kind", "Publisher certificate kind is unsupported.", "invalid_ref", "")
	case errors.Is(err, errPublisherCertificateEKU):
		writeAPIError(w, http.StatusBadRequest, "invalid_certificate_eku", "Publisher certificate must include the code-signing extended key usage.", "verification_failed", "provide_code_signing_certificate")
	case errors.Is(err, errPublisherCertificateExpired):
		writeAPIError(w, http.StatusBadRequest, "certificate_expired", "Publisher certificate is expired.", "verification_failed", "renew_publisher_certificate")
	case errors.Is(err, errPublisherCertificateNotYetValid):
		writeAPIError(w, http.StatusBadRequest, "certificate_not_yet_valid", "Publisher certificate is not yet valid.", "verification_failed", "check_certificate_validity")
	case errors.Is(err, errPublisherCertificateChain):
		writeAPIError(w, http.StatusBadRequest, "invalid_certificate_chain", "Publisher certificate chain could not be verified.", "verification_failed", "provide_trusted_chain")
	case errors.Is(err, errPublisherCertificateCA):
		writeAPIError(w, http.StatusBadRequest, "invalid_certificate_ca", "Publisher certificate CA constraints are invalid.", "verification_failed", "provide_valid_certificate")
	case errors.Is(err, errInvalidPublisherCertificate):
		writeAPIError(w, http.StatusBadRequest, "invalid_certificate", "Publisher certificate material is malformed.", "invalid_ref", "")
	case errors.Is(err, errInvalidPublisherKey):
		writeAPIError(w, http.StatusBadRequest, "invalid_public_key", "Publisher public key material is invalid.", "invalid_ref", "")
	case errors.Is(err, errInvalidPublisherTrustRequest):
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "Publisher trust request is invalid.", "invalid_ref", "")
	case errors.Is(err, errPublisherTrustNotFound):
		writeAPIError(w, http.StatusNotFound, "publisher_not_found", "Publisher trust record was not found.", "missing_ref", "approve_publisher")
	case errors.Is(err, errPublisherTrustRevoked):
		writeAPIError(w, http.StatusForbidden, "publisher_revoked", "Publisher trust record is revoked.", "policy_denied", "approve_replacement_publisher")
	case errors.Is(err, errPublisherTrustDisabled):
		writeAPIError(w, http.StatusForbidden, "publisher_disabled", "Publisher trust record is disabled.", "policy_denied", "approve_replacement_publisher")
	case errors.Is(err, errPublisherCertificateUntrusted):
		writeAPIError(w, http.StatusForbidden, "certificate_untrusted", "Presented certificate does not match an approved publisher.", "policy_denied", "approve_publisher_certificate")
	case errors.Is(err, errPublisherSignatureInvalid):
		writeAPIError(w, http.StatusForbidden, "signature_invalid", "Publisher signature verification failed.", "verification_failed", "check_signature_and_payload")
	case errors.Is(err, errLocked):
		writeAPIError(w, http.StatusServiceUnavailable, "locked", "Secrets Broker local store is locked.", "locked", "unlock_broker")
	case errors.Is(err, errIntegrityViolation), errors.Is(err, errRollbackDetected):
		writeAPIError(w, http.StatusConflict, "integrity_violation", "Local store integrity verification failed.", "verification_failed", "inspect_store_integrity")
	default:
		writeAPIError(w, http.StatusServiceUnavailable, "publisher_trust_unavailable", "Publisher trust operation failed.", "degraded", "inspect_local_store")
	}
}

func registerPublisherTrustHandlers(mux *http.ServeMux, backend *localBackend, security localAPISecurity) {
	mux.HandleFunc("/v1/trust/publishers/approve", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST /v1/trust/publishers/approve.", "invalid_ref", "")
			return
		}
		if !security.require(w, r) {
			return
		}
		var req publisherTrustApproveRequest
		if err := decodeSecretBearingJSON(w, r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		res, err := backend.approvePublisherTrust(req)
		if err != nil {
			writePublisherTrustAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/v1/trust/publishers", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use GET /v1/trust/publishers.", "invalid_ref", "")
			return
		}
		if !security.require(w, r) {
			return
		}
		res, err := backend.listPublisherTrust()
		if err != nil {
			writePublisherTrustAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/v1/trust/publishers/verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST /v1/trust/publishers/verify.", "invalid_ref", "")
			return
		}
		if !security.require(w, r) {
			return
		}
		var req publisherTrustVerifyRequest
		if err := decodeSecretBearingJSON(w, r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		res, err := backend.verifyPublisherTrust(req)
		if err != nil {
			writePublisherTrustAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/v1/trust/publishers/revoke", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST /v1/trust/publishers/revoke.", "invalid_ref", "")
			return
		}
		if !security.require(w, r) {
			return
		}
		var req publisherTrustRevokeRequest
		if err := decodeSecretBearingJSON(w, r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		res, err := backend.revokePublisherTrust(req)
		if err != nil {
			writePublisherTrustAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
}
