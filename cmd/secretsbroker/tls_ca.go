package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

const (
	tlsTrustPrefix             = "trust/tls/"
	tlsLocalCertNamespace      = "trust/tls/localcert"
	tlsRootCAKeyRef            = "trust/tls/localcert/root-ca-key"
	tlsRootCACertRef           = "trust/tls/localcert/root-ca-cert"
	tlsPKCS12SecretRef         = "trust/tls/localcert/pkcs12-password" // #nosec G101 -- this is a vault reference name, never a credential value.
	tlsLeafCertRef             = "trust/tls/localcert/leaf-cert"
	tlsLeafKeyRef              = "trust/tls/localcert/leaf-key"
	tlsRootCommonName          = "Service Lasso Local Vault Root CA"
	tlsRootValidityYears       = 10
	tlsDefaultLeafValidityDays = 90
	tlsMinLeafValidityDays     = 1
	tlsMaxLeafValidityDays     = 397
	tlsPKCS12PasswordBytes     = 32
	tlsCertificateClockSkew    = 5 * time.Minute
)

var errInvalidTLSRequest = errors.New("invalid TLS certificate request")

type tlsRootCAResponse struct {
	RootCAPEM         string    `json:"root_ca_pem"`
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	Subject           string    `json:"subject"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
}

type tlsLeafIssueRequest struct {
	ServiceID         string   `json:"service_id"`
	Domains           []string `json:"domains"`
	IPs               []string `json:"ips"`
	ValidityDays      int      `json:"validity_days"`
	IncludePKCS12     bool     `json:"include_pkcs12"`
	IncludeClientAuth bool     `json:"include_client_auth"`
}

type tlsLeafIssueResponse struct {
	LeafCertPEM       string    `json:"leaf_cert_pem"`
	LeafKeyPEM        string    `json:"leaf_key_pem"`
	RootCAPEM         string    `json:"root_ca_pem"`
	SerialNumber      string    `json:"serial_number"`
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	Domains           []string  `json:"domains"`
	IPs               []string  `json:"ips"`
	PKCS12Base64      string    `json:"pkcs12_base64,omitempty"`
	PKCS12PasswordRef string    `json:"pkcs12_password_ref"`
}

type tlsRootCAMaterial struct {
	Key     *ecdsa.PrivateKey
	Cert    *x509.Certificate
	KeyPEM  []byte
	CertPEM []byte
}

func isProtectedCAKeyRef(ref string) bool {
	ref = strings.Trim(strings.TrimSpace(ref), "/")
	if !strings.HasPrefix(ref, tlsTrustPrefix) {
		return false
	}
	parts := strings.Split(ref, "/")
	return len(parts) >= 3 && parts[len(parts)-1] == "root-ca-key"
}

func validTLSInternalRef(ref string) bool {
	ref = strings.Trim(strings.TrimSpace(ref), "/")
	return strings.HasPrefix(ref, tlsTrustPrefix) && validSecretRef(ref)
}

func (b *localBackend) tlsCertificateNow() time.Time {
	now := time.Now().UTC()
	if b != nil && b.now != nil {
		candidate := b.now().UTC()
		if diff := candidate.Sub(now); diff > -24*time.Hour && diff < 24*time.Hour {
			return candidate
		}
	}
	return now
}

func (b *localBackend) tlsReadSecret(ref string) (string, bool, error) {
	if !validTLSInternalRef(ref) {
		return "", false, errInvalidRef
	}
	store, err := b.loadStore()
	if err != nil {
		return "", false, err
	}
	entry, ok := store.Secrets[ref]
	if !ok {
		return "", false, nil
	}
	value, err := b.decryptEntryInternal(ref, entry, store)
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func (b *localBackend) tlsWriteSecrets(updates map[string]string) error {
	if b.locked() {
		return errLocked
	}
	if len(updates) == 0 {
		return nil
	}
	b.storeMutationMu.Lock()
	defer b.storeMutationMu.Unlock()
	store, err := b.loadStore()
	if err != nil {
		return err
	}
	now := b.now()
	if store.KeyID == "" {
		store.KeyID = masterKeyID(b.masterKey)
	}
	if store.KeyVersion == "" {
		store.KeyVersion = masterKeyVersion
	}
	for ref, value := range updates {
		if !validTLSInternalRef(ref) {
			return errInvalidRef
		}
		metadata := SecretMetadata{SourceID: "trust:tls", Version: now.Format(time.RFC3339Nano), CreatedAt: now, UpdatedAt: now}
		if existing, ok := store.Secrets[ref]; ok {
			if err := b.verifySecretEntry(ref, existing, store, true); err != nil {
				return err
			}
			metadata.CreatedAt = existing.Metadata.CreatedAt
		}
		entry, err := b.sealNewEntry(&store, ref, metadata, value)
		if err != nil {
			return err
		}
		store.Secrets[ref] = entry
	}
	store.UpdatedAt = now
	return b.saveStore(store)
}

func (b *localBackend) getTLSRootCA() (tlsRootCAResponse, error) {
	b.tlsCAMu.Lock()
	defer b.tlsCAMu.Unlock()
	root, _, err := b.ensureTLSRootCALocked()
	if err != nil {
		return tlsRootCAResponse{}, err
	}
	return tlsRootCAResponse{
		RootCAPEM:         string(root.CertPEM),
		SHA256Fingerprint: certificateSHA256Fingerprint(root.Cert),
		Subject:           root.Cert.Subject.String(),
		NotBefore:         root.Cert.NotBefore,
		NotAfter:          root.Cert.NotAfter,
	}, nil
}

func (b *localBackend) ensureTLSRootCALocked() (tlsRootCAMaterial, bool, error) {
	if b.locked() {
		return tlsRootCAMaterial{}, false, errLocked
	}
	keyValue, keyExists, err := b.tlsReadSecret(tlsRootCAKeyRef)
	if err != nil {
		return tlsRootCAMaterial{}, false, err
	}
	certValue, certExists, err := b.tlsReadSecret(tlsRootCACertRef)
	if err != nil {
		return tlsRootCAMaterial{}, false, err
	}
	if keyExists && certExists {
		material, err := parseTLSRootCAMaterial([]byte(keyValue), []byte(certValue))
		if err != nil {
			return tlsRootCAMaterial{}, false, err
		}
		return material, false, nil
	}
	now := b.tlsCertificateNow()
	var key *ecdsa.PrivateKey
	if keyExists {
		key, err = parseECPrivateKeyPEM([]byte(keyValue))
		if err != nil {
			return tlsRootCAMaterial{}, false, err
		}
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tlsRootCAMaterial{}, false, err
		}
	}
	certPEM, cert, err := buildTLSRootCACertificate(key, now)
	if err != nil {
		return tlsRootCAMaterial{}, false, err
	}
	keyPEM := encodeECPrivateKeyPEM(key)
	updates := map[string]string{tlsRootCACertRef: string(certPEM)}
	if !keyExists {
		updates[tlsRootCAKeyRef] = string(keyPEM)
	}
	if err := b.tlsWriteSecrets(updates); err != nil {
		return tlsRootCAMaterial{}, false, err
	}
	_ = b.audit("tls_root_ca_init", tlsRootCACertRef, "ready", "", "")
	return tlsRootCAMaterial{Key: key, Cert: cert, KeyPEM: keyPEM, CertPEM: certPEM}, true, nil
}

func parseTLSRootCAMaterial(keyPEM, certPEM []byte) (tlsRootCAMaterial, error) {
	key, err := parseECPrivateKeyPEM(keyPEM)
	if err != nil {
		return tlsRootCAMaterial{}, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return tlsRootCAMaterial{}, errors.New("TLS root CA certificate PEM is invalid")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return tlsRootCAMaterial{}, err
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return tlsRootCAMaterial{}, errors.New("TLS root CA certificate is not a signing CA")
	}
	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !key.PublicKey.Equal(publicKey) {
		return tlsRootCAMaterial{}, errors.New("TLS root CA key does not match certificate")
	}
	return tlsRootCAMaterial{Key: key, Cert: cert, KeyPEM: keyPEM, CertPEM: certPEM}, nil
}

func buildTLSRootCACertificate(key *ecdsa.PrivateKey, now time.Time) ([]byte, *x509.Certificate, error) {
	serial, err := randomPositiveSerial()
	if err != nil {
		return nil, nil, err
	}
	subjectKeyID, err := subjectKeyIDForPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: tlsRootCommonName},
		NotBefore:             now.Add(-tlsCertificateClockSkew).UTC(),
		NotAfter:              now.AddDate(tlsRootValidityYears, 0, 0).UTC(),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          subjectKeyID,
		AuthorityKeyId:        subjectKeyID,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert, nil
}

func (b *localBackend) issueTLSLeaf(req tlsLeafIssueRequest) (tlsLeafIssueResponse, error) {
	b.tlsCAMu.Lock()
	defer b.tlsCAMu.Unlock()
	if b.locked() {
		return tlsLeafIssueResponse{}, errLocked
	}
	domains, ips, err := normalizeTLSSANs(req.Domains, req.IPs)
	if err != nil {
		return tlsLeafIssueResponse{}, err
	}
	validityDays := req.ValidityDays
	if validityDays == 0 {
		validityDays = tlsDefaultLeafValidityDays
	}
	if validityDays < tlsMinLeafValidityDays || validityDays > tlsMaxLeafValidityDays {
		return tlsLeafIssueResponse{}, fmt.Errorf("%w: validity_days must be between %d and %d", errInvalidTLSRequest, tlsMinLeafValidityDays, tlsMaxLeafValidityDays)
	}
	root, _, err := b.ensureTLSRootCALocked()
	if err != nil {
		return tlsLeafIssueResponse{}, err
	}
	now := b.tlsCertificateNow()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tlsLeafIssueResponse{}, err
	}
	leafCert, certPEM, err := buildTLSLeafCertificate(root, leafKey, req.ServiceID, domains, ips, validityDays, req.IncludeClientAuth, now)
	if err != nil {
		return tlsLeafIssueResponse{}, err
	}
	keyPEM, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return tlsLeafIssueResponse{}, err
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyPEM})
	_, leafExisted, err := b.tlsReadSecret(tlsLeafCertRef)
	if err != nil {
		return tlsLeafIssueResponse{}, err
	}
	updates := map[string]string{
		tlsRootCACertRef: string(root.CertPEM),
		tlsLeafCertRef:   string(certPEM),
		tlsLeafKeyRef:    string(leafKeyPEM),
	}
	response := tlsLeafIssueResponse{
		LeafCertPEM:       string(certPEM),
		LeafKeyPEM:        string(leafKeyPEM),
		RootCAPEM:         string(root.CertPEM),
		SerialNumber:      leafCert.SerialNumber.String(),
		SHA256Fingerprint: certificateSHA256Fingerprint(leafCert),
		NotBefore:         leafCert.NotBefore,
		NotAfter:          leafCert.NotAfter,
		Domains:           append([]string{}, domains...),
		IPs:               append([]string{}, ips...),
		PKCS12PasswordRef: tlsPKCS12SecretRef,
	}
	if req.IncludePKCS12 {
		password, exists, err := b.tlsReadSecret(tlsPKCS12SecretRef)
		if err != nil {
			return tlsLeafIssueResponse{}, err
		}
		if !exists || strings.TrimSpace(password) == "" {
			password, err = generateTLSPKCS12Password()
			if err != nil {
				return tlsLeafIssueResponse{}, err
			}
			updates[tlsPKCS12SecretRef] = password
			_ = b.audit("tls_pkcs12_password_init", tlsPKCS12SecretRef, "ready", req.ServiceID, "")
		}
		pfx, err := pkcs12.Modern.Encode(leafKey, leafCert, []*x509.Certificate{root.Cert}, password)
		if err != nil {
			return tlsLeafIssueResponse{}, err
		}
		response.PKCS12Base64 = base64.StdEncoding.EncodeToString(pfx)
	}
	if err := b.tlsWriteSecrets(updates); err != nil {
		return tlsLeafIssueResponse{}, err
	}
	operation := "tls_leaf_issuance"
	state := "issued"
	if leafExisted {
		operation = "tls_leaf_renewal"
		state = "renewed"
	}
	_ = b.writeAuditEvent(auditEvent{TS: b.now(), Operation: operation, Ref: tlsLeafCertRef, Outcome: "ready", State: state, ServiceID: strings.TrimSpace(req.ServiceID)})
	return response, nil
}

func buildTLSLeafCertificate(root tlsRootCAMaterial, leafKey *ecdsa.PrivateKey, serviceID string, domains, ips []string, validityDays int, includeClientAuth bool, now time.Time) (*x509.Certificate, []byte, error) {
	serial, err := randomPositiveSerial()
	if err != nil {
		return nil, nil, err
	}
	subjectKeyID, err := subjectKeyIDForPublicKey(&leafKey.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	commonName := ""
	if len(domains) > 0 {
		commonName = domains[0]
	} else if len(ips) > 0 {
		commonName = ips[0]
	} else {
		commonName = firstNonEmpty(strings.TrimSpace(serviceID), "service-lasso-local")
	}
	if len(commonName) > 64 {
		commonName = commonName[:64]
	}
	ipAddresses := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return nil, nil, fmt.Errorf("%w: invalid IP SAN %q", errInvalidTLSRequest, ip)
		}
		ipAddresses = append(ipAddresses, parsed)
	}
	extKeyUsage := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if includeClientAuth {
		extKeyUsage = append(extKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-tlsCertificateClockSkew).UTC(),
		NotAfter:              now.Add(time.Duration(validityDays) * 24 * time.Hour).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           extKeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              append([]string{}, domains...),
		IPAddresses:           ipAddresses,
		SubjectKeyId:          subjectKeyID,
		AuthorityKeyId:        append([]byte{}, root.Cert.SubjectKeyId...),
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root.Cert, &leafKey.PublicKey, root.Key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func normalizeTLSSANs(domains, ips []string) ([]string, []string, error) {
	if len(domains) == 0 && len(ips) == 0 {
		return []string{"localhost", "*.localhost"}, []string{"127.0.0.1", "::1"}, nil
	}
	normalizedDomains := make([]string, 0, len(domains))
	seenDomains := map[string]bool{}
	for _, domain := range domains {
		normalized, err := validateTLSDomain(domain)
		if err != nil {
			return nil, nil, err
		}
		if !seenDomains[normalized] {
			seenDomains[normalized] = true
			normalizedDomains = append(normalizedDomains, normalized)
		}
	}
	normalizedIPs := make([]string, 0, len(ips))
	seenIPs := map[string]bool{}
	for _, ip := range ips {
		normalized, err := validateTLSIP(ip)
		if err != nil {
			return nil, nil, err
		}
		if !seenIPs[normalized] {
			seenIPs[normalized] = true
			normalizedIPs = append(normalizedIPs, normalized)
		}
	}
	if len(normalizedDomains) == 0 && len(normalizedIPs) == 0 {
		return nil, nil, fmt.Errorf("%w: at least one DNS or IP SAN is required", errInvalidTLSRequest)
	}
	return normalizedDomains, normalizedIPs, nil
}

func validateTLSDomain(domain string) (string, error) {
	if domain == "" || len(domain) > 253 || strings.TrimSpace(domain) != domain {
		return "", fmt.Errorf("%w: invalid DNS SAN %q", errInvalidTLSRequest, domain)
	}
	for _, r := range domain {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ':' || r == '@' {
			return "", fmt.Errorf("%w: invalid DNS SAN %q", errInvalidTLSRequest, domain)
		}
	}
	lower := strings.ToLower(domain)
	if strings.Contains(lower, "*") {
		if !strings.HasPrefix(lower, "*.") || strings.Count(lower, "*") != 1 {
			return "", fmt.Errorf("%w: wildcard must be the left-most DNS label", errInvalidTLSRequest)
		}
		rest := strings.TrimPrefix(lower, "*.")
		if rest == "" || net.ParseIP(rest) != nil || validateTLSHostnameLabels(rest) != nil {
			return "", fmt.Errorf("%w: invalid wildcard DNS SAN %q", errInvalidTLSRequest, domain)
		}
		return lower, nil
	}
	if net.ParseIP(lower) != nil {
		return "", fmt.Errorf("%w: IP addresses must be supplied as IP SANs", errInvalidTLSRequest)
	}
	if err := validateTLSHostnameLabels(lower); err != nil {
		return "", fmt.Errorf("%w: invalid DNS SAN %q", errInvalidTLSRequest, domain)
	}
	return lower, nil
}

func validateTLSHostnameLabels(host string) error {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return errors.New("invalid hostname")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("invalid hostname label length")
		}
		for index, r := range label {
			valid := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-'
			if !valid {
				return errors.New("invalid hostname character")
			}
			if r == '-' && (index == 0 || index == len(label)-1) {
				return errors.New("invalid hostname hyphen")
			}
		}
	}
	return nil
}

func validateTLSIP(value string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return "", fmt.Errorf("%w: invalid IP SAN", errInvalidTLSRequest)
	}
	parsed := net.ParseIP(value)
	if parsed == nil {
		return "", fmt.Errorf("%w: invalid IP SAN %q", errInvalidTLSRequest, value)
	}
	return parsed.String(), nil
}

func randomPositiveSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if serial.Sign() <= 0 {
		serial = big.NewInt(1)
	}
	return serial, nil
}

func subjectKeyIDForPublicKey(publicKey any) ([]byte, error) {
	encoded, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(encoded)
	return append([]byte{}, sum[:20]...), nil
}

func parseECPrivateKeyPEM(keyPEM []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("TLS CA private key PEM is invalid")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("TLS CA private key is not ECDSA")
	}
	return key, nil
}

func encodeECPrivateKeyPEM(key *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func certificateSHA256Fingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func generateTLSPKCS12Password() (string, error) {
	buf := make([]byte, tlsPKCS12PasswordBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func registerTLSCAHandlers(mux *http.ServeMux, backend *localBackend, security localAPISecurity) {
	mux.HandleFunc("/v1/trust/tls/root-ca", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use GET /v1/trust/tls/root-ca.", "invalid_ref", "")
			return
		}
		if !security.require(w, r) {
			return
		}
		res, err := backend.getTLSRootCA()
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, res)
		case errors.Is(err, errLocked):
			writeAPIError(w, http.StatusServiceUnavailable, "locked", "Secrets Broker local store is locked.", "locked", "unlock_broker")
		default:
			writeAPIError(w, http.StatusServiceUnavailable, "tls_ca_unavailable", "TLS CA operation failed.", "degraded", "inspect_local_store")
		}
	})
	mux.HandleFunc("/v1/trust/tls/issue-leaf", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST /v1/trust/tls/issue-leaf.", "invalid_ref", "")
			return
		}
		if !security.require(w, r) {
			return
		}
		var req tlsLeafIssueRequest
		if err := decodeSecretBearingJSON(w, r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		res, err := backend.issueTLSLeaf(req)
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, res)
		case errors.Is(err, errInvalidTLSRequest):
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "TLS certificate request is invalid.", "invalid_ref", "")
		case errors.Is(err, errLocked):
			writeAPIError(w, http.StatusServiceUnavailable, "locked", "Secrets Broker local store is locked.", "locked", "unlock_broker")
		case errors.Is(err, errIntegrityViolation), errors.Is(err, errRollbackDetected):
			writeAPIError(w, http.StatusConflict, "integrity_violation", "Local store integrity verification failed.", "verification_failed", "inspect_store_integrity")
		default:
			writeAPIError(w, http.StatusServiceUnavailable, "tls_ca_unavailable", "TLS CA operation failed.", "degraded", "inspect_local_store")
		}
	})
}
