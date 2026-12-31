package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var publisherTestSerial atomic.Int64

func nextPublisherTestSerial() *big.Int {
	return big.NewInt(publisherTestSerial.Add(1) + 1000)
}

type publisherTestCert struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	pemText string
	der     []byte
}

func newPublisherTestCA(t *testing.T, commonName string, notBefore, notAfter time.Time, parent *publisherTestCert) *publisherTestCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial := nextPublisherTestSerial()
	subjectKeyID, err := subjectKeyIDForPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Service Lasso Test"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          subjectKeyID,
		AuthorityKeyId:        subjectKeyID,
	}
	parentCert := template
	parentKey := key
	if parent != nil {
		parentCert = parent.cert
		parentKey = parent.key
		template.AuthorityKeyId = parent.cert.SubjectKeyId
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &publisherTestCert{
		cert:    cert,
		key:     key,
		pemText: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		der:     der,
	}
}

func newPublisherTestLeaf(t *testing.T, commonName string, notBefore, notAfter time.Time, eku []x509.ExtKeyUsage, parent *publisherTestCert, isCA bool) *publisherTestCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subjectKeyID, err := subjectKeyIDForPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          nextPublisherTestSerial(),
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Service Lasso Test"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              []string{"signer.test"},
		SubjectKeyId:          subjectKeyID,
		AuthorityKeyId:        parent.cert.SubjectKeyId,
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &publisherTestCert{
		cert:    cert,
		key:     key,
		pemText: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		der:     der,
	}
}

type publisherTestChain struct {
	root         *publisherTestCert
	intermediate *publisherTestCert
	leaf         *publisherTestCert
	now          time.Time
}

func newPublisherTestChain(t *testing.T, now time.Time, leafNotBefore, leafNotAfter time.Time, eku []x509.ExtKeyUsage) publisherTestChain {
	t.Helper()
	root := newPublisherTestCA(t, "Service Lasso Test Root CA", now.Add(-48*time.Hour), now.Add(365*24*time.Hour), nil)
	intermediate := newPublisherTestCA(t, "Service Lasso Test Intermediate CA", now.Add(-24*time.Hour), now.Add(180*24*time.Hour), root)
	leaf := newPublisherTestLeaf(t, "publisher-code-signer", leafNotBefore, leafNotAfter, eku, intermediate, false)
	return publisherTestChain{root: root, intermediate: intermediate, leaf: leaf, now: now}
}

func (c publisherTestChain) chainPEM() string {
	return c.intermediate.pemText + c.root.pemText
}

func (c publisherTestChain) chainDERBase64() string {
	return base64.StdEncoding.EncodeToString(append(append([]byte{}, c.intermediate.der...), c.root.der...))
}

func publisherTestBackendNow(t *testing.T) (*localBackend, time.Time) {
	t.Helper()
	backend := testBackend(t)
	now := time.Now().UTC().Truncate(time.Second)
	backend.now = func() time.Time { return now }
	return backend, now
}

func approvePublisherCert(t *testing.T, backend *localBackend, publisherID string, chain publisherTestChain) publisherTrustRecord {
	t.Helper()
	record, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID:    publisherID,
		DisplayName:    "Code Signer",
		CertKind:       publisherTrustCertKindX509,
		LeafCertPEM:    chain.leaf.pemText,
		ChainPEM:       chain.chainPEM(),
		ApprovedBy:     "@operator",
		ApprovalMethod: "test_approval",
		Scope:          &publisherTrustScope{Repos: []string{"service-lasso/example"}, ServiceIDs: []string{"release-signer"}},
	})
	if err != nil {
		t.Fatalf("approve publisher %s: %v", publisherID, err)
	}
	return record
}

func TestPublisherTrustApproveListVerifyX509ChainPEMAndDER(t *testing.T) {
	backend, now := publisherTestBackendNow(t)
	chain := newPublisherTestChain(t, now, now.Add(-time.Hour), now.Add(60*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	record := approvePublisherCert(t, backend, "acme-release", chain)
	if record.PublisherID != "acme-release" || record.CertKind != publisherTrustCertKindX509 || record.Status != publisherTrustStatusActive {
		t.Fatalf("approved record = %#v", record)
	}
	if record.SHA256Fingerprint != strings.ToLower(hex.EncodeToString(sha256Sum(chain.leaf.der))) {
		t.Fatalf("sha256 fingerprint = %q", record.SHA256Fingerprint)
	}
	spkiSum := sha256.Sum256(chain.leaf.cert.RawSubjectPublicKeyInfo)
	if record.SPKISHA256Fingerprint != hex.EncodeToString(spkiSum[:]) {
		t.Fatalf("spki fingerprint = %q", record.SPKISHA256Fingerprint)
	}
	if record.Subject == "" || record.Issuer == "" || record.SerialNumber == "" {
		t.Fatalf("certificate metadata incomplete: %#v", record)
	}
	if len(record.EKUOIDs) != 1 || record.EKUOIDs[0] != publisherTrustEKUCodeSigningOID {
		t.Fatalf("eku_oids = %#v", record.EKUOIDs)
	}
	if record.ExpiryStatus != publisherTrustExpiryValid || record.DaysUntilExpiry != 60 || record.ExpiresAt == nil {
		t.Fatalf("expiry metadata = %v %d %q", record.ExpiresAt, record.DaysUntilExpiry, record.ExpiryStatus)
	}
	if record.ApprovedAt.IsZero() || record.ApprovedBy != "@operator" || record.ApprovalMethod != "test_approval" {
		t.Fatalf("approval metadata = %#v", record)
	}
	if record.Scope == nil || len(record.Scope.Repos) != 1 || len(record.Scope.ServiceIDs) != 1 {
		t.Fatalf("scope metadata = %#v", record.Scope)
	}
	storedChain := parsePublisherCertificatesForTest(t, record.ChainPEM)
	if len(storedChain) != 2 {
		t.Fatalf("stored chain certificates = %d", len(storedChain))
	}
	if !strings.Contains(record.LeafCertPEM, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("normalized leaf PEM missing: %q", record.LeafCertPEM)
	}
	rawStore, err := readFileBytes(backend.storePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawStore), "BEGIN CERTIFICATE") {
		t.Fatal("store persisted plaintext certificate PEM instead of encrypted record")
	}

	list, err := backend.listPublisherTrust()
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Publishers) != 1 || list.Publishers[0].PublisherID != "acme-release" || list.Publishers[0].ExpiryStatus != publisherTrustExpiryValid {
		t.Fatalf("list = %#v", list)
	}

	verify, err := backend.verifyPublisherTrust(publisherTrustVerifyRequest{LeafCertPEM: chain.leaf.pemText})
	if err != nil {
		t.Fatal(err)
	}
	if !verify.Verified || verify.PublisherID != "acme-release" || verify.Outcome != "ready" {
		t.Fatalf("verify = %#v", verify)
	}

	derRecord, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID: "acme-der",
		CertKind:    publisherTrustCertKindX509,
		LeafCertPEM: base64.StdEncoding.EncodeToString(chain.leaf.der),
		ChainPEM:    chain.chainDERBase64(),
		ApprovedBy:  "@operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if derRecord.SHA256Fingerprint != record.SHA256Fingerprint || derRecord.SPKISHA256Fingerprint != record.SPKISHA256Fingerprint {
		t.Fatalf("DER import fingerprints differ: %#v vs %#v", derRecord, record)
	}
	if derRecord.LeafCertPEM != record.LeafCertPEM || derRecord.ChainPEM != record.ChainPEM {
		t.Fatalf("DER import did not normalize PEM: %#v", derRecord)
	}
}

func sha256Sum(value []byte) []byte {
	sum := sha256.Sum256(value)
	return sum[:]
}

func parsePublisherCertificatesForTest(t *testing.T, input string) []*x509.Certificate {
	t.Helper()
	certs, _, err := parsePublisherCertificates(input)
	if err != nil {
		t.Fatal(err)
	}
	return certs
}

func TestPublisherTrustExpiryStatuses(t *testing.T) {
	backend, now := publisherTestBackendNow(t)
	validChain := newPublisherTestChain(t, now, now.Add(-time.Hour), now.Add(60*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	approvePublisherCert(t, backend, "valid-publisher", validChain)

	expiringNow := now.Add(time.Hour)
	backend.now = func() time.Time { return expiringNow }
	expiringChain := newPublisherTestChain(t, expiringNow, expiringNow.Add(-time.Hour), expiringNow.Add(10*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	expiringRecord := approvePublisherCert(t, backend, "expiring-publisher", expiringChain)
	if expiringRecord.ExpiryStatus != publisherTrustExpiryExpiringSoon || expiringRecord.DaysUntilExpiry != 10 {
		t.Fatalf("expiring record = %#v", expiringRecord)
	}

	shortChain := newPublisherTestChain(t, expiringNow, expiringNow.Add(-time.Hour), expiringNow.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	shortRecord := approvePublisherCert(t, backend, "short-publisher", shortChain)
	if shortRecord.ExpiryStatus != publisherTrustExpiryExpiringSoon {
		t.Fatalf("short record expiry = %q", shortRecord.ExpiryStatus)
	}
	expiredNow := expiringNow.Add(2 * time.Hour)
	backend.now = func() time.Time { return expiredNow }
	list, err := backend.listPublisherTrust()
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]publisherTrustRecord{}
	for _, record := range list.Publishers {
		statuses[record.PublisherID] = record
	}
	if statuses["valid-publisher"].ExpiryStatus != publisherTrustExpiryValid {
		t.Fatalf("valid publisher expiry = %q", statuses["valid-publisher"].ExpiryStatus)
	}
	if statuses["expiring-publisher"].ExpiryStatus != publisherTrustExpiryExpiringSoon {
		t.Fatalf("expiring publisher expiry = %q", statuses["expiring-publisher"].ExpiryStatus)
	}
	short := statuses["short-publisher"]
	if short.ExpiryStatus != publisherTrustExpiryExpired || short.DaysUntilExpiry >= 0 {
		t.Fatalf("expired publisher expiry = %q days=%d", short.ExpiryStatus, short.DaysUntilExpiry)
	}
}

func TestPublisherTrustRejectsInvalidEKUs(t *testing.T) {
	backend, now := publisherTestBackendNow(t)
	tests := []struct {
		name string
		eku  []x509.ExtKeyUsage
	}{
		{name: "server auth only", eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{name: "client auth only", eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		{name: "missing eku", eku: nil},
	}
	for index, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			chain := newPublisherTestChain(t, now, now.Add(-time.Hour), now.Add(30*24*time.Hour), tc.eku)
			_, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
				PublisherID: fmt.Sprintf("bad-eku-%d", index),
				CertKind:    publisherTrustCertKindX509,
				LeafCertPEM: chain.leaf.pemText,
				ChainPEM:    chain.chainPEM(),
			})
			if !errors.Is(err, errPublisherCertificateEKU) {
				t.Fatalf("err = %v, want EKU error", err)
			}
		})
	}
}

func TestPublisherTrustRejectsExpiredAndNotYetValidCertificates(t *testing.T) {
	backend, now := publisherTestBackendNow(t)
	expiredChain := newPublisherTestChain(t, now, now.Add(-2*time.Hour), now.Add(-time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	if _, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID: "expired", CertKind: publisherTrustCertKindX509,
		LeafCertPEM: expiredChain.leaf.pemText, ChainPEM: expiredChain.chainPEM(),
	}); !errors.Is(err, errPublisherCertificateExpired) {
		t.Fatalf("expired err = %v", err)
	}
	futureChain := newPublisherTestChain(t, now, now.Add(time.Hour), now.Add(2*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	if _, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID: "future", CertKind: publisherTrustCertKindX509,
		LeafCertPEM: futureChain.leaf.pemText, ChainPEM: futureChain.chainPEM(),
	}); !errors.Is(err, errPublisherCertificateNotYetValid) {
		t.Fatalf("not yet valid err = %v", err)
	}
}

func TestPublisherTrustRejectsMalformedAndUntrustedChains(t *testing.T) {
	backend, now := publisherTestBackendNow(t)
	validChain := newPublisherTestChain(t, now, now.Add(-time.Hour), now.Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	for index, malformed := range []string{
		"not-a-certificate",
		"-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----",
		base64.StdEncoding.EncodeToString([]byte("not-der")),
	} {
		_, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
			PublisherID: fmt.Sprintf("malformed-%d", index),
			CertKind:    publisherTrustCertKindX509,
			LeafCertPEM: malformed,
			ChainPEM:    validChain.chainPEM(),
		})
		if !errors.Is(err, errInvalidPublisherCertificate) {
			t.Fatalf("malformed %d err = %v, want invalid certificate", index, err)
		}
	}
	if _, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID: "bad-der-chain",
		CertKind:    publisherTrustCertKindX509,
		LeafCertPEM: base64.StdEncoding.EncodeToString(validChain.leaf.der),
		ChainPEM:    base64.StdEncoding.EncodeToString([]byte("bad-der")),
	}); !errors.Is(err, errInvalidPublisherCertificate) {
		t.Fatalf("malformed DER chain err = %v", err)
	}

	otherRoot := newPublisherTestCA(t, "Untrusted Root CA", now.Add(-48*time.Hour), now.Add(365*24*time.Hour), nil)
	otherIntermediate := newPublisherTestCA(t, "Untrusted Intermediate CA", now.Add(-24*time.Hour), now.Add(180*24*time.Hour), otherRoot)
	if _, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID: "untrusted-chain",
		CertKind:    publisherTrustCertKindX509,
		LeafCertPEM: validChain.leaf.pemText,
		ChainPEM:    otherIntermediate.pemText + otherRoot.pemText,
	}); !errors.Is(err, errPublisherCertificateChain) {
		t.Fatalf("untrusted chain err = %v", err)
	}
	if _, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID: "wrong-root",
		CertKind:    publisherTrustCertKindX509,
		LeafCertPEM: validChain.leaf.pemText,
		ChainPEM:    validChain.intermediate.pemText + otherRoot.pemText,
	}); !errors.Is(err, errPublisherCertificateChain) {
		t.Fatalf("wrong root err = %v", err)
	}

	nonCA := newPublisherTestLeaf(t, "not-a-ca", now.Add(-time.Hour), now.Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, validChain.root, false)
	if _, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID: "non-ca-chain",
		CertKind:    publisherTrustCertKindX509,
		LeafCertPEM: validChain.leaf.pemText,
		ChainPEM:    nonCA.pemText,
	}); !errors.Is(err, errPublisherCertificateCA) {
		t.Fatalf("non-CA chain err = %v", err)
	}

	caLeaf := newPublisherTestLeaf(t, "ca-leaf", now.Add(-time.Hour), now.Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, validChain.root, true)
	if _, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID: "ca-leaf",
		CertKind:    publisherTrustCertKindX509,
		LeafCertPEM: caLeaf.pemText,
		ChainPEM:    validChain.root.pemText,
	}); !errors.Is(err, errPublisherCertificateCA) {
		t.Fatalf("CA leaf err = %v", err)
	}
}

func TestPublisherTrustEd25519CompatibilityAndTLSIsolation(t *testing.T) {
	backend, now := publisherTestBackendNow(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edRecord, err := backend.approvePublisherTrust(publisherTrustApproveRequest{
		PublisherID:     "ed25519-publisher",
		DisplayName:     "Ed25519 Publisher",
		CertKind:        publisherTrustCertKindEd25519,
		KeyID:           "key-2026",
		PublicKeyBase64: base64.StdEncoding.EncodeToString(publicKey),
		ApprovedBy:      "@operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if edRecord.CertKind != publisherTrustCertKindEd25519 || edRecord.PublicKeyBase64 != base64.StdEncoding.EncodeToString(publicKey) || edRecord.PublicKeyHex != hex.EncodeToString(publicKey) {
		t.Fatalf("ed25519 record = %#v", edRecord)
	}
	if edRecord.Fingerprint != hex.EncodeToString(sha256Sum(publicKey)) {
		t.Fatalf("ed25519 fingerprint = %q", edRecord.Fingerprint)
	}

	legacyRef := "trust/publishers/legacy-ed25519"
	legacyPayload, err := json.Marshal(map[string]any{
		"publisher_id":    "legacy-ed25519",
		"key_id":          "legacy-key",
		"public_key_hex":  hex.EncodeToString(publicKey),
		"fingerprint":     "",
		"approved_at":     now.Add(-time.Hour),
		"approved_by":     "@legacy",
		"approval_method": "legacy_import",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.writeSecret(writeSecretRequest{Ref: legacyRef, Value: string(legacyPayload)}); err != nil {
		t.Fatal(err)
	}
	rawLegacyRef := "trust/publishers/raw-legacy-ed25519"
	if _, err := backend.writeSecret(writeSecretRequest{Ref: rawLegacyRef, Value: base64.StdEncoding.EncodeToString(publicKey)}); err != nil {
		t.Fatal(err)
	}

	rootCA, err := backend.getTLSRootCA()
	if err != nil {
		t.Fatal(err)
	}
	if rootCA.RootCAPEM == "" {
		t.Fatal("TLS root CA missing")
	}
	leaf, err := backend.issueTLSLeaf(tlsLeafIssueRequest{ServiceID: "localcert", Domains: []string{"local.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(leaf.LeafCertPEM, "BEGIN CERTIFICATE") {
		t.Fatal("TLS leaf issuance failed")
	}

	list, err := backend.listPublisherTrust()
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Publishers) != 3 {
		t.Fatalf("publisher list count = %d: %#v", len(list.Publishers), list.Publishers)
	}
	found := map[string]publisherTrustRecord{}
	for _, record := range list.Publishers {
		found[record.PublisherID] = record
	}
	for _, id := range []string{"ed25519-publisher", "legacy-ed25519", "raw-legacy-ed25519"} {
		record, ok := found[id]
		if !ok {
			t.Fatalf("publisher %q missing from list", id)
		}
		if record.CertKind != publisherTrustCertKindEd25519 || record.Status != publisherTrustStatusActive || record.PublicKeyHex != hex.EncodeToString(publicKey) {
			t.Fatalf("publisher %q = %#v", id, record)
		}
		if record.Fingerprint != edRecord.Fingerprint {
			t.Fatalf("publisher %q fingerprint = %q", id, record.Fingerprint)
		}
	}
	root2, err := backend.getTLSRootCA()
	if err != nil {
		t.Fatal(err)
	}
	if root2.RootCAPEM != rootCA.RootCAPEM || root2.SHA256Fingerprint != rootCA.SHA256Fingerprint {
		t.Fatal("TLS root CA changed after publisher trust changes")
	}

	payload := []byte("release-artifact-digest")
	signature := ed25519.Sign(privateKey, payload)
	verify, err := backend.verifyPublisherTrust(publisherTrustVerifyRequest{
		PublisherID:     "ed25519-publisher",
		PayloadBase64:   base64.StdEncoding.EncodeToString(payload),
		SignatureBase64: base64.StdEncoding.EncodeToString(signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !verify.Verified || !verify.SignatureVerified || verify.PublisherID != "ed25519-publisher" {
		t.Fatalf("ed25519 verify = %#v", verify)
	}
	if _, err := backend.verifyPublisherTrust(publisherTrustVerifyRequest{
		PublisherID:     "ed25519-publisher",
		PayloadBase64:   base64.StdEncoding.EncodeToString([]byte("tampered")),
		SignatureBase64: base64.StdEncoding.EncodeToString(signature),
	}); !errors.Is(err, errPublisherSignatureInvalid) {
		t.Fatalf("bad ed25519 signature err = %v", err)
	}
}

func TestHTTPPublisherTrustEndpoints(t *testing.T) {
	backend, now := publisherTestBackendNow(t)
	chain := newPublisherTestChain(t, now, now.Add(-time.Hour), now.Add(45*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	state := "ready"
	server := httptest.NewServer(newHandler(runtimeState{state: &state}, backend, localAPISecurity{token: "test-token"}))
	defer server.Close()

	approveBody, err := json.Marshal(map[string]any{
		"publisher_id":    "http-publisher",
		"display_name":    "HTTP Publisher",
		"cert_kind":       "x509_code_signing",
		"leaf_cert_pem":   chain.leaf.pemText,
		"chain_pem":       chain.chainPEM(),
		"approved_by":     "@operator",
		"approval_method": "http_approval",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res, payload := postJSON(t, server.URL+"/v1/trust/publishers/approve", "", approveBody); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth approve status=%d body=%s", res.StatusCode, payload)
	}
	res, payload := postJSON(t, server.URL+"/v1/trust/publishers/approve", "test-token", approveBody)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", res.StatusCode, payload)
	}
	var approved publisherTrustRecord
	if err := json.Unmarshal(payload, &approved); err != nil {
		t.Fatal(err)
	}
	if approved.PublisherID != "http-publisher" || approved.ExpiryStatus != publisherTrustExpiryValid {
		t.Fatalf("approved = %#v", approved)
	}
	if strings.Contains(string(payload), "BEGIN PRIVATE KEY") || strings.Contains(string(payload), "@@") {
		t.Fatalf("approve response leaked unexpected material: %s", payload)
	}

	badEKUChain := newPublisherTestChain(t, now, now.Add(-time.Hour), now.Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	badEKUBody, _ := json.Marshal(map[string]any{
		"publisher_id":  "bad-eku",
		"cert_kind":     "x509_code_signing",
		"leaf_cert_pem": badEKUChain.leaf.pemText,
		"chain_pem":     badEKUChain.chainPEM(),
	})
	res, payload = postJSON(t, server.URL+"/v1/trust/publishers/approve", "test-token", badEKUBody)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(payload), "invalid_certificate_eku") {
		t.Fatalf("bad EKU status=%d body=%s", res.StatusCode, payload)
	}

	req, err := http.NewRequest(http.MethodGet, server.URL+"/v1/trust/publishers", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test-token")
	listRes, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var listPayload []byte
	listPayload, err = readAllAndClose(listRes.Body)
	if err != nil {
		t.Fatal(err)
	}
	if listRes.StatusCode != http.StatusOK {
		t.Fatalf("list status=%d body=%s", listRes.StatusCode, listPayload)
	}
	var listed publisherTrustListResponse
	if err := json.Unmarshal(listPayload, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Publishers) != 1 || listed.Publishers[0].PublisherID != "http-publisher" || listed.Publishers[0].ExpiryStatus != publisherTrustExpiryValid {
		t.Fatalf("listed = %#v", listed)
	}

	digest := sha256.Sum256([]byte("signed-release"))
	signature, err := ecdsa.SignASN1(rand.Reader, chain.leaf.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	verifyBody, _ := json.Marshal(map[string]any{
		"publisher_id":     "http-publisher",
		"leaf_cert_pem":    chain.leaf.pemText,
		"payload_base64":   base64.StdEncoding.EncodeToString([]byte("signed-release")),
		"signature_base64": base64.StdEncoding.EncodeToString(signature),
	})
	res, payload = postJSON(t, server.URL+"/v1/trust/publishers/verify", "test-token", verifyBody)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", res.StatusCode, payload)
	}
	var verified publisherTrustVerifyResponse
	if err := json.Unmarshal(payload, &verified); err != nil {
		t.Fatal(err)
	}
	if !verified.Verified || !verified.SignatureVerified || verified.PublisherID != "http-publisher" {
		t.Fatalf("verified = %#v", verified)
	}

	badSigBody, _ := json.Marshal(map[string]any{
		"leaf_cert_pem":    chain.leaf.pemText,
		"payload_base64":   base64.StdEncoding.EncodeToString([]byte("different-payload")),
		"signature_base64": base64.StdEncoding.EncodeToString(signature),
	})
	res, payload = postJSON(t, server.URL+"/v1/trust/publishers/verify", "test-token", badSigBody)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(payload), "signature_invalid") {
		t.Fatalf("bad signature status=%d body=%s", res.StatusCode, payload)
	}

	untrustedChain := newPublisherTestChain(t, now, now.Add(-time.Hour), now.Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	untrustedBody, _ := json.Marshal(map[string]any{"leaf_cert_pem": untrustedChain.leaf.pemText})
	res, payload = postJSON(t, server.URL+"/v1/trust/publishers/verify", "test-token", untrustedBody)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(payload), "certificate_untrusted") {
		t.Fatalf("untrusted verify status=%d body=%s", res.StatusCode, payload)
	}

	revokeBody, _ := json.Marshal(map[string]any{"publisher_id": "http-publisher", "reason": "key compromise", "revoked_by": "@operator"})
	if res, payload = postJSON(t, server.URL+"/v1/trust/publishers/revoke", "", revokeBody); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth revoke status=%d body=%s", res.StatusCode, payload)
	}
	res, payload = postJSON(t, server.URL+"/v1/trust/publishers/revoke", "test-token", revokeBody)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", res.StatusCode, payload)
	}
	var revoked publisherTrustRecord
	if err := json.Unmarshal(payload, &revoked); err != nil {
		t.Fatal(err)
	}
	if revoked.Status != publisherTrustStatusRevoked || revoked.RevokedAt == nil || revoked.RevocationReason != "key compromise" {
		t.Fatalf("revoked = %#v", revoked)
	}
	verifyAfterRevoke, _ := json.Marshal(map[string]any{"leaf_cert_pem": chain.leaf.pemText})
	res, payload = postJSON(t, server.URL+"/v1/trust/publishers/verify", "test-token", verifyAfterRevoke)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(payload), "publisher_revoked") {
		t.Fatalf("revoked verify status=%d body=%s", res.StatusCode, payload)
	}
	missingRevoke, _ := json.Marshal(map[string]any{"publisher_id": "missing-publisher"})
	res, payload = postJSON(t, server.URL+"/v1/trust/publishers/revoke", "test-token", missingRevoke)
	if res.StatusCode != http.StatusNotFound || !strings.Contains(string(payload), "publisher_not_found") {
		t.Fatalf("missing revoke status=%d body=%s", res.StatusCode, payload)
	}

	auditBytes, err := os.ReadFile(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditBytes)
	if !strings.Contains(audit, "publisher_trust_approve") || !strings.Contains(audit, "publisher_trust_revoke") || !strings.Contains(audit, "publisher_trust_verify") {
		t.Fatalf("publisher trust audit missing events: %s", audit)
	}
	if strings.Contains(audit, "BEGIN CERTIFICATE") || strings.Contains(audit, "BEGIN EC PRIVATE KEY") {
		t.Fatalf("publisher trust audit leaked certificate material: %s", audit)
	}
}
