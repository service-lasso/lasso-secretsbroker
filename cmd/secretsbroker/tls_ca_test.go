package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestVaultTLSRootCAGenerationAndPersistenceAcrossReload(t *testing.T) {
	backend := testBackend(t)
	root, err := backend.getTLSRootCA()
	if err != nil {
		t.Fatal(err)
	}
	cert := parseCertificatePEM(t, root.RootCAPEM)
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Fatalf("root CA usage/constraints = %#v", cert)
	}
	if cert.Subject.CommonName != tlsRootCommonName {
		t.Fatalf("root CA subject = %q", cert.Subject.String())
	}
	if len(cert.SubjectKeyId) == 0 {
		t.Fatal("root CA subject key id missing")
	}
	if cert.PublicKeyAlgorithm != x509.ECDSA || !strings.Contains(cert.PublicKey.(*ecdsa.PublicKey).Curve.Params().Name, "P-256") {
		t.Fatalf("root CA key algorithm = %v", cert.PublicKeyAlgorithm)
	}
	if cert.NotAfter.Before(cert.NotBefore.AddDate(9, 0, 0)) || cert.NotAfter.After(cert.NotBefore.AddDate(11, 0, 0)) {
		t.Fatalf("root CA validity = %v..%v", cert.NotBefore, cert.NotAfter)
	}
	if root.Subject != cert.Subject.String() || root.SHA256Fingerprint != certificateSHA256Fingerprint(cert) {
		t.Fatalf("root CA response metadata mismatch: %#v", root)
	}
	if strings.Contains(root.RootCAPEM, "PRIVATE KEY") {
		t.Fatal("root CA response leaked private key")
	}
	rawStore, err := readFileBytes(backend.storePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawStore), "BEGIN EC PRIVATE KEY") || strings.Contains(string(rawStore), "PRIVATE KEY-----") {
		t.Fatalf("store contains plaintext private key: %s", string(rawStore))
	}

	reloaded := newLocalBackend(backend.storePath, backend.auditPath, backend.masterKey)
	reloaded.now = backend.now
	root2, err := reloaded.getTLSRootCA()
	if err != nil {
		t.Fatal(err)
	}
	if root2.RootCAPEM != root.RootCAPEM || root2.SHA256Fingerprint != root.SHA256Fingerprint {
		t.Fatal("root CA did not persist across store reload")
	}
	store, err := backend.loadStore()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Secrets[tlsRootCAKeyRef]; !ok {
		t.Fatalf("root CA key ref missing: %#v", store.Secrets)
	}
	if _, ok := store.Secrets[tlsRootCACertRef]; !ok {
		t.Fatalf("root CA cert ref missing: %#v", store.Secrets)
	}
	auditBytes, err := readFileBytes(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditBytes), "tls_root_ca_init") || strings.Contains(string(auditBytes), "BEGIN EC PRIVATE KEY") {
		t.Fatalf("root CA audit = %s", string(auditBytes))
	}
}

func TestVaultTLSLeafIssuanceVerifiesAndPKCS12MatchesStoredPassword(t *testing.T) {
	backend := testBackend(t)
	rootResp, err := backend.getTLSRootCA()
	if err != nil {
		t.Fatal(err)
	}
	rootCert := parseCertificatePEM(t, rootResp.RootCAPEM)
	leafResp, err := backend.issueTLSLeaf(tlsLeafIssueRequest{
		ServiceID:         "localcert",
		Domains:           []string{"local.test", "*.typerefinery.localhost"},
		IPs:               []string{"127.0.0.1", "::1"},
		ValidityDays:      90,
		IncludePKCS12:     true,
		IncludeClientAuth: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if leafResp.PKCS12Base64 == "" || leafResp.PKCS12PasswordRef != tlsPKCS12PasswordRef {
		t.Fatalf("leaf PKCS12 response = %#v", leafResp)
	}
	if strings.Contains(leafResp.RootCAPEM, "PRIVATE KEY") || strings.Contains(leafResp.LeafKeyPEM, "root-ca-key") {
		t.Fatal("leaf response leaked CA private key")
	}
	leafCert := parseCertificatePEM(t, leafResp.LeafCertPEM)
	if leafCert.IsCA || !leafCert.BasicConstraintsValid {
		t.Fatalf("leaf certificate CA constraints = %#v", leafCert.BasicConstraintsValid)
	}
	if !containsExtKeyUsage(leafCert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || !containsExtKeyUsage(leafCert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		t.Fatalf("leaf ext key usage = %#v", leafCert.ExtKeyUsage)
	}
	if leafResp.SerialNumber != leafCert.SerialNumber.String() || leafResp.SHA256Fingerprint != certificateSHA256Fingerprint(leafCert) {
		t.Fatalf("leaf response metadata mismatch: %#v", leafResp)
	}
	if !leafResp.NotAfter.Equal(leafCert.NotAfter) || !leafResp.NotBefore.Equal(leafCert.NotBefore) {
		t.Fatalf("leaf response validity mismatch: %#v", leafResp)
	}
	if validity := leafCert.NotAfter.Sub(leafCert.NotBefore); validity < 89*24*time.Hour || validity > 91*24*time.Hour {
		t.Fatalf("leaf validity = %v, want about 90 days", validity)
	}
	rootPool := x509.NewCertPool()
	rootPool.AddCert(rootCert)
	verifyAt := leafCert.NotBefore.Add(time.Hour)
	for _, dnsName := range []string{"local.test", "api.typerefinery.localhost"} {
		if _, err := leafCert.Verify(x509.VerifyOptions{DNSName: dnsName, Roots: rootPool, CurrentTime: verifyAt}); err != nil {
			t.Fatalf("leaf verify DNS %q failed: %v", dnsName, err)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		if _, err := leafCert.Verify(x509.VerifyOptions{DNSName: ip, Roots: rootPool, CurrentTime: verifyAt}); err != nil {
			t.Fatalf("leaf verify IP %q failed: %v", ip, err)
		}
	}

	password, exists, err := backend.tlsReadSecret(tlsPKCS12PasswordRef)
	if err != nil || !exists {
		t.Fatalf("PKCS12 password missing: exists=%v err=%v", exists, err)
	}
	if password == "" || password == "changeit" || strings.Contains(password, " ") {
		t.Fatalf("PKCS12 password is weak or invalid: %q", password)
	}
	decodedPassword, err := base64.RawURLEncoding.DecodeString(password)
	if err != nil || len(decodedPassword) != tlsPKCS12PasswordBytes {
		t.Fatalf("PKCS12 password is not 32-byte base64url: len=%d err=%v", len(decodedPassword), err)
	}
	pfx, err := base64.StdEncoding.DecodeString(leafResp.PKCS12Base64)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, pfxCert, caCerts, err := pkcs12.DecodeChain(pfx, password)
	if err != nil {
		t.Fatalf("PKCS12 decode with stored password failed: %v", err)
	}
	if pfxCert.Raw == nil || string(pfxCert.Raw) != string(leafCert.Raw) {
		t.Fatal("PKCS12 certificate does not match leaf certificate")
	}
	if len(caCerts) != 1 || string(caCerts[0].Raw) != string(rootCert.Raw) {
		t.Fatalf("PKCS12 CA chain mismatch: %#v", caCerts)
	}
	leafKey := parseTestECPrivateKeyPEM(t, leafResp.LeafKeyPEM)
	pfxKey, ok := privateKey.(*ecdsa.PrivateKey)
	if !ok || !pfxKey.PublicKey.Equal(&leafKey.PublicKey) {
		t.Fatal("PKCS12 private key does not match leaf key")
	}
	if _, _, _, err := pkcs12.DecodeChain(pfx, "changeit"); err == nil {
		t.Fatal("PKCS12 unexpectedly decrypted with changeit")
	}
	if _, _, _, err := pkcs12.DecodeChain(pfx, "wrong-password"); err == nil {
		t.Fatal("PKCS12 unexpectedly decrypted with wrong password")
	}
	store, err := backend.loadStore()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Secrets[tlsLeafCertRef]; !ok {
		t.Fatal("leaf certificate was not persisted")
	}
	if _, ok := store.Secrets[tlsLeafKeyRef]; !ok {
		t.Fatal("leaf key was not persisted")
	}
}

func TestVaultTLSLeafDefaultsSANsAndRenews(t *testing.T) {
	backend := testBackend(t)
	first, err := backend.issueTLSLeaf(tlsLeafIssueRequest{ServiceID: "localcert"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(first.Domains, ",") != "localhost,*.localhost" || strings.Join(first.IPs, ",") != "127.0.0.1,::1" {
		t.Fatalf("default SANs = domains=%#v ips=%#v", first.Domains, first.IPs)
	}
	leaf := parseCertificatePEM(t, first.LeafCertPEM)
	root := parseCertificatePEM(t, first.RootCAPEM)
	rootPool := x509.NewCertPool()
	rootPool.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "localhost", Roots: rootPool, CurrentTime: leaf.NotBefore.Add(time.Hour)}); err != nil {
		t.Fatalf("default localhost verify failed: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "app.localhost", Roots: rootPool, CurrentTime: leaf.NotBefore.Add(time.Hour)}); err != nil {
		t.Fatalf("default wildcard verify failed: %v", err)
	}
	second, err := backend.issueTLSLeaf(tlsLeafIssueRequest{ServiceID: "localcert", ValidityDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	if second.LeafCertPEM == first.LeafCertPEM {
		t.Fatal("renewal did not issue a new leaf certificate")
	}
	store, err := backend.loadStore()
	if err != nil {
		t.Fatal(err)
	}
	if store.Revisions[tlsLeafCertRef] < 2 || store.Secrets[tlsLeafCertRef].Revision < 2 {
		t.Fatalf("leaf renewal revision did not advance: %#v", store.Secrets[tlsLeafCertRef])
	}
	auditBytes, err := readFileBytes(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditBytes), "tls_leaf_issuance") || !strings.Contains(string(auditBytes), "tls_leaf_renewal") {
		t.Fatalf("leaf audit = %s", string(auditBytes))
	}
}

func TestVaultTLSRejectsInvalidSANsAndValidity(t *testing.T) {
	tests := []struct {
		name string
		req  tlsLeafIssueRequest
	}{
		{name: "control char", req: tlsLeafIssueRequest{Domains: []string{"bad\nname"}}},
		{name: "leading whitespace", req: tlsLeafIssueRequest{Domains: []string{" bad.local"}}},
		{name: "embedded whitespace", req: tlsLeafIssueRequest{Domains: []string{"bad name.local"}}},
		{name: "invalid label hyphen", req: tlsLeafIssueRequest{Domains: []string{"-bad.local"}}},
		{name: "invalid wildcard position", req: tlsLeafIssueRequest{Domains: []string{"foo.*.local"}}},
		{name: "empty domain entry", req: tlsLeafIssueRequest{Domains: []string{""}}},
		{name: "empty domain label", req: tlsLeafIssueRequest{Domains: []string{"a..local"}}},
		{name: "invalid ip", req: tlsLeafIssueRequest{IPs: []string{"999.1.1.1"}}},
		{name: "ip whitespace", req: tlsLeafIssueRequest{IPs: []string{"127.0.0.1 "}}},
		{name: "ip in domains", req: tlsLeafIssueRequest{Domains: []string{"127.0.0.1"}}},
		{name: "validity negative", req: tlsLeafIssueRequest{ValidityDays: -1}},
		{name: "validity too long", req: tlsLeafIssueRequest{ValidityDays: 398}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			backend := testBackend(t)
			res, err := backend.issueTLSLeaf(tc.req)
			if err == nil {
				t.Fatalf("invalid request succeeded: %#v", res)
			}
			if !errors.Is(err, errInvalidTLSRequest) {
				t.Fatalf("err = %v, want invalid TLS request", err)
			}
		})
	}
}

func TestHTTPTrustTLSEndpointsAndRootKeyAccessDenied(t *testing.T) {
	backend := testBackend(t)
	state := "ready"
	server := httptest.NewServer(newHandler(runtimeState{state: &state}, backend, localAPISecurity{token: "test-token"}))
	defer server.Close()

	unauthReq, err := http.NewRequest(http.MethodGet, server.URL+"/v1/trust/tls/root-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	unauthRes, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	unauthRes.Body.Close()
	if unauthRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated root-ca status = %d", unauthRes.StatusCode)
	}

	rootReq, err := http.NewRequest(http.MethodGet, server.URL+"/v1/trust/tls/root-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	rootReq.Header.Set("Authorization", "Bearer test-token")
	rootRes, err := http.DefaultClient.Do(rootReq)
	if err != nil {
		t.Fatal(err)
	}
	var rootPayload map[string]any
	if err := json.NewDecoder(rootRes.Body).Decode(&rootPayload); err != nil {
		rootRes.Body.Close()
		t.Fatal(err)
	}
	rootRes.Body.Close()
	if rootRes.StatusCode != http.StatusOK {
		t.Fatalf("root-ca status = %d payload=%#v", rootRes.StatusCode, rootPayload)
	}
	if _, leaked := rootPayload["root_ca_key"]; leaked {
		t.Fatalf("root-ca response exposed key field: %#v", rootPayload)
	}
	if _, ok := rootPayload["root_ca_pem"]; !ok {
		t.Fatalf("root-ca response missing root_ca_pem: %#v", rootPayload)
	}
	var rootResp tlsRootCAResponse
	rootBytes, _ := json.Marshal(rootPayload)
	if err := json.Unmarshal(rootBytes, &rootResp); err != nil {
		t.Fatal(err)
	}
	rootCert := parseCertificatePEM(t, rootResp.RootCAPEM)

	leafBody := []byte(`{"service_id":"localcert","domains":["local.test","*.typerefinery.localhost"],"ips":["127.0.0.1"],"validity_days":30,"include_pkcs12":true,"include_client_auth":true}`)
	leafRes, leafPayload := postJSON(t, server.URL+"/v1/trust/tls/issue-leaf", "test-token", leafBody)
	if leafRes.StatusCode != http.StatusOK {
		t.Fatalf("issue-leaf status=%d body=%s", leafRes.StatusCode, leafPayload)
	}
	var leafResp tlsLeafIssueResponse
	if err := json.Unmarshal(leafPayload, &leafResp); err != nil {
		t.Fatal(err)
	}
	leafCert := parseCertificatePEM(t, leafResp.LeafCertPEM)
	rootPool := x509.NewCertPool()
	rootPool.AddCert(rootCert)
	if _, err := leafCert.Verify(x509.VerifyOptions{DNSName: "api.typerefinery.localhost", Roots: rootPool, CurrentTime: leafCert.NotBefore.Add(time.Hour)}); err != nil {
		t.Fatalf("HTTP-issued leaf verify failed: %v", err)
	}
	if strings.Contains(string(leafPayload), "PRIVATE KEY-----") && strings.Contains(string(leafPayload), "root-ca-key") {
		t.Fatalf("issue-leaf response leaked root key material: %s", leafPayload)
	}

	unauthIssueRes, unauthIssuePayload := postJSON(t, server.URL+"/v1/trust/tls/issue-leaf", "", leafBody)
	if unauthIssueRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated issue-leaf status=%d body=%s", unauthIssueRes.StatusCode, unauthIssuePayload)
	}
	invalidRes, invalidPayload := postJSON(t, server.URL+"/v1/trust/tls/issue-leaf", "test-token", []byte(`{"service_id":"localcert","domains":["bad name"]}`))
	if invalidRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid issue-leaf status=%d body=%s", invalidRes.StatusCode, invalidPayload)
	}

	revealBody := []byte(`{"requestId":"req-root-key","serviceId":"@operator","ref":"` + tlsRootCAKeyRef + `","reason":"attempt","confirm":true}`)
	revealRes, revealPayload := postJSON(t, server.URL+"/v1/management/secrets/reveal", "test-token", revealBody)
	if revealRes.StatusCode != http.StatusForbidden || !strings.Contains(string(revealPayload), "access_denied") || strings.Contains(string(revealPayload), "BEGIN EC PRIVATE KEY") {
		t.Fatalf("protected reveal status=%d body=%s", revealRes.StatusCode, revealPayload)
	}

	kvReq, err := http.NewRequest(http.MethodGet, server.URL+"/v1/kv/data/"+tlsRootCAKeyRef, nil)
	if err != nil {
		t.Fatal(err)
	}
	kvReq.Header.Set("Authorization", "Bearer test-token")
	kvRes, err := http.DefaultClient.Do(kvReq)
	if err != nil {
		t.Fatal(err)
	}
	var kvPayload []byte
	kvPayload, err = readAllAndClose(kvRes.Body)
	if err != nil {
		t.Fatal(err)
	}
	if kvRes.StatusCode != http.StatusForbidden || !strings.Contains(string(kvPayload), "access_denied") {
		t.Fatalf("protected kv read status=%d body=%s", kvRes.StatusCode, kvPayload)
	}

	lease := testLaunchIdentityLease(t, backend, "@operator", []string{tlsRootCAKeyRef}, nil, []string{"resolve"}, "jti-root-key-deny")
	resolveBody := []byte(`{"requestId":"req-root-resolve","serviceId":"@operator","identityLease":` + mustLeaseJSON(t, lease) + `,"refs":["` + tlsRootCAKeyRef + `"]}`)
	resolveRes, resolvePayload := postJSON(t, server.URL+"/v1/resolve", "test-token", resolveBody)
	if resolveRes.StatusCode != http.StatusForbidden || !strings.Contains(string(resolvePayload), "access_denied") || strings.Contains(string(resolvePayload), "BEGIN EC PRIVATE KEY") {
		t.Fatalf("protected resolve status=%d body=%s", resolveRes.StatusCode, resolvePayload)
	}

	auditBytes, err := readFileBytes(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditBytes)
	if !strings.Contains(audit, "access_denied") || !strings.Contains(audit, "tls_root_ca_init") || !strings.Contains(audit, "tls_leaf_issuance") || strings.Contains(audit, "BEGIN EC PRIVATE KEY") {
		t.Fatalf("TLS audit = %s", audit)
	}
}

func parseCertificatePEM(t *testing.T, value string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(value))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func parseTestECPrivateKeyPEM(t *testing.T, value string) *ecdsa.PrivateKey {
	t.Helper()
	block, _ := pem.Decode([]byte(value))
	if block == nil {
		t.Fatalf("invalid private key PEM")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func containsExtKeyUsage(values []x509.ExtKeyUsage, want x509.ExtKeyUsage) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func readFileBytes(path string) ([]byte, error) {
	file, err := openValidatedRegularFile(path, maxLocalStoreBytes, true)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

func readAllAndClose(body io.ReadCloser) ([]byte, error) {
	defer body.Close()
	return io.ReadAll(body)
}
