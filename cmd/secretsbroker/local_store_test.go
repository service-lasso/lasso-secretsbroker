package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLocalBackendDecryptRejectsMalformedNonce(t *testing.T) {
	backend := testBackend(t)
	payload, err := backend.encrypt("original-secret")
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 11, 13, 24} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			invalid := payload
			invalid.Nonce = base64.StdEncoding.EncodeToString(make([]byte, size))
			value, err := backend.decrypt(invalid)
			if err == nil || value != "" {
				t.Fatalf("malformed nonce returned value %q and error %v", value, err)
			}
		})
	}
	value, err := backend.decrypt(payload)
	if err != nil || value != "original-secret" {
		t.Fatalf("valid original payload failed: %q, %v", value, err)
	}
}

func TestLocalBackendWriteSeparatesMetadataAndEncryptedPayload(t *testing.T) {
	backend := testBackend(t)
	res, err := backend.writeSecret(writeSecretRequest{Ref: "openclaw/anthropic/api_key", Value: "secret-value", Metadata: map[string]string{"sourceId": "local-test"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "ready" {
		t.Fatalf("outcome = %q", res.Outcome)
	}
	bytes, err := os.ReadFile(backend.storePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bytes), "secret-value") {
		t.Fatalf("store contains plaintext secret: %s", string(bytes))
	}
	var store localStoreFile
	if err := json.Unmarshal(bytes, &store); err != nil {
		t.Fatal(err)
	}
	entry := store.Secrets["openclaw/anthropic/api_key"]
	if entry.Metadata.SourceID != "local-test" {
		t.Fatalf("sourceId = %q", entry.Metadata.SourceID)
	}
	if entry.Payload.Ciphertext == "" || entry.Payload.Nonce == "" {
		t.Fatalf("encrypted payload missing: %#v", entry.Payload)
	}
	if entry.Payload.KeyID != masterKeyID("test-master-key") || entry.Payload.KeyVersion != masterKeyVersion {
		t.Fatalf("key metadata missing: %#v", entry.Payload)
	}
}

func TestConcurrentStoreMutationsPreserveEveryEncryptedWrite(t *testing.T) {
	backend := testBackend(t)
	const writes = 64
	start := make(chan struct{})
	errorsByWrite := make(chan error, writes)
	var group sync.WaitGroup
	for index := 0; index < writes; index++ {
		index := index
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			_, err := backend.writeSecret(writeSecretRequest{
				Ref:   fmt.Sprintf("services/concurrent/runtime/TOKEN_%02d", index),
				Value: fmt.Sprintf("concurrent-secret-%02d", index),
			})
			errorsByWrite <- err
		}()
	}
	close(start)
	group.Wait()
	close(errorsByWrite)
	for err := range errorsByWrite {
		if err != nil {
			t.Fatal(err)
		}
	}

	store, err := backend.loadStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(store.Secrets) != writes {
		t.Fatalf("secret count = %d, want %d", len(store.Secrets), writes)
	}
	for index := 0; index < writes; index++ {
		ref := fmt.Sprintf("services/concurrent/runtime/TOKEN_%02d", index)
		entry, exists := store.Secrets[ref]
		if !exists {
			t.Fatalf("missing concurrent write %q", ref)
		}
		value, err := backend.decrypt(entry.Payload)
		if err != nil || value != fmt.Sprintf("concurrent-secret-%02d", index) {
			t.Fatalf("concurrent write %q was not decryptable", ref)
		}
	}
}

func TestLocalBackendResolveBatchOutcomes(t *testing.T) {
	backend := testBackend(t)
	_, err := backend.writeSecret(writeSecretRequest{Ref: "openclaw/anthropic/api_key", Value: "secret-value"})
	if err != nil {
		t.Fatal(err)
	}

	res := backend.resolve(resolveRequest{RequestID: "req-1", ServiceID: "openclaw", Refs: []string{"openclaw/anthropic/api_key", "openclaw/missing", "bad ref"}})
	if len(res.Results) != 3 {
		t.Fatalf("results = %d", len(res.Results))
	}
	if res.Results[0].Outcome != "ready" || res.Results[0].Value != "secret-value" {
		t.Fatalf("ready result = %#v", res.Results[0])
	}
	if res.Results[1].Outcome != "missing_ref" || res.Results[1].Value != "" {
		t.Fatalf("missing result = %#v", res.Results[1])
	}
	if res.Results[2].Outcome != "invalid_ref" || res.Results[2].Value != "" {
		t.Fatalf("invalid result = %#v", res.Results[2])
	}

	auditBytes, err := os.ReadFile(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditBytes), "secret-value") {
		t.Fatalf("audit contains plaintext secret: %s", string(auditBytes))
	}
	for _, want := range []string{"ready", "missing_ref", "invalid_ref"} {
		if !strings.Contains(string(auditBytes), want) {
			t.Fatalf("audit missing %q: %s", want, string(auditBytes))
		}
	}
}

func TestGeneratedSecretCaptureEnforcesWritebackPolicyAndRedactsAudit(t *testing.T) {
	backend := testBackend(t)
	res, err := backend.captureGeneratedSecret(generatedSecretCaptureRequest{
		RequestID:         "req-writeback-1",
		Identity:          writebackIdentity{ServiceID: "api-service", ExpiresAt: "2026-05-07T00:05:00Z"},
		Policy:            writebackPolicy{AllowedNamespaces: []string{"services/api-service"}, AllowedOperations: []string{"create", "update", "rotate"}},
		Operation:         "create",
		Namespace:         "services/api-service",
		Ref:               "runtime/API_TOKEN",
		Value:             "generated-secret-value",
		RefreshRequired:   true,
		ReconnectRequired: true,
		InvalidateRefs:    []string{"services/api-service/runtime/API_TOKEN"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "ready" || res.Ref != "services/api-service/runtime/API_TOKEN" {
		t.Fatalf("capture response = %#v", res)
	}
	resolved := backend.resolve(resolveRequest{ServiceID: "api-service", Refs: []string{"services/api-service/runtime/API_TOKEN"}})
	if resolved.Results[0].Outcome != "ready" || resolved.Results[0].Value != "generated-secret-value" {
		t.Fatalf("resolved generated secret = %#v", resolved.Results[0])
	}
	auditBytes, err := os.ReadFile(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditBytes), "generated-secret-value") {
		t.Fatalf("audit contains plaintext generated secret: %s", string(auditBytes))
	}
	for _, want := range []string{"writeback_capture", "api-service", "ready"} {
		if !strings.Contains(string(auditBytes), want) {
			t.Fatalf("audit missing %q: %s", want, string(auditBytes))
		}
	}
}

func TestGeneratedSecretCaptureDistinctFailureOutcomes(t *testing.T) {
	tests := []struct {
		name        string
		backend     func(t *testing.T) *localBackend
		req         generatedSecretCaptureRequest
		wantErr     error
		wantOutcome string
	}{
		{
			name:        "policy denied",
			backend:     testBackend,
			req:         generatedSecretCaptureRequest{Identity: writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"}, Policy: writebackPolicy{AllowedNamespaces: []string{"other"}, AllowedOperations: []string{"create"}}, Operation: "create", Namespace: "services/api", Ref: "runtime/token", Value: "secret"},
			wantErr:     errPolicyDenied,
			wantOutcome: "policy_denied",
		},
		{
			name:        "expired identity",
			backend:     testBackend,
			req:         generatedSecretCaptureRequest{Identity: writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-06T23:59:00Z"}, Policy: writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"create"}}, Operation: "create", Namespace: "services/api", Ref: "runtime/token", Value: "secret"},
			wantErr:     errIdentityExpired,
			wantOutcome: "identity_expired",
		},
		{
			name:        "locked broker",
			backend:     func(t *testing.T) *localBackend { b := testBackend(t); b.masterKey = ""; return b },
			req:         generatedSecretCaptureRequest{Identity: writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"}, Policy: writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"create"}}, Operation: "create", Namespace: "services/api", Ref: "runtime/token", Value: "secret"},
			wantErr:     errLocked,
			wantOutcome: "locked",
		},
		{
			name:        "source auth required",
			backend:     testBackend,
			req:         generatedSecretCaptureRequest{Identity: writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"}, Policy: writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"create"}}, Operation: "create", Namespace: "services/api", Ref: "runtime/token", Value: "secret", SourceAuthRequired: true},
			wantErr:     errSourceAuthRequired,
			wantOutcome: "source_auth_required",
		},
		{
			name: "degraded backend",
			backend: func(t *testing.T) *localBackend {
				b := testBackend(t)
				if err := os.MkdirAll(b.storePath, 0o700); err != nil {
					t.Fatal(err)
				}
				return b
			},
			req:         generatedSecretCaptureRequest{Identity: writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"}, Policy: writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"create"}}, Operation: "create", Namespace: "services/api", Ref: "runtime/token", Value: "secret"},
			wantErr:     errBackendDegraded,
			wantOutcome: "degraded",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := tt.backend(t).captureGeneratedSecret(tt.req)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if res.Outcome != tt.wantOutcome {
				t.Fatalf("outcome = %q, want %q", res.Outcome, tt.wantOutcome)
			}
		})
	}
}

func TestGeneratedSecretCaptureIdentityFailuresStartScopedLockout(t *testing.T) {
	backend := testBackend(t)
	req := generatedSecretCaptureRequest{
		RequestID: "req-writeback-lockout",
		Identity:  writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-06T23:59:00Z"},
		Policy:    writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"create"}},
		Operation: "create",
		Namespace: "services/api",
		Ref:       "runtime/token",
		Value:     "generated-secret-value",
	}

	for i := 1; i <= localAPILockoutThreshold; i++ {
		res, err := backend.captureGeneratedSecret(req)
		if i < localAPILockoutThreshold {
			if !errors.Is(err, errIdentityExpired) || res.LockoutActive {
				t.Fatalf("attempt %d response = %#v err=%v", i, res, err)
			}
			continue
		}
		if !errors.Is(err, errLockoutActive) || res.Outcome != "lockout_active" || !res.LockoutActive || res.LockoutScope != "writeback:identity:create:api:services/api/runtime/token" || res.RetryAfterSeconds < 1 {
			t.Fatalf("lockout response = %#v err=%v", res, err)
		}
		if res.Metadata.SourceID != "" {
			t.Fatalf("lockout should not include generated secret metadata: %#v", res.Metadata)
		}
	}

	other, err := backend.captureGeneratedSecret(generatedSecretCaptureRequest{
		RequestID: "req-writeback-other",
		Identity:  writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"},
		Policy:    writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"create"}},
		Operation: "create",
		Namespace: "services/api",
		Ref:       "runtime/other",
		Value:     "other-generated-secret",
	})
	if err != nil || other.Outcome != "ready" {
		t.Fatalf("identity lockout should not block unrelated ref: %#v err=%v", other, err)
	}

	locked, err := backend.captureGeneratedSecret(generatedSecretCaptureRequest{
		RequestID: "req-writeback-valid-same-ref",
		Identity:  writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"},
		Policy:    writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"create"}},
		Operation: "create",
		Namespace: "services/api",
		Ref:       "runtime/token",
		Value:     "valid-secret-after-lockout",
	})
	if !errors.Is(err, errLockoutActive) || locked.Outcome != "lockout_active" || locked.Metadata.SourceID != "" {
		t.Fatalf("active identity lockout should block same writeback scope: %#v err=%v", locked, err)
	}

	auditBytes, err := os.ReadFile(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditBytes)
	if strings.Contains(audit, "generated-secret-value") || strings.Contains(audit, "valid-secret-after-lockout") {
		t.Fatalf("audit leaked generated secret material: %s", audit)
	}
	for _, want := range []string{"writeback_lockout", "lockout_active", "identity_expired"} {
		if !strings.Contains(audit, want) {
			t.Fatalf("audit missing %q: %s", want, audit)
		}
	}
}

func TestGeneratedSecretCaptureSourceAuthFailuresStartScopedLockout(t *testing.T) {
	backend := testBackend(t)
	req := generatedSecretCaptureRequest{
		RequestID:          "req-source-auth-lockout",
		Identity:           writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"},
		Policy:             writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"rotate"}},
		Operation:          "rotate",
		Namespace:          "services/api",
		Ref:                "runtime/token",
		Value:              "rotated-generated-secret",
		SourceAuthRequired: true,
	}

	for i := 1; i <= localAPILockoutThreshold; i++ {
		res, err := backend.captureGeneratedSecret(req)
		if i < localAPILockoutThreshold {
			if !errors.Is(err, errSourceAuthRequired) || res.Outcome != "source_auth_required" {
				t.Fatalf("attempt %d response = %#v err=%v", i, res, err)
			}
			continue
		}
		if !errors.Is(err, errLockoutActive) || res.LockoutScope != "writeback:source_auth:rotate:api:services/api/runtime/token" || !res.LockoutActive {
			t.Fatalf("source auth lockout response = %#v err=%v", res, err)
		}
	}

	other, err := backend.captureGeneratedSecret(generatedSecretCaptureRequest{
		RequestID: "req-source-auth-unrelated-operation",
		Identity:  writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"},
		Policy:    writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"create"}},
		Operation: "create",
		Namespace: "services/api",
		Ref:       "runtime/token",
		Value:     "create-secret-value",
	})
	if err != nil || other.Outcome != "ready" {
		t.Fatalf("source-auth lockout should not block unrelated operation: %#v err=%v", other, err)
	}
}

func TestGeneratedSecretCapturePolicyFailuresStartScopedLockout(t *testing.T) {
	backend := testBackend(t)
	now := time.Date(2026, 5, 7, 0, 0, 0, 0, time.UTC)
	backend.now = func() time.Time { return now }
	req := generatedSecretCaptureRequest{
		RequestID: "req-writeback-policy-lockout",
		Identity:  writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"},
		Policy:    writebackPolicy{AllowedNamespaces: []string{"services/other"}, AllowedOperations: []string{"update"}},
		Operation: "update",
		Namespace: "services/api",
		Ref:       "runtime/token",
		Value:     "policy-denied-generated-secret",
	}

	for i := 1; i <= localAPILockoutThreshold; i++ {
		res, err := backend.captureGeneratedSecret(req)
		if i < localAPILockoutThreshold {
			if !errors.Is(err, errPolicyDenied) || res.LockoutActive {
				t.Fatalf("attempt %d response = %#v err=%v", i, res, err)
			}
			continue
		}
		if !errors.Is(err, errLockoutActive) || res.Outcome != "lockout_active" || !res.LockoutActive || res.LockoutScope != "writeback:policy:update:api:services/api/runtime/token" || res.RetryAfterSeconds < 1 {
			t.Fatalf("policy lockout response = %#v err=%v", res, err)
		}
	}

	locked, err := backend.captureGeneratedSecret(generatedSecretCaptureRequest{
		RequestID: "req-writeback-policy-valid-same-ref",
		Identity:  writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:05:00Z"},
		Policy:    writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"update"}},
		Operation: "update",
		Namespace: "services/api",
		Ref:       "runtime/token",
		Value:     "valid-policy-secret-after-lockout",
	})
	if !errors.Is(err, errLockoutActive) || locked.Outcome != "lockout_active" || locked.Metadata.SourceID != "" {
		t.Fatalf("active policy lockout should block same writeback scope: %#v err=%v", locked, err)
	}

	now = now.Add(localAPILockoutCooldown + time.Second)
	applied, err := backend.captureGeneratedSecret(generatedSecretCaptureRequest{
		RequestID: "req-writeback-policy-after-cooldown",
		Identity:  writebackIdentity{ServiceID: "api", ExpiresAt: "2026-05-07T00:10:00Z"},
		Policy:    writebackPolicy{AllowedNamespaces: []string{"services/api"}, AllowedOperations: []string{"update"}},
		Operation: "update",
		Namespace: "services/api",
		Ref:       "runtime/token",
		Value:     "valid-policy-secret-after-cooldown",
	})
	if err != nil || applied.Outcome != "ready" {
		t.Fatalf("writeback after cooldown = %#v err=%v", applied, err)
	}

	auditBytes, err := os.ReadFile(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditBytes)
	if strings.Contains(audit, "policy-denied-generated-secret") || strings.Contains(audit, "valid-policy-secret-after-lockout") || strings.Contains(audit, "valid-policy-secret-after-cooldown") {
		t.Fatalf("audit leaked generated secret material: %s", audit)
	}
	for _, want := range []string{"writeback_lockout", "lockout_active", "policy_denied"} {
		if !strings.Contains(audit, want) {
			t.Fatalf("audit missing %q: %s", want, audit)
		}
	}
}

func TestLockedBackendResolveDoesNotRevealValues(t *testing.T) {
	backend := testBackend(t)
	_, err := backend.writeSecret(writeSecretRequest{Ref: "openclaw/anthropic/api_key", Value: "secret-value"})
	if err != nil {
		t.Fatal(err)
	}
	locked := newLocalBackend(backend.storePath, backend.auditPath, "")
	res := locked.resolve(resolveRequest{Refs: []string{"openclaw/anthropic/api_key"}})
	if res.Results[0].Outcome != "locked" {
		t.Fatalf("outcome = %#v", res.Results[0])
	}
	if res.Results[0].Value != "" {
		t.Fatalf("locked result leaked value")
	}
}

func TestAuditHashChainCanBeEnabledAndVerified(t *testing.T) {
	backend := testBackend(t)
	backend.auditHashChain = true
	if err := backend.audit("write", "services/api/runtime/API_TOKEN", "ready", "@operator", "req-chain-1"); err != nil {
		t.Fatal(err)
	}
	if err := backend.audit("resolve", "services/api/runtime/API_TOKEN", "ready", "api", "req-chain-2"); err != nil {
		t.Fatal(err)
	}

	exported, err := exportAuditEvents(backend.auditPath, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if exported.Outcome != "ready" || exported.Chain.Status != "verified" || exported.Chain.Verified != 2 || exported.Chain.Failed != 0 {
		t.Fatalf("chain verification = %#v", exported)
	}
	if exported.Events[0].PreviousHash != auditChainGenesisHash || exported.Events[0].EventHash == "" || exported.Events[0].ChainStatus != "verified" {
		t.Fatalf("first chained event = %#v", exported.Events[0])
	}
	if exported.Events[1].PreviousHash != exported.Events[0].EventHash || exported.Events[1].EventHash == "" || exported.Events[1].ChainStatus != "verified" {
		t.Fatalf("second chained event = %#v", exported.Events[1])
	}

	bytes, err := os.ReadFile(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(bytes), `"outcome":"ready"`, `"outcome":"degraded"`, 1)
	if err := os.WriteFile(backend.auditPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	tamperedExport, err := exportAuditEvents(backend.auditPath, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if tamperedExport.Outcome != "degraded" || tamperedExport.Chain.Status != "invalid" || tamperedExport.Chain.Failed == 0 {
		t.Fatalf("tampered chain verification = %#v", tamperedExport)
	}
}

func TestValidSecretRef(t *testing.T) {
	valid := []string{"openclaw/anthropic/api_key", "workspace-local/github/token"}
	invalid := []string{"", "/leading", "trailing/", "has space/ref", "a//b", "a/../b"}
	for _, ref := range valid {
		if !validSecretRef(ref) {
			t.Fatalf("expected valid ref %q", ref)
		}
	}
	for _, ref := range invalid {
		if validSecretRef(ref) {
			t.Fatalf("expected invalid ref %q", ref)
		}
	}
}

func testBackend(t *testing.T) *localBackend {
	t.Helper()
	dir := t.TempDir()
	backend := newLocalBackend(filepath.Join(dir, "store.json"), filepath.Join(dir, "audit.jsonl"), "test-master-key")
	fixed := time.Date(2026, 5, 7, 0, 0, 0, 0, time.UTC)
	backend.now = func() time.Time { return fixed }
	return backend
}

func TestLegacyV1EntryWithoutAADReadsCleanlyAndUpgradesOnWrite(t *testing.T) {
	backend := testBackend(t)
	ref := "legacy/service/value"
	legacyPayload, err := encryptWithMasterKey(backend.masterKey, "legacy-secret")
	if err != nil {
		t.Fatal(err)
	}
	if legacyPayload.AAD != "" {
		t.Fatalf("legacy fixture unexpectedly carries AAD: %#v", legacyPayload)
	}
	store, err := backend.loadStore()
	if err != nil {
		t.Fatal(err)
	}
	store.Version = 1
	store.Secrets[ref] = secretEntry{Ref: ref, Metadata: SecretMetadata{SourceID: "legacy", Version: "v1", CreatedAt: backend.now(), UpdatedAt: backend.now()}, Payload: legacyPayload}
	store.Revisions = nil
	if err := backend.saveStore(store); err != nil {
		t.Fatal(err)
	}

	resolved := backend.resolve(resolveRequest{Refs: []string{ref}})
	if len(resolved.Results) != 1 || resolved.Results[0].Outcome != "ready" || resolved.Results[0].Value != "legacy-secret" {
		t.Fatalf("legacy resolve = %#v", resolved.Results)
	}

	if _, err := backend.writeSecret(writeSecretRequest{Ref: ref, Value: "upgraded-secret"}); err != nil {
		t.Fatal(err)
	}
	reloaded, err := backend.loadStore()
	if err != nil {
		t.Fatal(err)
	}
	entry := reloaded.Secrets[ref]
	if entry.Revision != 1 || entry.Integrity == "" || entry.Payload.AAD != secretAADForRef(ref) {
		t.Fatalf("upgraded entry missing v2 integrity metadata: %#v", entry)
	}
	if reloaded.Revisions[ref] != 1 {
		t.Fatalf("revision state = %d, want 1", reloaded.Revisions[ref])
	}
	resolved = backend.resolve(resolveRequest{Refs: []string{ref}})
	if resolved.Results[0].Outcome != "ready" || resolved.Results[0].Value != "upgraded-secret" {
		t.Fatalf("upgraded resolve = %#v", resolved.Results[0])
	}
}

func TestLocalStoreRejectsSwappedCiphertextBetweenReferences(t *testing.T) {
	backend := testBackend(t)
	refA := "services/a/TOKEN"
	refB := "services/b/TOKEN"
	if _, err := backend.writeSecret(writeSecretRequest{Ref: refA, Value: "alpha-secret"}); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.writeSecret(writeSecretRequest{Ref: refB, Value: "beta-secret"}); err != nil {
		t.Fatal(err)
	}
	store, err := backend.loadStore()
	if err != nil {
		t.Fatal(err)
	}
	entryA := store.Secrets[refA]
	entryB := store.Secrets[refB]
	entryA.Payload, entryB.Payload = entryB.Payload, entryA.Payload
	store.Secrets[refA] = entryA
	store.Secrets[refB] = entryB
	if err := backend.saveStore(store); err != nil {
		t.Fatal(err)
	}
	if err := backend.verifyStoreDecryptable(store); !errors.Is(err, errIntegrityViolation) {
		t.Fatalf("swapped payload verify err = %v, want integrity violation", err)
	}
	resolved := backend.resolve(resolveRequest{Refs: []string{refA, refB}})
	for _, result := range resolved.Results {
		if result.Outcome != "degraded" || result.Value != "" {
			t.Fatalf("swapped resolve result = %#v", result)
		}
	}
	if _, err := backend.writeSecret(writeSecretRequest{Ref: refA, Value: "replacement"}); !errors.Is(err, errIntegrityViolation) {
		t.Fatalf("write over swapped entry err = %v, want integrity violation", err)
	}
}

func TestLocalStoreDetectsRollbackAndTampering(t *testing.T) {
	t.Run("rollback to older entry revision", func(t *testing.T) {
		backend := testBackend(t)
		ref := "services/rollback/TOKEN"
		if _, err := backend.writeSecret(writeSecretRequest{Ref: ref, Value: "v1"}); err != nil {
			t.Fatal(err)
		}
		first, err := backend.loadStore()
		if err != nil {
			t.Fatal(err)
		}
		oldEntry := first.Secrets[ref]
		if oldEntry.Revision != 1 {
			t.Fatalf("first revision = %d", oldEntry.Revision)
		}
		if _, err := backend.writeSecret(writeSecretRequest{Ref: ref, Value: "v2"}); err != nil {
			t.Fatal(err)
		}
		current, err := backend.loadStore()
		if err != nil {
			t.Fatal(err)
		}
		if current.Secrets[ref].Revision != 2 || current.Revisions[ref] != 2 {
			t.Fatalf("second revision state = %#v", current.Secrets[ref])
		}
		current.Secrets[ref] = oldEntry
		if err := backend.saveStore(current); err != nil {
			t.Fatal(err)
		}
		if err := backend.verifyStoreDecryptable(current); !errors.Is(err, errRollbackDetected) {
			t.Fatalf("rollback verify err = %v, want rollback detected", err)
		}
		resolved := backend.resolve(resolveRequest{Refs: []string{ref}})
		if resolved.Results[0].Outcome != "degraded" || resolved.Results[0].Value != "" {
			t.Fatalf("rollback resolve = %#v", resolved.Results[0])
		}
		if _, err := backend.writeSecret(writeSecretRequest{Ref: ref, Value: "v3"}); !errors.Is(err, errRollbackDetected) {
			t.Fatalf("write over rolled back entry err = %v, want rollback detected", err)
		}
	})

	for _, tamper := range []string{"revision", "integrity", "ciphertext", "metadata-version"} {
		t.Run("tamper "+tamper, func(t *testing.T) {
			backend := testBackend(t)
			ref := "services/tamper/TOKEN"
			if _, err := backend.writeSecret(writeSecretRequest{Ref: ref, Value: "original"}); err != nil {
				t.Fatal(err)
			}
			store, err := backend.loadStore()
			if err != nil {
				t.Fatal(err)
			}
			entry := store.Secrets[ref]
			switch tamper {
			case "revision":
				entry.Revision++
			case "integrity":
				entry.Integrity = "hmac-sha256:invalid"
			case "ciphertext":
				entry.Payload.Ciphertext = base64.StdEncoding.EncodeToString([]byte("tampered"))
			case "metadata-version":
				entry.Metadata.Version = "tampered"
			}
			store.Secrets[ref] = entry
			if err := backend.saveStore(store); err != nil {
				t.Fatal(err)
			}
			if err := backend.verifyStoreDecryptable(store); !errors.Is(err, errIntegrityViolation) {
				t.Fatalf("tamper %s verify err = %v, want integrity violation", tamper, err)
			}
			if _, err := backend.writeSecret(writeSecretRequest{Ref: ref, Value: "replacement"}); !errors.Is(err, errIntegrityViolation) {
				t.Fatalf("tamper %s write err = %v, want integrity violation", tamper, err)
			}
		})
	}
}

func TestProtectedCAKeyRefIsDeniedAcrossExternalReadPaths(t *testing.T) {
	backend := testBackend(t)
	for _, ref := range []string{tlsRootCAKeyRef, "trust/tls/other/root-ca-key"} {
		if _, err := backend.writeSecret(writeSecretRequest{Ref: ref, Value: "vault-internal-ca-key-material"}); err != nil {
			t.Fatal(err)
		}
		resolved := backend.resolve(resolveRequest{RequestID: "req-protected", ServiceID: "attacker", Refs: []string{ref}})
		if len(resolved.Results) != 1 || resolved.Results[0].Outcome != "policy_denied" || resolved.Results[0].Value != "" || resolved.Results[0].ReasonCode != "access_denied" {
			t.Fatalf("protected resolve %q = %#v", ref, resolved.Results)
		}
	}
	revealed, err := backend.revealManagedSecret(managedSecretActionRequest{RequestID: "req-protected-reveal", ServiceID: "@operator", Ref: tlsRootCAKeyRef, Reason: "test", Confirm: true})
	if !errors.Is(err, errAccessDenied) || revealed.Value != "" || revealed.Outcome != "policy_denied" {
		t.Fatalf("protected reveal = %#v err=%v", revealed, err)
	}
	if _, err := backend.readLocalKVData(tlsRootCAKeyRef, 0); !errors.Is(err, errAccessDenied) {
		t.Fatalf("protected kv read err = %v", err)
	}
	listed, err := backend.listManagedSecrets("", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range listed.Results {
		if isProtectedCAKeyRef(record.Ref) {
			t.Fatalf("protected key ref leaked in metadata list: %#v", record)
		}
	}
	searched, err := backend.listManagedSecrets("vault-internal-ca-key-material", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range searched.Results {
		if isProtectedCAKeyRef(record.Ref) {
			t.Fatalf("protected key ref leaked in value search: %#v", record)
		}
	}
	auditBytes, err := os.ReadFile(backend.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditBytes), "access_denied") || !strings.Contains(string(auditBytes), "root-ca-key") || strings.Contains(string(auditBytes), "vault-internal-ca-key-material") {
		t.Fatalf("protected access audit = %s", string(auditBytes))
	}
}
