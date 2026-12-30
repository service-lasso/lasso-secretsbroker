package main

import (
	"strings"
	"time"
)

// localStoreMigrationExecutor copies values inside the Broker process. Write and
// Verify use the encrypted local store only and never return secret material.
type localStoreMigrationExecutor struct {
	backend *localBackend
}

func (b *localBackend) registerLocalStoreMigrationExecutor() {
	if b == nil {
		return
	}
	executor := &localStoreMigrationExecutor{backend: b}
	b.registerProviderMigrationExecutor("local", executor)
	b.registerProviderMigrationExecutor("local-encrypted-store", executor)
}

func (e *localStoreMigrationExecutor) Write(req providerMigrationWriteRequest) providerMigrationExecutorResult {
	if e == nil || e.backend == nil {
		return providerMigrationExecutorResult{Outcome: "degraded"}
	}
	if e.backend.locked() {
		return providerMigrationExecutorResult{Outcome: "locked"}
	}
	ref := strings.TrimSpace(req.Ref)
	if !validSecretRef(ref) || req.Value == "" {
		return providerMigrationExecutorResult{Outcome: "invalid_ref"}
	}
	store, err := e.backend.loadStore()
	if err != nil {
		return providerMigrationExecutorResult{Outcome: "degraded"}
	}
	now := e.backend.now()
	if store.KeyID == "" {
		store.KeyID = masterKeyID(e.backend.masterKey)
	}
	if store.KeyVersion == "" {
		store.KeyVersion = masterKeyVersion
	}
	metadata := SecretMetadata{
		SourceID:  localStoreSource,
		Version:   now.Format(time.RFC3339Nano),
		CreatedAt: now,
		UpdatedAt: now,
	}
	if existing, ok := store.Secrets[ref]; ok {
		if err := e.backend.verifySecretEntry(ref, existing, store, true); err != nil {
			return providerMigrationExecutorResult{Outcome: "degraded"}
		}
		metadata.CreatedAt = existing.Metadata.CreatedAt
	}
	entry, err := e.backend.sealNewEntry(&store, ref, metadata, req.Value)
	if err != nil {
		return providerMigrationExecutorResult{Outcome: "degraded"}
	}
	store.Secrets[ref] = entry
	store.UpdatedAt = now
	if err := e.backend.saveStore(store); err != nil {
		return providerMigrationExecutorResult{Outcome: "degraded"}
	}
	return providerMigrationExecutorResult{Outcome: "applied"}
}

func (e *localStoreMigrationExecutor) Verify(req providerMigrationVerifyRequest) providerMigrationExecutorResult {
	if e == nil || e.backend == nil {
		return providerMigrationExecutorResult{Outcome: "degraded"}
	}
	store, err := e.backend.loadStore()
	if err != nil {
		return providerMigrationExecutorResult{Outcome: "degraded"}
	}
	ref := strings.TrimSpace(req.Ref)
	if isProtectedCAKeyRef(ref) {
		_ = e.backend.audit("provider_migration_verify", ref, "access_denied", "", "")
		return providerMigrationExecutorResult{Outcome: "verification_failed"}
	}
	entry, ok := store.Secrets[ref]
	if !ok {
		return providerMigrationExecutorResult{Outcome: "verification_failed"}
	}
	value, err := e.backend.decryptEntry(ref, entry, store)
	if err != nil {
		return providerMigrationExecutorResult{Outcome: "degraded"}
	}
	if value != req.ExpectedValue {
		return providerMigrationExecutorResult{Outcome: "verification_failed"}
	}
	return providerMigrationExecutorResult{Outcome: "verified"}
}
