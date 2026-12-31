package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	localStoreVersion            = 1
	localStoreSource             = "local"
	localStoreAADPrefix          = "secretsbroker:local:v2:"
	localStoreIntegrityDomain    = "service-lasso:local-store:integrity:v2:"
	maxSecretBearingRequestBytes = 1 << 20
	maxLocalStoreBytes           = 256 << 20
)

var (
	errLocked             = errors.New("secrets broker store is locked")
	errMissingRef         = errors.New("secret ref was not found")
	errInvalidRef         = errors.New("invalid secret ref")
	errPolicyDenied       = errors.New("write-back policy denied")
	errLockoutActive      = errors.New("lockout active")
	errIdentityExpired    = errors.New("launch identity expired")
	errIdentityInvalid    = errors.New("launch identity invalid")
	errIdentityReplayed   = errors.New("launch identity replayed")
	errSourceAuthRequired = errors.New("source authentication required")
	errBackendDegraded    = errors.New("backend degraded")
	errRotationConflict   = errors.New("rotation version conflict")
	errIntegrityViolation = errors.New("secret integrity verification failed")
	errRollbackDetected   = errors.New("secret revision rollback detected")
	errAccessDenied       = errors.New("access denied: vault-internal CA private key")
)

type localBackend struct {
	ramFiles                 *ramFileStore
	storePath                string
	auditPath                string
	eventPath                string
	wrapperPath              string
	backupRoot               string
	masterKey                string
	auditHashChain           bool
	sources                  sourceConfigFile
	now                      func() time.Time
	lockouts                 *lockoutStore
	localAPILockouts         *lockoutStore
	campaigns                map[string]bulkCampaignResponse
	telemetry                *telemetryRequestRecorder
	launchIdentitySigningKey string
	launchIdentityIssuer     string
	production               bool
	launchLeaseMu            sync.Mutex
	seenLaunchLeaseJTI       map[string]time.Time
	decommissionMu           sync.Mutex
	rotationMu               sync.Mutex
	bulkCampaignMu           sync.Mutex
	providerMigrationMu      sync.Mutex
	providerExecutorMu       sync.RWMutex
	providerExecutors        map[string]providerMigrationExecutor
	sourcesPath              string
	sourcesMu                sync.Mutex
	wrapperProvider          keyWrapperProvider
	wrapperContextOverride   *wrapperContext
	eventMu                  sync.RWMutex
	storeMutationMu          sync.Mutex
	lifecycleMu              sync.Mutex
	managementMu             sync.Mutex
	tlsCAMu                  sync.Mutex
	publisherTrustMu         sync.Mutex
}

func (b *localBackend) launchLeaseSigningKey(apiToken string) string {
	if b != nil && b.production {
		return strings.TrimSpace(b.launchIdentitySigningKey)
	}
	if b == nil {
		return strings.TrimSpace(apiToken)
	}
	return firstNonEmpty(b.launchIdentitySigningKey, apiToken)
}

type localStoreFile struct {
	Version       int                                   `json:"version"`
	ServiceID     string                                `json:"serviceId"`
	VaultID       string                                `json:"vaultId,omitempty"`
	KeyID         string                                `json:"keyId,omitempty"`
	KeyVersion    string                                `json:"keyVersion,omitempty"`
	RootIdentity  *vaultRootIdentityMetadata            `json:"rootIdentity,omitempty"`
	CreatedAt     time.Time                             `json:"createdAt"`
	UpdatedAt     time.Time                             `json:"updatedAt"`
	Secrets       map[string]secretEntry                `json:"secrets"`
	Tombstones    map[string]localSecretTombstone       `json:"tombstones,omitempty"`
	Revisions     map[string]uint64                     `json:"revisions,omitempty"`
	Rotations     map[string]rotationLedger             `json:"rotations,omitempty"`
	Migrations    map[string]providerMigrationOperation `json:"migrations,omitempty"`
	Campaigns     map[string]bulkCampaignResponse       `json:"campaigns,omitempty"`
	Recovery      *recoveryPolicyMetadata               `json:"recoveryPolicy,omitempty"`
	LifecycleOps  map[string]lifecycleOperationReceipt  `json:"lifecycleOperations,omitempty"`
	ManagementOps map[string]managedCreateReceipt       `json:"managementOperations,omitempty"`
}

type lifecycleOperationReceipt struct {
	Kind              string    `json:"kind"`
	OperationID       string    `json:"operationId"`
	BackupID          string    `json:"backupId,omitempty"`
	ExpectedKeyID     string    `json:"expectedKeyId,omitempty"`
	ExpectedStoreHash string    `json:"expectedStoreHash,omitempty"`
	OldKeyID          string    `json:"oldKeyId,omitempty"`
	NewKeyID          string    `json:"newKeyId,omitempty"`
	KeyVersion        string    `json:"keyVersion,omitempty"`
	SecretCount       int       `json:"secretCount"`
	AppliedAt         time.Time `json:"appliedAt"`
}

type secretEntry struct {
	Ref       string         `json:"ref"`
	Revision  uint64         `json:"revision,omitempty"`
	Integrity string         `json:"integrity,omitempty"`
	Metadata  SecretMetadata `json:"metadata"`
	Payload   secretPayload  `json:"payload"`
	KV        *kvSecretState `json:"kv,omitempty"`
}

type SecretMetadata struct {
	SourceID  string    `json:"sourceId"`
	Version   string    `json:"version"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type secretPayload struct {
	Alg        string `json:"alg"`
	KeyID      string `json:"keyId"`
	KeyVersion string `json:"keyVersion"`
	AAD        string `json:"aad,omitempty"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type writeSecretRequest struct {
	Ref      string            `json:"ref"`
	Value    string            `json:"value"`
	Metadata map[string]string `json:"metadata"`
}

type writeSecretResponse struct {
	ServiceID  string         `json:"serviceId"`
	APIVersion string         `json:"apiVersion"`
	Ref        string         `json:"ref"`
	Outcome    string         `json:"outcome"`
	Metadata   SecretMetadata `json:"metadata"`
}

type writebackPolicy struct {
	AllowedNamespaces []string `json:"allowedNamespaces"`
	AllowedOperations []string `json:"allowedOperations"`
}

type writebackIdentity struct {
	ServiceID string `json:"serviceId"`
	ExpiresAt string `json:"expiresAt"`
}

type launchIdentityLease struct {
	Issuer            string                  `json:"issuer"`
	ServiceID         string                  `json:"serviceId"`
	WorkspaceID       string                  `json:"workspaceId,omitempty"`
	AllowedRefs       []string                `json:"allowedRefs,omitempty"`
	AllowedNamespaces []string                `json:"allowedNamespaces,omitempty"`
	AllowedOperations []string                `json:"allowedOperations,omitempty"`
	IssuedAt          string                  `json:"issuedAt"`
	ExpiresAt         string                  `json:"expiresAt"`
	JTI               string                  `json:"jti"`
	Signature         string                  `json:"signature"`
	TransportBinding  *launchTransportBinding `json:"transportBinding,omitempty"`
}

type launchIdentityLeasePayload struct {
	Issuer            string                  `json:"issuer"`
	ServiceID         string                  `json:"serviceId"`
	WorkspaceID       string                  `json:"workspaceId,omitempty"`
	AllowedRefs       []string                `json:"allowedRefs,omitempty"`
	AllowedNamespaces []string                `json:"allowedNamespaces,omitempty"`
	AllowedOperations []string                `json:"allowedOperations,omitempty"`
	IssuedAt          string                  `json:"issuedAt"`
	ExpiresAt         string                  `json:"expiresAt"`
	JTI               string                  `json:"jti"`
	TransportBinding  *launchTransportBinding `json:"transportBinding,omitempty"`
}

type launchTransportBinding struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
}

type generatedSecretCaptureRequest struct {
	RequestID          string                `json:"requestId"`
	Identity           writebackIdentity     `json:"identity"`
	IdentityLease      *launchIdentityLease  `json:"identityLease,omitempty"`
	Policy             writebackPolicy       `json:"policy"`
	Secrets            *serviceSecretsPolicy `json:"secrets,omitempty"`
	Operation          string                `json:"operation"`
	Namespace          string                `json:"namespace"`
	Ref                string                `json:"ref"`
	Value              string                `json:"value"`
	Metadata           map[string]string     `json:"metadata"`
	RefreshRequired    bool                  `json:"refreshRequired"`
	ReconnectRequired  bool                  `json:"reconnectRequired"`
	InvalidateRefs     []string              `json:"invalidateRefs"`
	SourceAuthRequired bool                  `json:"sourceAuthRequired"`
}

type generatedSecretCaptureResponse struct {
	ServiceID         string         `json:"serviceId"`
	APIVersion        string         `json:"apiVersion"`
	RequestID         string         `json:"requestId,omitempty"`
	OwnerServiceID    string         `json:"ownerServiceId"`
	Operation         string         `json:"operation"`
	Namespace         string         `json:"namespace"`
	Ref               string         `json:"ref"`
	Outcome           string         `json:"outcome"`
	RefreshRequired   bool           `json:"refreshRequired"`
	ReconnectRequired bool           `json:"reconnectRequired"`
	InvalidatedRefs   []string       `json:"invalidatedRefs"`
	Metadata          SecretMetadata `json:"metadata,omitempty"`
	LockoutActive     bool           `json:"lockoutActive,omitempty"`
	LockoutScope      string         `json:"lockoutScope,omitempty"`
	RetryAfterSeconds int            `json:"retryAfterSeconds,omitempty"`
}

type resolveRequest struct {
	RequestID     string                `json:"requestId"`
	WorkspaceID   string                `json:"workspaceId"`
	ServiceID     string                `json:"serviceId"`
	IdentityLease *launchIdentityLease  `json:"identityLease,omitempty"`
	Purpose       string                `json:"purpose"`
	Secrets       *serviceSecretsPolicy `json:"secrets,omitempty"`
	Refs          []string              `json:"refs"`
}

type resolveResponse struct {
	ServiceID  string          `json:"serviceId"`
	APIVersion string          `json:"apiVersion"`
	RequestID  string          `json:"requestId,omitempty"`
	Results    []resolveResult `json:"results"`
}

type resolveResult struct {
	Ref          string          `json:"ref"`
	Outcome      string          `json:"outcome"`
	Value        string          `json:"value,omitempty"`
	Metadata     *SecretMetadata `json:"metadata,omitempty"`
	Message      string          `json:"message,omitempty"`
	PolicyResult string          `json:"policyResult,omitempty"`
	NextAction   string          `json:"nextAction,omitempty"`
	ReasonCode   string          `json:"reasonCode,omitempty"`
}

type auditEvent struct {
	TS           time.Time `json:"ts"`
	RequestID    string    `json:"requestId,omitempty"`
	Operation    string    `json:"operation"`
	ServiceID    string    `json:"serviceId,omitempty"`
	ActorKind    string    `json:"actorKind"`
	Ref          string    `json:"ref,omitempty"`
	RefHash      string    `json:"refHash,omitempty"`
	ProviderID   string    `json:"providerId,omitempty"`
	SourceID     string    `json:"sourceId,omitempty"`
	PolicyID     string    `json:"policyId,omitempty"`
	KeyID        string    `json:"keyId,omitempty"`
	Outcome      string    `json:"outcome"`
	ReasonCode   string    `json:"reasonCode"`
	State        string    `json:"state,omitempty"`
	AuditStatus  string    `json:"auditStatus"`
	PreviousHash string    `json:"previousHash,omitempty"`
	EventHash    string    `json:"eventHash,omitempty"`
	ChainStatus  string    `json:"chainStatus,omitempty"`
}

func newLocalBackend(storePath, auditPath, masterKey string) *localBackend {
	stateRoot := filepath.Dir(storePath)
	backend := &localBackend{storePath: storePath, auditPath: auditPath, eventPath: defaultEventsPath(auditPath), wrapperPath: filepath.Join(stateRoot, "secretsbroker-wrapper.json"), backupRoot: filepath.Join(stateRoot, "backups"), masterKey: masterKey, now: func() time.Time { return time.Now().UTC() }, campaigns: map[string]bulkCampaignResponse{}, telemetry: newTelemetryRequestRecorder(50), launchIdentityIssuer: "service-lasso-local-launcher", seenLaunchLeaseJTI: map[string]time.Time{}, providerExecutors: map[string]providerMigrationExecutor{}, sourcesPath: defaultSourcesPath(storePath)}
	backend.lockouts = newLockoutStore(func() time.Time {
		if backend.now == nil {
			return time.Now().UTC()
		}
		return backend.now()
	})
	backend.configureProviderMigrationExecutors()
	return backend
}

func defaultSourcesPath(storePath string) string {
	return filepath.Join(filepath.Dir(storePath), "sources.json")
}

func defaultStorePath() string { return filepath.Join("data", "secretsbroker-store.json") }
func defaultAuditPath() string { return filepath.Join("data", "secretsbroker-audit.jsonl") }
func defaultEventsPath(auditPath string) string {
	auditPath = strings.TrimSpace(auditPath)
	if auditPath == "" {
		return ""
	}
	if filepath.Clean(auditPath) == filepath.Clean(defaultAuditPath()) {
		return filepath.Join("data", "secretsbroker-events.jsonl")
	}
	ext := filepath.Ext(auditPath)
	if ext == "" {
		return auditPath + "-events"
	}
	return strings.TrimSuffix(auditPath, ext) + "-events" + ext
}

func (b *localBackend) locked() bool { return strings.TrimSpace(b.masterKey) == "" }

func validSecretRef(ref string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") || strings.Contains(ref, "..") {
		return false
	}
	if strings.ContainsAny(ref, " \t\r\n") {
		return false
	}
	parts := strings.Split(ref, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (b *localBackend) writeSecret(req writeSecretRequest) (writeSecretResponse, error) {
	ref := strings.TrimSpace(req.Ref)
	if !validSecretRef(ref) {
		_ = b.audit("write", ref, "invalid_ref", "", "")
		return writeSecretResponse{}, errInvalidRef
	}
	if b.locked() {
		_ = b.audit("write", ref, "locked", "", "")
		return writeSecretResponse{}, errLocked
	}
	b.storeMutationMu.Lock()
	defer b.storeMutationMu.Unlock()

	store, err := b.loadStore()
	if err != nil {
		return writeSecretResponse{}, err
	}
	now := b.now()
	if store.KeyID == "" {
		store.KeyID = masterKeyID(b.masterKey)
	}
	if store.KeyVersion == "" {
		store.KeyVersion = masterKeyVersion
	}
	version := now.Format(time.RFC3339Nano)
	metadata := SecretMetadata{
		SourceID:  firstNonEmpty(req.Metadata["sourceId"], localStoreSource),
		Version:   version,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if existing, ok := store.Secrets[ref]; ok {
		metadata.CreatedAt = existing.Metadata.CreatedAt
	}
	if existing, ok := store.Secrets[ref]; ok {
		if err := b.verifySecretEntry(ref, existing, store, true); err != nil {
			return writeSecretResponse{}, err
		}
	}
	entry, err := b.sealNewEntry(&store, ref, metadata, req.Value)
	if err != nil {
		return writeSecretResponse{}, err
	}
	store.Secrets[ref] = entry
	store.UpdatedAt = now
	if err := b.saveStore(store); err != nil {
		return writeSecretResponse{}, err
	}
	_ = b.audit("write", ref, "ready", "", "")
	return writeSecretResponse{ServiceID: serviceID, APIVersion: apiVersion, Ref: ref, Outcome: "ready", Metadata: metadata}, nil
}

func normalizeWritebackOperation(operation string) string {
	operation = strings.TrimSpace(operation)
	if operation == "" {
		return "create"
	}
	return operation
}

func validWritebackOperation(operation string) bool {
	switch operation {
	case "create", "update", "rotate", "delete":
		return true
	default:
		return false
	}
}

func namespaceAllowed(namespace string, allowed []string) bool {
	for _, candidate := range allowed {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || candidate == namespace {
			return true
		}
	}
	return false
}

func operationAllowed(operation string, allowed []string) bool {
	for _, candidate := range allowed {
		if strings.TrimSpace(candidate) == operation {
			return true
		}
	}
	return false
}

func signLaunchIdentityLease(lease launchIdentityLease, key string) (launchIdentityLease, error) {
	input, err := launchIdentitySignatureInput(lease)
	if err != nil {
		return lease, err
	}
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write(input)
	lease.Signature = "hmac-sha256:" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return lease, nil
}

func launchIdentitySignatureInput(lease launchIdentityLease) ([]byte, error) {
	payload := launchIdentityLeasePayload{
		Issuer:            strings.TrimSpace(lease.Issuer),
		ServiceID:         strings.TrimSpace(lease.ServiceID),
		WorkspaceID:       strings.TrimSpace(lease.WorkspaceID),
		AllowedRefs:       safeList(lease.AllowedRefs),
		AllowedNamespaces: safeList(lease.AllowedNamespaces),
		AllowedOperations: safeList(lease.AllowedOperations),
		IssuedAt:          strings.TrimSpace(lease.IssuedAt),
		ExpiresAt:         strings.TrimSpace(lease.ExpiresAt),
		JTI:               strings.TrimSpace(lease.JTI),
		TransportBinding:  normalizeLaunchTransportBinding(lease.TransportBinding),
	}
	return json.Marshal(payload)
}

func (b *localBackend) authorizeWritebackLaunchLease(req *generatedSecretCaptureRequest, signingKey string, peer transportPeerIdentity) error {
	if req == nil {
		return errIdentityInvalid
	}
	operation := normalizeWritebackOperation(req.Operation)
	namespace := strings.Trim(strings.TrimSpace(req.Namespace), "/")
	ref := strings.Trim(strings.TrimSpace(req.Ref), "/")
	fullRef := strings.Trim(namespace+"/"+ref, "/")
	if err := b.verifyLaunchIdentityLease(req.IdentityLease, signingKey, strings.TrimSpace(req.Identity.ServiceID), "", operation, []string{fullRef}, []string{namespace}, peer); err != nil {
		_ = b.audit("launch_identity", fullRef, launchIdentityOutcome(err), strings.TrimSpace(req.Identity.ServiceID), req.RequestID)
		return err
	}
	req.Identity.ServiceID = strings.TrimSpace(req.IdentityLease.ServiceID)
	req.Identity.ExpiresAt = strings.TrimSpace(req.IdentityLease.ExpiresAt)
	if len(req.Policy.AllowedNamespaces) == 0 && len(req.IdentityLease.AllowedNamespaces) > 0 {
		req.Policy.AllowedNamespaces = safeList(req.IdentityLease.AllowedNamespaces)
	}
	if len(req.Policy.AllowedOperations) == 0 && len(req.IdentityLease.AllowedOperations) > 0 {
		req.Policy.AllowedOperations = safeList(req.IdentityLease.AllowedOperations)
	}
	_ = b.audit("launch_identity", fullRef, "allowed", req.Identity.ServiceID, req.RequestID)
	return nil
}

func (b *localBackend) authorizeResolveLaunchLease(req *resolveRequest, signingKey string, peer transportPeerIdentity) error {
	if req == nil {
		return errIdentityInvalid
	}
	if err := b.verifyLaunchIdentityLease(req.IdentityLease, signingKey, strings.TrimSpace(req.ServiceID), strings.TrimSpace(req.WorkspaceID), "resolve", req.Refs, nil, peer); err != nil {
		_ = b.audit("launch_identity", "", launchIdentityOutcome(err), strings.TrimSpace(req.ServiceID), req.RequestID)
		return err
	}
	req.ServiceID = strings.TrimSpace(req.IdentityLease.ServiceID)
	if strings.TrimSpace(req.WorkspaceID) == "" {
		req.WorkspaceID = strings.TrimSpace(req.IdentityLease.WorkspaceID)
	}
	if req.Secrets == nil && len(req.IdentityLease.AllowedRefs) > 0 {
		req.Secrets = &serviceSecretsPolicy{Resolve: safeList(req.IdentityLease.AllowedRefs)}
	}
	_ = b.audit("launch_identity", "", "allowed", req.ServiceID, req.RequestID)
	return nil
}

func (b *localBackend) verifyLaunchIdentityLease(lease *launchIdentityLease, signingKey, expectedServiceID, expectedWorkspaceID, operation string, refs, namespaces []string, peer transportPeerIdentity) error {
	if lease == nil || strings.TrimSpace(signingKey) == "" || strings.TrimSpace(lease.Signature) == "" || strings.TrimSpace(lease.ServiceID) == "" || strings.TrimSpace(lease.Issuer) == "" || strings.TrimSpace(lease.JTI) == "" {
		return errIdentityInvalid
	}
	binding := normalizeLaunchTransportBinding(lease.TransportBinding)
	if lease.TransportBinding != nil && binding == nil {
		return errIdentityInvalid
	}
	if strings.TrimSpace(lease.Issuer) != strings.TrimSpace(b.launchIdentityIssuer) {
		return errPolicyDenied
	}
	if b.production && binding == nil {
		return errPolicyDenied
	}
	if expectedServiceID != "" && strings.TrimSpace(lease.ServiceID) != expectedServiceID {
		return errPolicyDenied
	}
	if expectedWorkspaceID != "" && strings.TrimSpace(lease.WorkspaceID) != "" && strings.TrimSpace(lease.WorkspaceID) != expectedWorkspaceID {
		return errPolicyDenied
	}
	now := b.now()
	issuedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(lease.IssuedAt))
	if err != nil || issuedAt.After(now.Add(5*time.Minute)) {
		return errIdentityInvalid
	}
	expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(lease.ExpiresAt))
	if err != nil {
		return errIdentityInvalid
	}
	if !expiresAt.After(now) {
		return errIdentityExpired
	}
	if !launchLeaseOperationAllowed(operation, lease.AllowedOperations) {
		return errPolicyDenied
	}
	if !launchLeaseRefsAllowed(refs, namespaces, lease.AllowedRefs, lease.AllowedNamespaces) {
		return errPolicyDenied
	}
	input, err := launchIdentitySignatureInput(*lease)
	if err != nil {
		return errIdentityInvalid
	}
	mac := hmac.New(sha256.New, []byte(signingKey))
	_, _ = mac.Write(input)
	want := "hmac-sha256:" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !constantTimeTokenEqual(lease.Signature, want) {
		return errIdentityInvalid
	}
	if binding != nil && !launchTransportBindingMatchesPeer(binding, peer) {
		return errPolicyDenied
	}
	if !b.rememberLaunchLeaseJTI(*lease, expiresAt, now) {
		return errIdentityReplayed
	}
	return nil
}

func normalizeLaunchTransportBinding(binding *launchTransportBinding) *launchTransportBinding {
	if binding == nil {
		return nil
	}
	normalized := &launchTransportBinding{
		Kind:    strings.ToLower(strings.TrimSpace(binding.Kind)),
		Subject: strings.TrimSpace(binding.Subject),
	}
	if normalized.Kind == "" || normalized.Subject == "" {
		return nil
	}
	return normalized
}

func launchTransportBindingMatchesPeer(binding *launchTransportBinding, peer transportPeerIdentity) bool {
	if binding == nil {
		return true
	}
	peer = normalizeTransportPeerIdentity(peer)
	if peer.Kind == "" || peer.Subject == "" {
		return false
	}
	return strings.EqualFold(binding.Kind, peer.Kind) && strings.EqualFold(binding.Subject, peer.Subject)
}

func launchLeaseOperationAllowed(operation string, allowed []string) bool {
	operation = strings.TrimSpace(operation)
	for _, candidate := range allowed {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || candidate == operation || (operation != "resolve" && candidate == "writeback") {
			return true
		}
	}
	return false
}

func launchLeaseRefsAllowed(refs, namespaces, allowedRefs, allowedNamespaces []string) bool {
	allowedRefs = safeList(allowedRefs)
	allowedNamespaces = safeList(allowedNamespaces)
	if len(allowedRefs) == 0 && len(allowedNamespaces) == 0 {
		return false
	}
	for _, ref := range refs {
		ref = strings.Trim(strings.TrimSpace(ref), "/")
		if ref == "" || !validSecretRef(ref) {
			continue
		}
		if !launchLeaseRefAllowed(ref, allowedRefs, allowedNamespaces) {
			return false
		}
	}
	for _, namespace := range namespaces {
		namespace = strings.Trim(strings.TrimSpace(namespace), "/")
		if namespace == "" || !validSecretRef(namespace) {
			continue
		}
		if !launchLeaseNamespaceAllowed(namespace, allowedNamespaces) {
			return false
		}
	}
	return true
}

func launchLeaseRefAllowed(ref string, allowedRefs, allowedNamespaces []string) bool {
	for _, pattern := range allowedRefs {
		if secretPolicyPatternMatches(ref, pattern) {
			return true
		}
	}
	for _, namespace := range allowedNamespaces {
		namespace = strings.Trim(strings.TrimSpace(namespace), "/")
		if namespace == "*" || ref == namespace || strings.HasPrefix(ref, namespace+"/") {
			return true
		}
	}
	return false
}

func launchLeaseNamespaceAllowed(namespace string, allowedNamespaces []string) bool {
	for _, pattern := range allowedNamespaces {
		if secretPolicyPatternMatches(namespace, pattern) {
			return true
		}
	}
	return false
}

func (b *localBackend) rememberLaunchLeaseJTI(lease launchIdentityLease, expiresAt, now time.Time) bool {
	if b == nil {
		return true
	}
	key := strings.TrimSpace(lease.Issuer) + ":" + strings.TrimSpace(lease.JTI)
	b.launchLeaseMu.Lock()
	defer b.launchLeaseMu.Unlock()
	if b.seenLaunchLeaseJTI == nil {
		b.seenLaunchLeaseJTI = map[string]time.Time{}
	}
	for jti, expiry := range b.seenLaunchLeaseJTI {
		if !expiry.After(now) {
			delete(b.seenLaunchLeaseJTI, jti)
		}
	}
	if expiry, ok := b.seenLaunchLeaseJTI[key]; ok && expiry.After(now) {
		return false
	}
	b.seenLaunchLeaseJTI[key] = expiresAt
	return true
}

func launchIdentityOutcome(err error) string {
	switch {
	case errors.Is(err, errIdentityExpired):
		return "identity_expired"
	case errors.Is(err, errIdentityReplayed):
		return "identity_replayed"
	case errors.Is(err, errPolicyDenied):
		return "policy_denied"
	default:
		return "identity_invalid"
	}
}

func (b *localBackend) captureGeneratedSecret(req generatedSecretCaptureRequest) (generatedSecretCaptureResponse, error) {
	operation := normalizeWritebackOperation(req.Operation)
	namespace := strings.TrimSpace(req.Namespace)
	ref := strings.Trim(strings.TrimSpace(req.Ref), "/")
	fullRef := strings.Trim(namespace+"/"+ref, "/")
	service := strings.TrimSpace(req.Identity.ServiceID)
	response := generatedSecretCaptureResponse{
		ServiceID:         serviceID,
		APIVersion:        apiVersion,
		RequestID:         req.RequestID,
		OwnerServiceID:    service,
		Operation:         operation,
		Namespace:         namespace,
		Ref:               fullRef,
		RefreshRequired:   req.RefreshRequired,
		ReconnectRequired: req.ReconnectRequired,
		InvalidatedRefs:   safeList(req.InvalidateRefs),
	}

	if namespace == "" || !validSecretRef(namespace) || ref == "" || !validSecretRef(fullRef) || !validWritebackOperation(operation) {
		_ = b.audit("writeback_capture", fullRef, "invalid_ref", service, req.RequestID)
		response.Outcome = "invalid_ref"
		return response, errInvalidRef
	}
	if decision := b.activeWritebackLockout(writebackLockoutScope("identity", service, operation, fullRef)); decision.Active {
		_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
		response.Outcome = "lockout_active"
		applyWritebackLockout(&response, decision)
		return response, errLockoutActive
	}
	if service == "" {
		_ = b.audit("writeback_capture", fullRef, "identity_expired", service, req.RequestID)
		if decision, started := b.recordWritebackLockoutFailure(writebackLockoutScope("identity", service, operation, fullRef)); started {
			_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
			response.Outcome = "lockout_active"
			applyWritebackLockout(&response, decision)
			return response, errLockoutActive
		}
		response.Outcome = "identity_expired"
		return response, errIdentityExpired
	}
	if strings.TrimSpace(req.Identity.ExpiresAt) != "" {
		expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(req.Identity.ExpiresAt))
		if err != nil || !expiresAt.After(b.now()) {
			_ = b.audit("writeback_capture", fullRef, "identity_expired", service, req.RequestID)
			if decision, started := b.recordWritebackLockoutFailure(writebackLockoutScope("identity", service, operation, fullRef)); started {
				_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
				response.Outcome = "lockout_active"
				applyWritebackLockout(&response, decision)
				return response, errLockoutActive
			}
			response.Outcome = "identity_expired"
			return response, errIdentityExpired
		}
	}
	if decision := b.activeWritebackLockout(writebackLockoutScope("policy", service, operation, fullRef)); decision.Active {
		_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
		response.Outcome = "lockout_active"
		applyWritebackLockout(&response, decision)
		return response, errLockoutActive
	}
	if req.Secrets != nil {
		decision := evaluateServiceSecretsPolicy(service, "writeback", fullRef, req.Secrets)
		_ = b.audit("policy_decision", fullRef, decision.Outcome, service, req.RequestID)
		if decision.Outcome != "allowed" {
			_ = b.audit("writeback_capture", fullRef, "policy_denied", service, req.RequestID)
			if decision, started := b.recordWritebackLockoutFailure(writebackLockoutScope("policy", service, operation, fullRef)); started {
				_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
				response.Outcome = "lockout_active"
				applyWritebackLockout(&response, decision)
				return response, errLockoutActive
			} else if decision.Active {
				_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
				response.Outcome = "lockout_active"
				applyWritebackLockout(&response, decision)
				return response, errLockoutActive
			}
			response.Outcome = "policy_denied"
			return response, errPolicyDenied
		}
	}
	if !namespaceAllowed(namespace, req.Policy.AllowedNamespaces) || !operationAllowed(operation, req.Policy.AllowedOperations) {
		_ = b.audit("writeback_capture", fullRef, "policy_denied", service, req.RequestID)
		if decision, started := b.recordWritebackLockoutFailure(writebackLockoutScope("policy", service, operation, fullRef)); started {
			_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
			response.Outcome = "lockout_active"
			applyWritebackLockout(&response, decision)
			return response, errLockoutActive
		} else if decision.Active {
			_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
			response.Outcome = "lockout_active"
			applyWritebackLockout(&response, decision)
			return response, errLockoutActive
		}
		response.Outcome = "policy_denied"
		return response, errPolicyDenied
	}
	if decision := b.activeWritebackLockout(writebackLockoutScope("source_auth", service, operation, fullRef)); decision.Active {
		_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
		response.Outcome = "lockout_active"
		applyWritebackLockout(&response, decision)
		return response, errLockoutActive
	}
	if req.SourceAuthRequired {
		_ = b.audit("writeback_capture", fullRef, "source_auth_required", service, req.RequestID)
		if decision, started := b.recordWritebackLockoutFailure(writebackLockoutScope("source_auth", service, operation, fullRef)); started {
			_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
			response.Outcome = "lockout_active"
			applyWritebackLockout(&response, decision)
			return response, errLockoutActive
		} else if decision.Active {
			_ = b.audit("writeback_lockout", fullRef, "lockout_active", service, req.RequestID)
			response.Outcome = "lockout_active"
			applyWritebackLockout(&response, decision)
			return response, errLockoutActive
		}
		response.Outcome = "source_auth_required"
		return response, errSourceAuthRequired
	}
	if b.locked() {
		_ = b.audit("writeback_capture", fullRef, "locked", service, req.RequestID)
		response.Outcome = "locked"
		return response, errLocked
	}
	if operation == "delete" {
		b.storeMutationMu.Lock()
		defer b.storeMutationMu.Unlock()
		store, err := b.loadStore()
		if err != nil {
			_ = b.audit("writeback_capture", fullRef, "degraded", service, req.RequestID)
			response.Outcome = "degraded"
			return response, errBackendDegraded
		}
		delete(store.Secrets, fullRef)
		store.UpdatedAt = b.now()
		if err := b.saveStore(store); err != nil {
			_ = b.audit("writeback_capture", fullRef, "degraded", service, req.RequestID)
			response.Outcome = "degraded"
			return response, errBackendDegraded
		}
		_ = b.audit("writeback_capture", fullRef, "ready", service, req.RequestID)
		response.Outcome = "ready"
		return response, nil
	}

	metadata := map[string]string{"sourceId": firstNonEmpty(req.Metadata["sourceId"], "generated:"+service)}
	written, err := b.writeSecret(writeSecretRequest{Ref: fullRef, Value: req.Value, Metadata: metadata})
	if err != nil {
		if errors.Is(err, errLocked) {
			response.Outcome = "locked"
			return response, err
		}
		if errors.Is(err, errInvalidRef) {
			response.Outcome = "invalid_ref"
			return response, err
		}
		_ = b.audit("writeback_capture", fullRef, "degraded", service, req.RequestID)
		response.Outcome = "degraded"
		return response, errBackendDegraded
	}
	_ = b.audit("writeback_capture", fullRef, "ready", service, req.RequestID)
	response.Outcome = "ready"
	response.Metadata = written.Metadata
	b.recordWritebackLockoutSuccess(writebackLockoutScope("identity", service, operation, fullRef))
	b.recordWritebackLockoutSuccess(writebackLockoutScope("policy", service, operation, fullRef))
	b.recordWritebackLockoutSuccess(writebackLockoutScope("source_auth", service, operation, fullRef))
	return response, nil
}

func writebackLockoutScope(family, service, operation, ref string) string {
	service = strings.TrimSpace(service)
	if service == "" {
		service = "unknown"
	}
	return strings.Join([]string{"writeback", strings.TrimSpace(family), strings.TrimSpace(operation), service, strings.Trim(strings.TrimSpace(ref), "/")}, ":")
}

func (b *localBackend) activeWritebackLockout(scope string) lockoutDecision {
	if b == nil || b.lockouts == nil {
		return lockoutDecision{Scope: scope}
	}
	return b.lockouts.active(scope)
}

func (b *localBackend) recordWritebackLockoutFailure(scope string) (lockoutDecision, bool) {
	if b == nil || b.lockouts == nil {
		return lockoutDecision{Scope: scope}, false
	}
	return b.lockouts.recordFailure(scope)
}

func (b *localBackend) recordWritebackLockoutSuccess(scope string) {
	if b == nil || b.lockouts == nil {
		return
	}
	b.lockouts.recordSuccess(scope)
}

func applyWritebackLockout(res *generatedSecretCaptureResponse, decision lockoutDecision) {
	res.LockoutActive = true
	res.LockoutScope = decision.Scope
	res.RetryAfterSeconds = decision.RetryAfterSeconds
}

func (b *localBackend) resolve(req resolveRequest) resolveResponse {
	results := make([]resolveResult, 0, len(req.Refs))
	if len(req.Refs) == 0 {
		return resolveResponse{ServiceID: serviceID, APIVersion: apiVersion, RequestID: req.RequestID, Results: []resolveResult{}}
	}

	var store localStoreFile
	var storeErr error
	if !b.locked() {
		store, storeErr = b.loadStore()
	}

	for _, rawRef := range req.Refs {
		ref := strings.TrimSpace(rawRef)
		result := resolveResult{Ref: ref}
		if isProtectedCAKeyRef(ref) {
			result.Outcome = "policy_denied"
			result.Message = "Access denied: vault-internal TLS CA private key is not externally readable."
			result.ReasonCode = "access_denied"
			result.NextAction = "use_tls_ca_endpoints"
			_ = b.audit("resolve", ref, "access_denied", req.ServiceID, req.RequestID)
			results = append(results, result)
			continue
		}
		switch {
		case !validSecretRef(ref):
			result.Outcome = "invalid_ref"
			result.Message = "Secret ref is invalid."
		case req.Secrets != nil && evaluateServiceSecretsPolicy(req.ServiceID, "resolve", ref, req.Secrets).Outcome != "allowed":
			decision := evaluateServiceSecretsPolicy(req.ServiceID, "resolve", ref, req.Secrets)
			_ = b.auditPolicyDecision(ref, decision, req.RequestID)
			result.Outcome = "policy_denied"
			result.Message = "Service secret policy denied resolve."
			result.PolicyResult = decision.Outcome
			result.NextAction = decision.NextAction
			result.ReasonCode = decision.ReasonCode
		case b.locked():
			result.Outcome = "locked"
			result.Message = "Secrets Broker local store is locked."
		case storeErr != nil:
			result.Outcome = "degraded"
			result.Message = "Local store could not be read."
		default:
			// An enabled OpenBao source is the preferred secrets source. Only
			// fall back to the local encrypted store when OpenBao has no
			// mapping for this ref.
			sourceResult := b.sources.resolveKind(ref, "openbao")
			fromSource := sourceResult.Found
			if !fromSource {
				if entry, ok := store.Secrets[ref]; ok {
					if value, err := b.decryptEntry(ref, entry, store); err != nil {
						result.Outcome = "degraded"
						result.Message = "Secret payload could not be decrypted."
					} else {
						metadata := entry.Metadata
						result.Outcome = "ready"
						result.Value = value
						result.Metadata = &metadata
					}
				} else {
					sourceResult = b.sources.resolve(ref)
					fromSource = sourceResult.Found
				}
			}
			if fromSource {
				result.Outcome = sourceResult.Outcome
				result.Message = sourceResult.Message
				_ = b.auditSourceLifecycle(ref, sourceResult, req.ServiceID, req.RequestID)
				if sourceResult.Outcome == "ready" {
					result.Value = sourceResult.Value
					result.Metadata = &SecretMetadata{SourceID: sourceResult.SourceID, Version: "source"}
				}
			} else if result.Outcome == "" {
				result.Outcome = "missing_ref"
				result.Message = "Secret ref was not found."
			}
		}
		_ = b.audit("resolve", ref, result.Outcome, req.ServiceID, req.RequestID)
		results = append(results, result)
	}
	return resolveResponse{ServiceID: serviceID, APIVersion: apiVersion, RequestID: req.RequestID, Results: results}
}

func (b *localBackend) loadStore() (localStoreFile, error) {
	now := b.now()
	store := localStoreFile{Version: localStoreVersion, ServiceID: serviceID, CreatedAt: now, UpdatedAt: now, Secrets: map[string]secretEntry{}, Tombstones: map[string]localSecretTombstone{}, Revisions: map[string]uint64{}, Rotations: map[string]rotationLedger{}, Migrations: map[string]providerMigrationOperation{}, Campaigns: map[string]bulkCampaignResponse{}, ManagementOps: map[string]managedCreateReceipt{}}
	file, err := openValidatedRegularFile(b.storePath, maxLocalStoreBytes, true)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return store, err
	}
	defer file.Close()
	bytes, err := io.ReadAll(io.LimitReader(file, maxLocalStoreBytes+1))
	if err != nil || len(bytes) > maxLocalStoreBytes {
		return store, errBackendDegraded
	}
	if len(bytes) == 0 {
		return store, nil
	}
	if err := json.Unmarshal(bytes, &store); err != nil {
		return store, err
	}
	if store.Secrets == nil {
		store.Secrets = map[string]secretEntry{}
	}
	if store.Tombstones == nil {
		store.Tombstones = map[string]localSecretTombstone{}
	}
	if store.Revisions == nil {
		store.Revisions = map[string]uint64{}
	}
	if store.Rotations == nil {
		store.Rotations = map[string]rotationLedger{}
	}
	if store.Migrations == nil {
		store.Migrations = map[string]providerMigrationOperation{}
	}
	if store.Campaigns == nil {
		store.Campaigns = map[string]bulkCampaignResponse{}
	}
	if store.LifecycleOps == nil {
		store.LifecycleOps = map[string]lifecycleOperationReceipt{}
	}
	if store.ManagementOps == nil {
		store.ManagementOps = map[string]managedCreateReceipt{}
	}
	return store, nil
}

func (b *localBackend) saveStore(store localStoreFile) error {
	bytes, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateFileAtomically(b.storePath, bytes)
}

func (b *localBackend) audit(operation, ref, outcome, requestServiceID, requestID string) error {
	return b.writeAuditEvent(auditEvent{TS: b.now(), Operation: operation, Ref: ref, Outcome: outcome, ServiceID: requestServiceID, RequestID: requestID})
}

func (b *localBackend) auditPolicyDecision(ref string, decision secretPolicyDecision, requestID string) error {
	return b.writeAuditEvent(auditEvent{TS: b.now(), Operation: "policy_decision", Ref: ref, Outcome: decision.Outcome, ServiceID: decision.ServiceID, RequestID: requestID, ReasonCode: decision.ReasonCode})
}

func (b *localBackend) auditSourceLifecycle(ref string, result sourceResolveResult, requestServiceID, requestID string) error {
	return b.writeAuditEvent(auditEvent{TS: b.now(), Operation: "source_lifecycle", Ref: ref, Outcome: result.Outcome, State: result.Lifecycle.State, SourceID: result.SourceID, ServiceID: requestServiceID, RequestID: requestID})
}

func (b *localBackend) writeAuditEvent(event auditEvent) error {
	if strings.TrimSpace(b.auditPath) == "" {
		return nil
	}
	event = normalizeAuditEvent(event)
	err := withAuditFileLock(b.auditPath, func() error {
		existing, err := readAuditEvents(b.auditPath)
		if err != nil {
			return err
		}
		chain, verified := verifyAuditChain(existing)
		if chain.Status == "invalid" {
			return errAuditChainInvalid
		}
		if b.auditHashChain || chain.Verified > 0 {
			previousHash := ""
			if chain.Verified > 0 {
				previousHash = verified[len(verified)-1].EventHash
			}
			event = prepareChainedAuditEvent(event, previousHash)
		}
		file, err := os.OpenFile(b.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G703 -- auditPath is immutable startup configuration and its parent is private and locked.
		if err != nil {
			return err
		}
		if err := secureOwnerOnlyPath(b.auditPath, false); err != nil {
			_ = file.Close()
			return err
		}
		if err := json.NewEncoder(file).Encode(event); err != nil {
			_ = file.Close()
			return err
		}
		if err := file.Sync(); err != nil {
			_ = file.Close()
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
		return b.writeOperationalEvent(event)
	})
	return err
}

func normalizeAuditEvent(event auditEvent) auditEvent {
	event.Operation = scrubAuditField(event.Operation)
	event.Ref = scrubAuditField(event.Ref)
	event.Outcome = scrubAuditField(event.Outcome)
	event.State = scrubAuditField(event.State)
	event.SourceID = scrubAuditField(event.SourceID)
	event.PolicyID = scrubAuditField(event.PolicyID)
	event.KeyID = scrubAuditField(event.KeyID)
	event.ServiceID = scrubAuditField(event.ServiceID)
	event.RequestID = scrubAuditField(event.RequestID)
	event.ProviderID = scrubAuditField(event.ProviderID)
	event.ReasonCode = scrubAuditField(event.ReasonCode)
	event.ActorKind = scrubAuditField(event.ActorKind)
	event.AuditStatus = scrubAuditField(event.AuditStatus)
	event.PreviousHash = scrubAuditField(event.PreviousHash)
	event.EventHash = scrubAuditField(event.EventHash)
	event.ChainStatus = scrubAuditField(event.ChainStatus)
	if event.Operation == "" {
		event.Operation = "unknown"
	}
	if event.Outcome == "" {
		event.Outcome = "degraded"
	}
	if event.ReasonCode == "" {
		event.ReasonCode = event.Outcome
	}
	if event.ActorKind == "" {
		event.ActorKind = actorKindForAudit(event.ServiceID)
	}
	if event.AuditStatus == "" {
		event.AuditStatus = "audit_recorded"
	}
	if event.Ref != "" && event.RefHash == "" {
		event.RefHash = hashAuditRef(event.Ref)
	}
	if event.ProviderID == "" && strings.HasPrefix(event.Operation, "provider_") && event.Ref != "" {
		event.ProviderID = event.Ref
	}
	return event
}

func scrubAuditField(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', '\t':
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	if len(value) > 256 {
		return value[:256]
	}
	return strings.Join(strings.Fields(value), " ")
}

func hashAuditRef(ref string) string {
	sum := sha256.Sum256([]byte(ref))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func actorKindForAudit(serviceID string) string {
	switch strings.TrimSpace(serviceID) {
	case "":
		return "system"
	case "@operator":
		return "operator"
	default:
		return "service"
	}
}

func (b *localBackend) encrypt(value string) (secretPayload, error) {
	return encryptWithMasterKey(b.masterKey, value)
}

func secretAADForRef(ref string) string {
	return localStoreAADPrefix + strings.Trim(strings.TrimSpace(ref), "/")
}

func encryptWithMasterKey(masterKey, value string) (secretPayload, error) {
	return encryptWithMasterKeyAAD(masterKey, value, "")
}

func encryptWithMasterKeyAAD(masterKey, value, aad string) (secretPayload, error) {
	key := sha256.Sum256([]byte(masterKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return secretPayload{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return secretPayload{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return secretPayload{}, err
	}
	var additional []byte
	if aad != "" {
		additional = []byte(aad)
	}
	ciphertext := gcm.Seal(nil, nonce, []byte(value), additional)
	return secretPayload{Alg: "AES-256-GCM", KeyID: masterKeyID(masterKey), KeyVersion: masterKeyVersion, AAD: aad, Nonce: base64.StdEncoding.EncodeToString(nonce), Ciphertext: base64.StdEncoding.EncodeToString(ciphertext)}, nil
}

func (b *localBackend) decrypt(payload secretPayload) (string, error) {
	var aad []byte
	if payload.AAD != "" {
		aad = []byte(payload.AAD)
	}
	return decryptPayloadWithMasterKey(b.masterKey, payload, aad)
}

func decryptPayloadWithMasterKey(masterKey string, payload secretPayload, aad []byte) (string, error) {
	if payload.Alg != "AES-256-GCM" {
		return "", fmt.Errorf("unsupported payload algorithm %q", payload.Alg)
	}
	nonce, err := base64.StdEncoding.DecodeString(payload.Nonce)
	if err != nil {
		return "", err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(payload.Ciphertext)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(masterKey))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", errors.New("invalid encrypted payload nonce size")
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

type entryIntegrityInput struct {
	Ref        string `json:"ref"`
	Revision   uint64 `json:"revision"`
	Version    string `json:"version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func integrityKeyForMasterKey(masterKey string) []byte {
	sum := sha256.Sum256([]byte(localStoreIntegrityDomain + masterKey))
	return sum[:]
}

func integrityTagFor(masterKey, ref string, entry secretEntry) string {
	input, _ := json.Marshal(entryIntegrityInput{Ref: strings.Trim(strings.TrimSpace(ref), "/"), Revision: entry.Revision, Version: entry.Metadata.Version, Nonce: entry.Payload.Nonce, Ciphertext: entry.Payload.Ciphertext})
	mac := hmac.New(sha256.New, integrityKeyForMasterKey(masterKey))
	_, _ = mac.Write(input)
	return "hmac-sha256:" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (b *localBackend) nextRevision(store *localStoreFile, ref string) uint64 {
	var highest uint64
	if store != nil && store.Revisions != nil {
		highest = store.Revisions[ref]
	}
	if store != nil {
		if existing, ok := store.Secrets[ref]; ok && existing.Revision > highest {
			highest = existing.Revision
		}
		if tombstone, ok := store.Tombstones[ref]; ok && tombstone.Entry.Revision > highest {
			highest = tombstone.Entry.Revision
		}
	}
	return highest + 1
}

func (b *localBackend) recordHighestRevision(store *localStoreFile, ref string, revision uint64) {
	if store.Revisions == nil {
		store.Revisions = map[string]uint64{}
	}
	if revision > store.Revisions[ref] {
		store.Revisions[ref] = revision
	}
}

func (b *localBackend) sealNewEntry(store *localStoreFile, ref string, metadata SecretMetadata, value string) (secretEntry, error) {
	ref = strings.Trim(strings.TrimSpace(ref), "/")
	payload, err := encryptWithMasterKeyAAD(b.masterKey, value, secretAADForRef(ref))
	if err != nil {
		return secretEntry{}, err
	}
	entry := secretEntry{Ref: ref, Metadata: metadata, Payload: payload}
	return b.sealEntryWithPayload(store, ref, entry)
}

func (b *localBackend) sealEntryWithPayload(store *localStoreFile, ref string, entry secretEntry) (secretEntry, error) {
	ref = strings.Trim(strings.TrimSpace(ref), "/")
	expectedAAD := secretAADForRef(ref)
	if entry.Payload.AAD != expectedAAD {
		if entry.Payload.AAD != "" {
			return secretEntry{}, errIntegrityViolation
		}
		value, err := b.decrypt(entry.Payload)
		if err != nil {
			return secretEntry{}, fmt.Errorf("%w: %v", errIntegrityViolation, err)
		}
		payload, err := encryptWithMasterKeyAAD(b.masterKey, value, expectedAAD)
		if err != nil {
			return secretEntry{}, err
		}
		entry.Payload = payload
	}
	entry.Ref = ref
	entry.Revision = b.nextRevision(store, ref)
	entry.Integrity = integrityTagFor(b.masterKey, ref, entry)
	b.recordHighestRevision(store, ref, entry.Revision)
	return entry, nil
}

func (b *localBackend) verifySecretEntry(ref string, entry secretEntry, store localStoreFile, checkRollback bool) error {
	ref = strings.Trim(strings.TrimSpace(ref), "/")
	if checkRollback && store.Revisions != nil {
		if highest := store.Revisions[ref]; highest > 0 && entry.Revision < highest {
			return errRollbackDetected
		}
	}
	legacy := entry.Revision == 0 && entry.Integrity == "" && entry.Payload.AAD == ""
	if legacy {
		return nil
	}
	if entry.Revision == 0 || entry.Integrity == "" || entry.Payload.AAD != secretAADForRef(ref) {
		return errIntegrityViolation
	}
	if entry.Ref != "" && entry.Ref != ref {
		return errIntegrityViolation
	}
	want := integrityTagFor(b.masterKey, ref, entry)
	if !constantTimeTokenEqual(entry.Integrity, want) {
		return errIntegrityViolation
	}
	return nil
}

func (b *localBackend) verifyStoreEntries(store *localStoreFile) error {
	for ref, entry := range store.Secrets {
		if err := b.verifySecretEntry(ref, entry, *store, true); err != nil {
			return err
		}
	}
	for ref, tombstone := range store.Tombstones {
		if tombstone.Entry.Ref == "" && tombstone.Entry.Revision == 0 && tombstone.Entry.Integrity == "" && tombstone.Entry.Payload.Ciphertext == "" {
			continue
		}
		if err := b.verifySecretEntry(ref, tombstone.Entry, *store, false); err != nil {
			return err
		}
	}
	return nil
}

func (b *localBackend) decryptPayloadForRef(ref string, payload secretPayload) (string, error) {
	if isProtectedCAKeyRef(ref) {
		return "", errAccessDenied
	}
	if payload.AAD != "" && payload.AAD != secretAADForRef(ref) {
		return "", errIntegrityViolation
	}
	var aad []byte
	if payload.AAD != "" {
		aad = []byte(payload.AAD)
	}
	value, err := decryptPayloadWithMasterKey(b.masterKey, payload, aad)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errIntegrityViolation, err)
	}
	return value, nil
}

func (b *localBackend) decryptEntry(ref string, entry secretEntry, store localStoreFile) (string, error) {
	if isProtectedCAKeyRef(ref) {
		return "", errAccessDenied
	}
	return b.decryptEntryInternal(ref, entry, store)
}

func (b *localBackend) decryptEntryInternal(ref string, entry secretEntry, store localStoreFile) (string, error) {
	if err := b.verifySecretEntry(ref, entry, store, true); err != nil {
		return "", err
	}
	if entry.Payload.AAD != "" && entry.Payload.AAD != secretAADForRef(ref) {
		return "", errIntegrityViolation
	}
	if isProtectedCAKeyRef(ref) {
		return b.decryptPayloadWithRefBypass(ref, entry.Payload)
	}
	return b.decryptPayloadForRef(ref, entry.Payload)
}

func (b *localBackend) decryptPayloadWithRefBypass(ref string, payload secretPayload) (string, error) {
	if payload.AAD != "" && payload.AAD != secretAADForRef(ref) {
		return "", errIntegrityViolation
	}
	var aad []byte
	if payload.AAD != "" {
		aad = []byte(payload.AAD)
	}
	value, err := decryptPayloadWithMasterKey(b.masterKey, payload, aad)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errIntegrityViolation, err)
	}
	return value, nil
}

func (b *localBackend) key() []byte {
	sum := sha256.Sum256([]byte(b.masterKey))
	return sum[:]
}

func firstNonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

func registerLocalStoreHandlers(mux *http.ServeMux, backend *localBackend, security localAPISecurity) {
	mux.HandleFunc("/v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST /v1/secrets.", "invalid_ref", "")
			return
		}
		if !security.require(w, r) {
			return
		}
		var req writeSecretRequest
		if err := decodeSecretBearingJSON(w, r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		res, err := backend.writeSecret(req)
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, res)
		case errors.Is(err, errInvalidRef):
			writeAPIError(w, http.StatusBadRequest, "invalid_ref", "Secret ref is invalid.", "invalid_ref", "")
		case errors.Is(err, errLocked):
			writeAPIError(w, http.StatusServiceUnavailable, "locked", "Secrets Broker local store is locked.", "locked", "unlock_broker")
		case errors.Is(err, errRollbackDetected):
			writeAPIError(w, http.StatusConflict, "rollback_detected", "Secret revision rollback was detected and rejected.", "verification_failed", "inspect_store_integrity")
		case errors.Is(err, errIntegrityViolation):
			writeAPIError(w, http.StatusConflict, "integrity_violation", "Secret integrity verification failed.", "verification_failed", "inspect_store_integrity")
		default:
			writeAPIError(w, http.StatusInternalServerError, "store_error", "Local store write failed.", "degraded", "inspect_sources")
		}
	})

	mux.HandleFunc("/v1/writeback", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST /v1/writeback.", "invalid_ref", "")
			return
		}
		if !security.require(w, r) {
			return
		}
		var req generatedSecretCaptureRequest
		if err := decodeSecretBearingJSON(w, r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		peer := transportPeerIdentityFromContext(r.Context())
		if err := backend.authorizeWritebackLaunchLease(&req, backend.launchLeaseSigningKey(security.token), peer); err != nil {
			writeLaunchIdentityAPIError(w, err)
			return
		}
		res, err := backend.captureGeneratedSecret(req)
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, res)
		case errors.Is(err, errInvalidRef):
			writeAPIError(w, http.StatusBadRequest, "invalid_ref", "Generated secret write-back ref is invalid.", "invalid_ref", "")
		case errors.Is(err, errIdentityExpired):
			writeAPIError(w, http.StatusUnauthorized, "identity_expired", "Launch identity is missing, invalid, or expired.", "identity_expired", "renew_launch_identity")
		case errors.Is(err, errPolicyDenied):
			writeAPIError(w, http.StatusForbidden, "policy_denied", "Write-back policy denied this generated secret capture.", "policy_denied", "review_policy")
		case errors.Is(err, errSourceAuthRequired):
			writeAPIError(w, http.StatusFailedDependency, "source_auth_required", "Source authentication is required before write-back can proceed.", "source_auth_required", "reconnect_source")
		case errors.Is(err, errLockoutActive):
			writeScopedLockoutAPIError(w, res.LockoutScope, res.RetryAfterSeconds, "Write-back is temporarily locked for this scope.")
		case errors.Is(err, errLocked):
			writeAPIError(w, http.StatusServiceUnavailable, "locked", "Secrets Broker local store is locked.", "locked", "unlock_broker")
		default:
			writeAPIError(w, http.StatusServiceUnavailable, "degraded", "Write-back backend is degraded.", "degraded", "inspect_sources")
		}
	})

	mux.HandleFunc("/v1/resolve", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST /v1/resolve.", "invalid_ref", "")
			return
		}
		if !security.require(w, r) {
			return
		}
		var req resolveRequest
		if err := decodeSecretBearingJSON(w, r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		for _, ref := range req.Refs {
			if isProtectedCAKeyRef(ref) {
				_ = backend.audit("resolve", strings.TrimSpace(ref), "access_denied", req.ServiceID, req.RequestID)
				writeAPIError(w, http.StatusForbidden, "access_denied", "Access denied: vault-internal TLS CA private key is not externally readable.", "policy_denied", "use_tls_ca_endpoints")
				return
			}
		}
		peer := transportPeerIdentityFromContext(r.Context())
		if err := backend.authorizeResolveLaunchLease(&req, backend.launchLeaseSigningKey(security.token), peer); err != nil {
			writeLaunchIdentityAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, backend.resolve(req))
	})
}

func decodeSecretBearingJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxSecretBearingRequestBytes)
	return json.NewDecoder(r.Body).Decode(dst)
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body exceeds the local API size limit.", "policy_denied", "reduce_request_size")
		return
	}
	writeAPIError(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.", "invalid_ref", "")
}

func writeAPIError(w http.ResponseWriter, status int, code, message, outcome, nextAction string) {
	writeJSON(w, status, ErrorEnvelope{Error: APIError{Code: code, Message: message, Outcome: outcome, NextAction: nextAction, AffectedRefs: []string{}, AffectedServices: []string{}}})
}

func writeLaunchIdentityAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errIdentityExpired):
		writeAPIError(w, http.StatusUnauthorized, "identity_expired", "Launch identity lease is expired.", "identity_expired", "renew_launch_identity")
	case errors.Is(err, errIdentityReplayed):
		writeAPIError(w, http.StatusUnauthorized, "identity_replayed", "Launch identity lease has already been used.", "identity_replayed", "renew_launch_identity")
	case errors.Is(err, errPolicyDenied):
		writeAPIError(w, http.StatusForbidden, "policy_denied", "Launch identity lease does not allow this request.", "policy_denied", "renew_launch_identity")
	default:
		writeAPIError(w, http.StatusUnauthorized, "identity_invalid", "Launch identity lease is missing or invalid.", "identity_invalid", "renew_launch_identity")
	}
}
