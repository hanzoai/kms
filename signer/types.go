// Copyright (C) 2026, Hanzo AI Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package signer implements non-exportable, attestation-bound remote signing
// for Hanzo KMS.
//
// Private signing keys are generated and sealed inside the KMS boundary (or
// delegated to a pluggable MPC / HSM / CryptoTokenKit SignerBackend) and are
// NEVER exported. Every signing request must present immutable artifact and
// provenance bindings (ArtifactSHA256, RepoID, immutable CommitSHA,
// ProvenanceDigest, and CallerSub); arbitrary unbound payloads are rejected
// structurally.
package signer

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Algorithm identifies a supported non-exportable signing scheme.
type Algorithm string

const (
	// AlgEd25519 signs canonical envelopes or verified digests with Ed25519.
	AlgEd25519 Algorithm = "ed25519"
	// AlgEd25519Minisign produces Tauri updater / minisign-compatible
	// signatures ("ED" prehashed BLAKE2b-512 or "Ed" digest-bound) with
	// binding metadata committed in the signed trusted comment.
	AlgEd25519Minisign Algorithm = "ed25519-minisign"
	// AlgECDSAP256 produces ASN.1 DER ECDSA signatures on NIST P-256 (Cosign /
	// Sigstore / artifact digest compatible).
	AlgECDSAP256 Algorithm = "ecdsa-p256"
	// AlgECDSAP384 produces ASN.1 DER ECDSA signatures on NIST P-384 (Cosign /
	// Sigstore / artifact digest compatible).
	AlgECDSAP384 Algorithm = "ecdsa-p384"
	// AlgMLDSA65 produces FIPS 204 post-quantum ML-DSA-65 signatures via
	// lux.network/crypto/mldsa with domain-separated context.
	AlgMLDSA65 Algorithm = "ml-dsa-65"
)

// SignMode selects whether the signature covers the canonical attestation
// envelope or the verified artifact digest directly (for Cosign / Tauri
// updater verifier compatibility).
type SignMode string

const (
	// ModeEnvelope signs a domain-separated canonical envelope binding every
	// attestation field (key_id, key_version, algorithm, artifact_sha256,
	// repo_id, commit_sha, provenance_digest, release_version, approval_id,
	// caller_sub, workflow_ref, workflow_sha). Default for non-minisign keys.
	ModeEnvelope SignMode = "envelope"
	// ModeDigest signs the verified artifact digest directly ONLY after every
	// binding and policy check passes. Used for Cosign/Sigstore digest signing
	// and Tauri updater minisign compatibility.
	ModeDigest SignMode = "digest"
)

// Domain separators used to prevent cross-protocol signature replay.
const (
	EnvelopeDomain = "hanzo.kms.sign.v1"
	DigestDomain   = "hanzo.kms.digest.v1"
)

// NonExportableSubtree is the reserved KMS secret subpath under which sealed
// non-exportable signing key custody blobs are stored. Secret-read APIs MUST
// reject reads under this subtree with ErrKeyNonExportable (HTTP 403).
const (
	NonExportableSubtree = "signing-keys"
	NonExportableScheme  = "non-exportable-key"
)

// Typed sentinel errors.
var (
	ErrKeyNonExportable     = errors.New("signer: key is non-exportable; use POST /v1/kms/sign")
	ErrKeyNotFound          = errors.New("signer: key not found")
	ErrKeyExists            = errors.New("signer: key already exists")
	ErrKeyDisabled          = errors.New("signer: key is disabled")
	ErrClosed               = errors.New("signer: backend closed")
	ErrInvalidRequest       = errors.New("signer: invalid signing request")
	ErrPolicyDenied         = errors.New("signer: signing policy denied")
	ErrAlgorithmMismatch    = errors.New("signer: algorithm does not match key")
	ErrUnsupportedAlgorithm = errors.New("signer: unsupported algorithm")
	ErrMasterKey            = errors.New("signer: master key must be 32 bytes")
	ErrInvalidPassphrase    = errors.New("signer: invalid passphrase or corrupted private key")
)

// ParseAlgorithm normalizes and validates an algorithm name.
// "tauri-minisign" is accepted as an alias for AlgEd25519Minisign.
func ParseAlgorithm(raw string) (Algorithm, error) {
	switch Algorithm(strings.ToLower(strings.TrimSpace(raw))) {
	case AlgEd25519:
		return AlgEd25519, nil
	case AlgEd25519Minisign, "tauri-minisign":
		return AlgEd25519Minisign, nil
	case AlgECDSAP256, "p256", "es256":
		return AlgECDSAP256, nil
	case AlgECDSAP384, "p384", "es384":
		return AlgECDSAP384, nil
	case AlgMLDSA65, "mldsa65":
		return AlgMLDSA65, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, raw)
	}
}

// ParseMode normalizes and validates a SignMode. Empty resolves to defaultFor.
func ParseMode(raw string, alg Algorithm) (SignMode, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		if alg == AlgEd25519Minisign {
			return ModeDigest, nil
		}
		return ModeEnvelope, nil
	}
	switch SignMode(s) {
	case ModeEnvelope:
		if alg == AlgEd25519Minisign {
			// Minisign always signs the artifact/digest with the attestation
			// fields committed in its signed trusted comment.
			return ModeDigest, nil
		}
		return ModeEnvelope, nil
	case ModeDigest:
		return ModeDigest, nil
	default:
		return "", fmt.Errorf("%w: unsupported mode %q (want envelope or digest)", ErrInvalidRequest, raw)
	}
}

// KeyPolicy constrains who and what a non-exportable signing key will sign.
type KeyPolicy struct {
	// AllowedRepos restricts signing to listed RepoIDs when non-empty.
	AllowedRepos []string `json:"allowed_repos,omitempty"`
	// AllowedCallers restricts signing to listed CallerSubs when non-empty.
	AllowedCallers []string `json:"allowed_callers,omitempty"`
	// AllowedWorkflows restricts signing to listed WorkflowRefs when non-empty.
	// When set, WorkflowSHA must also be a valid immutable commit SHA.
	AllowedWorkflows []string `json:"allowed_workflows,omitempty"`
	// AllowedModes restricts signing to listed SignModes when non-empty.
	AllowedModes []SignMode `json:"allowed_modes,omitempty"`
	// RequireApproval requires a non-empty ApprovalID on every SignRequest.
	RequireApproval bool `json:"require_approval,omitempty"`
}

// KeySpec configures creation of a new non-exportable signing key.
type KeySpec struct {
	KeyID     string    `json:"key_id"`
	Algorithm Algorithm `json:"algorithm"`
	Policy    KeyPolicy `json:"policy,omitempty"`
}

// KeyInfo is the public metadata of a non-exportable signing key. It NEVER
// carries private key material.
type KeyInfo struct {
	KeyID      string    `json:"key_id"`
	KeyVersion uint32    `json:"key_version"`
	Algorithm  Algorithm `json:"algorithm"`
	// PublicKey is PEM SPKI for ECDSA P-256/P-384, base64 raw 32-byte key for
	// Ed25519, base64 raw FIPS 204 key for ML-DSA-65, and Tauri base64-wrapped
	// 2-line minisign public key for ed25519-minisign.
	PublicKey string `json:"public_key"`
	// Fingerprint is the lowercase hex SHA-256 digest of the canonical public
	// key bytes.
	Fingerprint string `json:"fingerprint,omitempty"`
	// MinisignKeyID is the 8-byte hex key identifier for ed25519-minisign keys.
	MinisignKeyID string `json:"minisign_key_id,omitempty"`
	// MinisignPublicKey is the 2-line minisign public key text (untrusted
	// comment + base64 payload) for ed25519-minisign keys.
	MinisignPublicKey string    `json:"minisign_public_key,omitempty"`
	NonExportable     bool      `json:"non_exportable"`
	Disabled          bool      `json:"disabled,omitempty"`
	Policy            KeyPolicy `json:"policy,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// KeyMetadata is an alias for KeyInfo, carrying only public non-exportable
// signing key metadata (public key, key_id, fingerprint, algorithm, policy /
// allowed_callers — never private material).
type KeyMetadata = KeyInfo

// ImportKeyRequest imports an existing private signing key into non-exportable
// KMS custody (write-only migration). All private material buffers are zeroized
// immediately after sealing; ONLY public KeyMetadata is returned.
type ImportKeyRequest struct {
	KeyID     string    `json:"key_id"`
	Algorithm Algorithm `json:"algorithm"`
	// PrivateKey carries the raw or encoded private key material for Algorithm.
	// Zeroized in-place by ImportKey before returning.
	PrivateKey []byte `json:"private_key"`
	// Passphrase optionally decrypts an encrypted minisign private key in-memory
	// before immediately re-sealing with per-key AES-256-GCM AAD. Zeroized in-place.
	Passphrase []byte `json:"passphrase,omitempty"`
	// MinisignKeyID optionally pins the 16-hex (8-byte) minisign key ID when
	// importing a raw Ed25519 seed as ed25519-minisign.
	MinisignKeyID string `json:"minisign_key_id,omitempty"`
	// Policy constrains repos, callers, workflows, and modes allowed to sign.
	Policy KeyPolicy `json:"policy,omitempty"`
	// Rotate permits importing a new version (v -> v+1) onto an existing KeyID
	// of the same algorithm. When false (default), existing KeyIDs are refused
	// with ErrKeyExists.
	Rotate bool `json:"rotate,omitempty"`
}

// SignRequest is a strictly attestation-bound signing request. Arbitrary raw
// byte payloads are structurally unrepresentable; callers MUST bind every
// request to an artifact SHA-256 digest, repository, immutable commit SHA,
// provenance digest, and authenticated caller identity.
type SignRequest struct {
	KeyRef             string    `json:"key_ref"`
	Algorithm          Algorithm `json:"algorithm,omitempty"`
	Mode               SignMode  `json:"mode,omitempty"`
	ArtifactSHA256     string    `json:"artifact_sha256"`
	ArtifactSHA384     string    `json:"artifact_sha384,omitempty"`
	ArtifactBLAKE2b512 string    `json:"artifact_blake2b512,omitempty"`
	RepoID             string    `json:"repo_id"`
	CommitSHA          string    `json:"commit_sha"`
	ProvenanceDigest   string    `json:"provenance_digest"`
	ReleaseVersion     string    `json:"release_version,omitempty"`
	ApprovalID         string    `json:"approval_id,omitempty"`
	CallerSub          string    `json:"caller_sub"`
	WorkflowRef        string    `json:"workflow_ref,omitempty"`
	WorkflowSHA        string    `json:"workflow_sha,omitempty"`
}

// SignReceipt is the immutable receipt emitted after a policy-approved remote
// signature completes.
type SignReceipt struct {
	Signature         string    `json:"signature"`
	PublicKey         string    `json:"public_key"`
	MinisignPublicKey string    `json:"minisign_public_key,omitempty"`
	KeyID             string    `json:"key_id"`
	KeyVersion        uint32    `json:"key_version"`
	Algorithm         Algorithm `json:"algorithm"`
	Mode              SignMode  `json:"mode"`
	ArtifactSHA256    string    `json:"artifact_sha256"`
	CommitSHA         string    `json:"commit_sha"`
	ProvenanceDigest  string    `json:"provenance_digest"`
	RepoID            string    `json:"repo_id"`
	ReleaseVersion    string    `json:"release_version,omitempty"`
	ApprovalID        string    `json:"approval_id,omitempty"`
	CallerSub         string    `json:"caller_sub"`
	TrustedComment    string    `json:"trusted_comment,omitempty"`
	SignedAt          time.Time `json:"signed_at"`
	AuditID           string    `json:"audit_id"`
}

// VerifyRequest checks a signature against a key's public material and the
// claimed artifact/attestation bindings with ZERO private key access.
type VerifyRequest struct {
	KeyRef             string    `json:"key_ref"`
	Signature          string    `json:"signature"`
	Algorithm          Algorithm `json:"algorithm,omitempty"`
	Mode               SignMode  `json:"mode,omitempty"`
	KeyVersion         uint32    `json:"key_version,omitempty"`
	ArtifactSHA256     string    `json:"artifact_sha256"`
	ArtifactSHA384     string    `json:"artifact_sha384,omitempty"`
	ArtifactBLAKE2b512 string    `json:"artifact_blake2b512,omitempty"`
	// ArtifactData is optional raw artifact bytes used for end-to-end Tauri
	// minisign verification (computes BLAKE2b-512 for "ED" or verifies raw
	// bytes for "Ed"). When omitted, ArtifactBLAKE2b512 / ArtifactSHA256 is
	// used instead.
	ArtifactData     []byte `json:"artifact_data,omitempty"`
	RepoID           string `json:"repo_id,omitempty"`
	CommitSHA        string `json:"commit_sha,omitempty"`
	ProvenanceDigest string `json:"provenance_digest,omitempty"`
	ReleaseVersion   string `json:"release_version,omitempty"`
	ApprovalID       string `json:"approval_id,omitempty"`
	CallerSub        string `json:"caller_sub,omitempty"`
	WorkflowRef      string `json:"workflow_ref,omitempty"`
	WorkflowSHA      string `json:"workflow_sha,omitempty"`
}

// VerifyResult reports the outcome of a public-key verification check.
type VerifyResult struct {
	Valid          bool      `json:"valid"`
	KeyID          string    `json:"key_id"`
	KeyVersion     uint32    `json:"key_version"`
	Algorithm      Algorithm `json:"algorithm"`
	TrustedComment string    `json:"trusted_comment,omitempty"`
	Reason         string    `json:"reason,omitempty"`
}

// SignerBackend is the narrow, pluggable cryptographic custody interface.
// Implementations may be sealed software custody (SealedBackend), threshold
// MPC (t-of-n ZAP cluster), PKCS#11 HSM, or Apple CryptoTokenKit.
//
// Deliberately absent: ANY method that exports raw private key bytes.
type SignerBackend interface {
	// SignRaw computes a raw signature over message using the non-exportable
	// key. For ECDSA P-256/P-384 when prehashed is true, message is the raw
	// hash digest (32 bytes for P-256, 48 bytes for P-384); when false, the
	// backend hashes message with SHA-256 / SHA-384 before signing. For
	// ML-DSA-65, domainCtx is passed as the FIPS 204 §5.2 context string.
	SignRaw(ctx context.Context, keyID string, version uint32, alg Algorithm, message []byte, domainCtx []byte, prehashed bool) ([]byte, error)
	// PublicKey returns public metadata for keyID. NEVER returns private bytes.
	PublicKey(ctx context.Context, keyID string) (*KeyInfo, error)
	// ImportKey seals an existing private key into non-exportable custody
	// (write-only migration), zeroizes input buffers, and returns ONLY public
	// KeyMetadata. Never exports private material.
	ImportKey(ctx context.Context, req ImportKeyRequest) (*KeyMetadata, error)
	// Close zeroizes any in-memory key material and releases resources.
	Close() error
}

// AuditHook is invoked before a SignReceipt is returned to the caller. If it
// returns a non-nil error, Sign fails closed and does NOT return the signature.
type AuditHook func(ctx context.Context, receipt *SignReceipt) error

// CanonicalEnvelope is the deterministic domain-separated structure signed in
// ModeEnvelope.
type CanonicalEnvelope struct {
	Domain           string    `json:"domain"`
	KeyID            string    `json:"key_id"`
	KeyVersion       uint32    `json:"key_version"`
	Algorithm        Algorithm `json:"algorithm"`
	ArtifactSHA256   string    `json:"artifact_sha256"`
	RepoID           string    `json:"repo_id"`
	CommitSHA        string    `json:"commit_sha"`
	ProvenanceDigest string    `json:"provenance_digest"`
	ReleaseVersion   string    `json:"release_version,omitempty"`
	ApprovalID       string    `json:"approval_id,omitempty"`
	CallerSub        string    `json:"caller_sub"`
	WorkflowRef      string    `json:"workflow_ref,omitempty"`
	WorkflowSHA      string    `json:"workflow_sha,omitempty"`
}

// Encode produces the domain-separated canonical bytes signed and verified in
// ModeEnvelope.
func (e CanonicalEnvelope) Encode() ([]byte, error) {
	body, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(EnvelopeDomain)+1+len(body))
	out = append(out, EnvelopeDomain...)
	out = append(out, '\n')
	out = append(out, body...)
	return out, nil
}

// ValidateAndNormalize enforces all structural binding constraints on req and
// returns a normalized copy (lowercase hex digests, trimmed identifiers).
func (req SignRequest) ValidateAndNormalize() (SignRequest, error) {
	n := req
	n.KeyRef = strings.TrimSpace(req.KeyRef)
	if !ValidKeyID(n.KeyRef) {
		return SignRequest{}, fmt.Errorf("%w: key_ref %q is invalid", ErrInvalidRequest, req.KeyRef)
	}
	if req.Algorithm != "" {
		alg, err := ParseAlgorithm(string(req.Algorithm))
		if err != nil {
			return SignRequest{}, err
		}
		n.Algorithm = alg
	}

	sha256Hex, err := normalizeHexBytes(req.ArtifactSHA256, 32)
	if err != nil {
		return SignRequest{}, fmt.Errorf("%w: artifact_sha256 must be 64 hex chars (32 bytes)", ErrInvalidRequest)
	}
	n.ArtifactSHA256 = sha256Hex

	if strings.TrimSpace(req.ArtifactSHA384) != "" {
		sha384Hex, err := normalizeHexBytes(req.ArtifactSHA384, 48)
		if err != nil {
			return SignRequest{}, fmt.Errorf("%w: artifact_sha384 must be 96 hex chars (48 bytes)", ErrInvalidRequest)
		}
		n.ArtifactSHA384 = sha384Hex
	}

	if strings.TrimSpace(req.ArtifactBLAKE2b512) != "" {
		b2Hex, err := normalizeHexBytes(req.ArtifactBLAKE2b512, 64)
		if err != nil {
			return SignRequest{}, fmt.Errorf("%w: artifact_blake2b512 must be 128 hex chars (64 bytes)", ErrInvalidRequest)
		}
		n.ArtifactBLAKE2b512 = b2Hex
	}

	n.RepoID = strings.TrimSpace(req.RepoID)
	if !validToken(n.RepoID, 256) {
		return SignRequest{}, fmt.Errorf("%w: repo_id is required and must not contain whitespace or control characters", ErrInvalidRequest)
	}

	commitHex, err := normalizeCommitSHA(req.CommitSHA)
	if err != nil {
		return SignRequest{}, fmt.Errorf("%w: commit_sha must be an immutable 40-hex or 64-hex commit digest (tags/branches rejected)", ErrInvalidRequest)
	}
	n.CommitSHA = commitHex

	provHex, err := normalizeHexBytes(req.ProvenanceDigest, 32)
	if err != nil {
		return SignRequest{}, fmt.Errorf("%w: provenance_digest must be 64 hex chars (32 bytes)", ErrInvalidRequest)
	}
	n.ProvenanceDigest = provHex

	n.CallerSub = strings.TrimSpace(req.CallerSub)
	if !validToken(n.CallerSub, 256) {
		return SignRequest{}, fmt.Errorf("%w: caller_sub is required and must not contain whitespace or control characters", ErrInvalidRequest)
	}

	n.ReleaseVersion = strings.TrimSpace(req.ReleaseVersion)
	if n.ReleaseVersion != "" && !validToken(n.ReleaseVersion, 128) {
		return SignRequest{}, fmt.Errorf("%w: release_version contains invalid characters", ErrInvalidRequest)
	}

	n.ApprovalID = strings.TrimSpace(req.ApprovalID)
	if n.ApprovalID != "" && !validToken(n.ApprovalID, 128) {
		return SignRequest{}, fmt.Errorf("%w: approval_id contains invalid characters", ErrInvalidRequest)
	}

	n.WorkflowRef = strings.TrimSpace(req.WorkflowRef)
	if n.WorkflowRef != "" && !validToken(n.WorkflowRef, 512) {
		return SignRequest{}, fmt.Errorf("%w: workflow_ref contains invalid characters", ErrInvalidRequest)
	}

	if strings.TrimSpace(req.WorkflowSHA) != "" {
		wfSHA, err := normalizeCommitSHA(req.WorkflowSHA)
		if err != nil {
			return SignRequest{}, fmt.Errorf("%w: workflow_sha must be an immutable 40-hex or 64-hex digest", ErrInvalidRequest)
		}
		n.WorkflowSHA = wfSHA
	}

	return n, nil
}

// CheckPolicy evaluates policy against a validated SignRequest and resolved
// mode. Fails closed on any unsatisfied constraint.
func (p KeyPolicy) CheckPolicy(req SignRequest, mode SignMode) error {
	if len(p.AllowedRepos) > 0 && !slices.Contains(p.AllowedRepos, req.RepoID) {
		return fmt.Errorf("%w: repo_id %q is not permitted for key %q", ErrPolicyDenied, req.RepoID, req.KeyRef)
	}
	if len(p.AllowedCallers) > 0 && !slices.Contains(p.AllowedCallers, req.CallerSub) {
		return fmt.Errorf("%w: caller_sub %q is not permitted for key %q", ErrPolicyDenied, req.CallerSub, req.KeyRef)
	}
	if len(p.AllowedWorkflows) > 0 {
		if req.WorkflowRef == "" || !slices.Contains(p.AllowedWorkflows, req.WorkflowRef) {
			return fmt.Errorf("%w: workflow_ref %q is not permitted for key %q", ErrPolicyDenied, req.WorkflowRef, req.KeyRef)
		}
		if req.WorkflowSHA == "" {
			return fmt.Errorf("%w: workflow_sha is required when workflow allowlist is active", ErrPolicyDenied)
		}
	}
	if len(p.AllowedModes) > 0 && !slices.Contains(p.AllowedModes, mode) {
		return fmt.Errorf("%w: sign mode %q is not permitted for key %q", ErrPolicyDenied, mode, req.KeyRef)
	}
	if p.RequireApproval && req.ApprovalID == "" {
		return fmt.Errorf("%w: approval_id is required for key %q", ErrPolicyDenied, req.KeyRef)
	}
	return nil
}

// ValidKeyID reports whether id is a clean, path-safe key identifier.
func ValidKeyID(id string) bool {
	if id == "" || len(id) > 253 {
		return false
	}
	if strings.HasPrefix(id, "/") || strings.HasSuffix(id, "/") || strings.Contains(id, "..") {
		return false
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' {
			return false
		}
	}
	return true
}

// IsNonExportablePath reports whether a KMS secret subpath addresses a
// non-exportable signing key record that must NEVER be returned by secret read
// APIs.
func IsNonExportablePath(subpath string) bool {
	trimmed := strings.Trim(strings.TrimSpace(subpath), "/")
	if trimmed == "" {
		return false
	}
	first, _, _ := strings.Cut(trimmed, "/")
	return first == NonExportableSubtree
}

func validToken(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func normalizeHexBytes(raw string, wantBytes int) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "sha256:"), "sha384:")
	s = strings.TrimPrefix(s, "blake2b512:")
	if len(s) != wantBytes*2 {
		return "", fmt.Errorf("expected %d hex chars, got %d", wantBytes*2, len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != wantBytes {
		return "", fmt.Errorf("invalid hex: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func normalizeCommitSHA(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 40 && len(s) != 64 {
		return "", errors.New("commit sha must be 40 or 64 hex chars")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
